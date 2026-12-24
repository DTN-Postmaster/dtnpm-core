//! CLA manager for runtime CLA interaction, peer status tracking and connection management.

use crate::cat_rigctld::{CatTelemetrySnapshot, PttTotTracker};
use crate::cla_supervisor::{
    ClaCapabilitiesDto, ClaConsoleBuffer, ClaConsoleEntry, ClaDetailResponse, ClaEngineFactory,
    ClaOperationalState, ClaOverviewListResponse, ClaQueueSummaryDto, ClaQueuedBundleDto,
    ClaRuntimeHandle, ClaSummaryItem, ClaTelemetryItem, ConfigTrustSource, InFlightTransferDto,
    ModemProcessStatus, ModemProcessSupervisor, NodeLinkHealthSummary, TncTelemetryDto,
    now_epoch_ms, recommended_quick_action, sort_clas_by_priority,
};
use crate::config::ProcessPolicyConfig;
use crate::config::cla::{ClaConfig, ModemProcessConfig};
use crate::coordinator::{ContactExecutionEndpoint, CoordinatorCommand, CoordinatorWindowStatus};
use crate::kiss_hw::KissHardwareRequest;
use hardy_bpv7::eid::NodeId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio::sync::{RwLock, mpsc, watch};
use tracing::{info, warn};

/// Connection status of a remote CLA peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerConnectionStatus {
    Connected,
    Disconnected,
    Connecting,
}

/// Status details for a registered CLA peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatusInfo {
    pub address: String,
    pub status: PeerConnectionStatus,
    pub last_attempt_at: Option<String>,
}

fn now_iso() -> String {
    let now = OffsetDateTime::now_utc();
    now.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| now.to_string())
}

type RegisteredTcpPeer = (Arc<hardy_tcpclv4::Tcpclv4>, SocketAddr);
type SharedCatSupervisorEntry = (Arc<ModemProcessSupervisor>, HashSet<String>);

/// Key identifying a managed subprocess configuration loaded from the local config file
/// (`binary_path`, `args`, `working_dir`) so WebUI edits cannot alter args or working_dir
/// while inheriting `LocalFile` trust.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrustedProcessKey {
    binary_path: String,
    args: Vec<String>,
    working_dir: Option<PathBuf>,
}

impl TrustedProcessKey {
    #[must_use]
    pub fn from_config(cfg: &ModemProcessConfig) -> Self {
        Self {
            binary_path: cfg.binary_path.trim().to_string(),
            args: cfg.args.clone(),
            working_dir: cfg.working_dir.clone(),
        }
    }
}

#[derive(Clone)]
struct RegisteredContactPeer {
    callsign: String,
    node_id: Option<NodeId>,
    endpoint: Arc<dyn ContactExecutionEndpoint>,
}

/// Runtime entry for a single configured peer belonging to a [`ManagedClaEntry`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedPeerEntry {
    pub id: String,
    pub enabled: bool,
    pub paused_by_user: bool,
    pub status: PeerConnectionStatus,
    pub last_attempt_at: Option<String>,
    #[serde(default)]
    pub retry_attempt: u32,
    #[serde(default)]
    pub next_retry_in_sec: Option<u64>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub connected_since_ms: Option<u64>,
}

impl ManagedPeerEntry {
    #[must_use]
    pub fn new(id: String, enabled: bool) -> Self {
        Self {
            id,
            enabled,
            paused_by_user: false,
            status: PeerConnectionStatus::Disconnected,
            last_attempt_at: None,
            retry_attempt: 0,
            next_retry_in_sec: None,
            last_error: None,
            connected_since_ms: None,
        }
    }

    /// Resets runtime connection, retry, and error state to `Disconnected`.
    pub fn reset_runtime_state(&mut self) {
        self.status = PeerConnectionStatus::Disconnected;
        self.retry_attempt = 0;
        self.next_retry_in_sec = None;
        self.last_error = None;
        self.connected_since_ms = None;
    }
}

/// Runtime entry for a single configured CLA managed by [`ClaManager`].
pub struct ManagedClaEntry {
    pub config: ClaConfig,
    pub state: ClaOperationalState,
    pub active_peer: Option<String>,
    pub error_detail: Option<String>,
    pub runtime_handle: Option<Arc<dyn ClaRuntimeHandle>>,
    pub coordinator_cmd: Option<mpsc::Sender<CoordinatorCommand>>,
    pub coordinator_cmds: Vec<mpsc::Sender<CoordinatorCommand>>,
    pub coordinator_status: Option<watch::Receiver<CoordinatorWindowStatus>>,
    pub manual_window_deadline: Option<Instant>,
    pub manual_window_until_drained: bool,
    pub manual_window_peer: Option<String>,
    pub manual_window_gen: u64,
    pub modem_supervisor: Option<Arc<ModemProcessSupervisor>>,
    pub cat_supervisor: Option<Arc<ModemProcessSupervisor>>,
    pub cat_rx: Option<watch::Receiver<CatTelemetrySnapshot>>,
    pub cancel_tx: Option<watch::Sender<bool>>,
    pub lifecycle_gate: Option<Arc<crate::cla_observer::ClaLifecycleGate>>,
    pub peers: HashMap<String, ManagedPeerEntry>,
    pub ptt_tracker: Arc<std::sync::Mutex<PttTotTracker>>,
    pub console: Arc<ClaConsoleBuffer>,
    pub in_flight: Option<InFlightTransferDto>,
}

impl ManagedClaEntry {
    #[must_use]
    pub fn from_config(config: ClaConfig) -> Self {
        let tot_sec = config
            .cat_control
            .as_ref()
            .map_or(60, |c| c.tx_tot_warning_sec);
        let initial_state = if !config.enabled {
            ClaOperationalState::Disabled
        } else if config.is_scheduled_or_oneshot() {
            ClaOperationalState::IdleScheduled
        } else if config.modem_process.as_ref().is_some_and(|m| m.enabled) {
            ClaOperationalState::ModemStarting
        } else {
            ClaOperationalState::IdleManual
        };

        let mut peers = HashMap::new();
        for (id, enabled) in configured_peers_from_cla_type(&config.cla_type) {
            peers.insert(id.clone(), ManagedPeerEntry::new(id, enabled));
        }

        Self {
            config,
            state: initial_state,
            active_peer: None,
            error_detail: None,
            runtime_handle: None,
            coordinator_cmd: None,
            coordinator_cmds: Vec::new(),
            coordinator_status: None,
            manual_window_deadline: None,
            manual_window_until_drained: false,
            manual_window_peer: None,
            manual_window_gen: 0,
            modem_supervisor: None,
            cat_supervisor: None,
            cat_rx: None,
            cancel_tx: None,
            lifecycle_gate: None,
            peers,
            ptt_tracker: Arc::new(std::sync::Mutex::new(PttTotTracker::new(tot_sec))),
            console: Arc::new(ClaConsoleBuffer::new()),
            in_flight: None,
        }
    }

    /// Returns all coordinator command channels associated with this CLA (single or multi-peer).
    #[must_use]
    pub fn all_coordinator_cmds(&self) -> Vec<mpsc::Sender<CoordinatorCommand>> {
        let mut out = self.coordinator_cmds.clone();
        if let Some(ref single) = self.coordinator_cmd
            && !out.iter().any(|tx| tx.same_channel(single))
        {
            out.push(single.clone());
        }
        out
    }
}

/// Thread-safe manager for configured CLAs and their peers.
#[derive(Clone, Default)]
pub struct ClaManager {
    tcp_peers: Arc<RwLock<Vec<RegisteredTcpPeer>>>,
    contact_peers: Arc<RwLock<Vec<RegisteredContactPeer>>>,
    statuses: Arc<RwLock<HashMap<String, PeerStatusInfo>>>,
    managed_clas: Arc<RwLock<HashMap<String, ManagedClaEntry>>>,
    cla_order: Arc<RwLock<Vec<String>>>,
    config_path: Arc<RwLock<Option<PathBuf>>>,
    root_callsign: Arc<RwLock<Option<String>>>,
    engine_factory: Arc<RwLock<Option<Arc<dyn ClaEngineFactory>>>>,
    storage_db_path: Arc<RwLock<Option<PathBuf>>>,
    route_manager: Arc<RwLock<Option<Arc<crate::routing::RouteManager>>>>,
    persist_lock: Arc<tokio::sync::Mutex<()>>,
    mutation_lock: Arc<tokio::sync::Mutex<()>>,
    in_flight_map: Arc<std::sync::Mutex<HashMap<String, InFlightTransferDto>>>,
    initialized: Arc<std::sync::atomic::AtomicBool>,
    telemetry_tx: Arc<tokio::sync::OnceCell<tokio::sync::broadcast::Sender<Vec<ClaTelemetryItem>>>>,
    heard_store: Arc<RwLock<Option<Arc<crate::heard_store::HeardStore>>>>,
    process_policy: Arc<RwLock<ProcessPolicyConfig>>,
    local_trusted_processes: Arc<RwLock<HashSet<TrustedProcessKey>>>,
    cat_supervisors: Arc<RwLock<HashMap<SocketAddr, SharedCatSupervisorEntry>>>,
    tcp_dial_locks: Arc<RwLock<HashMap<SocketAddr, Arc<tokio::sync::Mutex<()>>>>>,
    peer_observer: Arc<RwLock<Option<Arc<dyn crate::cla_observer::PeerObserver>>>>,
}

/// Read-only CLA peer summary used by [`crate::atlas::AtlasDirectory`].
#[derive(Debug, Clone)]
pub struct AtlasConfiguredPeer {
    pub target: String,
    pub node_id: Option<String>,
    pub schedule: Option<crate::config::cla::ScheduleConfig>,
}

/// Read-only CLA summary used by [`crate::atlas::AtlasDirectory`].
#[derive(Debug, Clone)]
pub struct AtlasClaSummary {
    pub name: String,
    pub cla_type: String,
    pub advertise: bool,
    pub effective_aliases: Vec<String>,
    pub state: ClaOperationalState,
    pub active_peer: Option<String>,
    pub cla_schedule: Option<crate::config::cla::ScheduleConfig>,
    pub coordinator_status: Option<CoordinatorWindowStatus>,
    pub configured_peers: Vec<AtlasConfiguredPeer>,
}

struct EntrySnapshotInput {
    config: ClaConfig,
    state: ClaOperationalState,
    active_peer: Option<String>,
    error_detail: Option<String>,
    runtime_handle: Option<Arc<dyn ClaRuntimeHandle>>,
    coordinator_status: Option<watch::Receiver<CoordinatorWindowStatus>>,
    manual_window_deadline: Option<Instant>,
    manual_window_until_drained: bool,
    manual_window_peer: Option<String>,
    peers: Vec<ManagedPeerEntry>,
    modem_supervisor: Option<Arc<ModemProcessSupervisor>>,
    cat_supervisor: Option<Arc<ModemProcessSupervisor>>,
    cat_rx: Option<watch::Receiver<CatTelemetrySnapshot>>,
    ptt_tracker: Arc<std::sync::Mutex<PttTotTracker>>,
    console: Arc<ClaConsoleBuffer>,
    in_flight: Option<InFlightTransferDto>,
}

impl ClaManager {
    /// Creates a new empty CLA manager.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` once runtime/startup CLA registration has been initialized.
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.initialized.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Sets optional BPA SQLite DB path and RouteManager for per-CLA queue correlation.
    pub async fn set_queue_context(
        &self,
        db_path: Option<PathBuf>,
        route_manager: Option<Arc<crate::routing::RouteManager>>,
    ) {
        *self.storage_db_path.write().await = db_path;
        *self.route_manager.write().await = route_manager;
    }

    /// Configures config-file persistence and hot-reload factory hooks.
    pub async fn configure_runtime(
        &self,
        config_path: Option<PathBuf>,
        root_callsign: Option<String>,
        factory: Option<Arc<dyn ClaEngineFactory>>,
    ) {
        *self.config_path.write().await = config_path;
        *self.root_callsign.write().await = root_callsign;
        *self.engine_factory.write().await = factory;
        self.initialized
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Registers a [`crate::cla_observer::PeerObserver`] notified on live CLA metadata updates
    /// (such as APRS alias edits under `SESSION_ACTIVE_LOCK`).
    pub async fn set_peer_observer(&self, observer: Arc<dyn crate::cla_observer::PeerObserver>) {
        *self.peer_observer.write().await = Some(observer);
    }

    /// Returns the registered manager-level [`crate::cla_observer::PeerObserver`], if any.
    pub async fn peer_observer(&self) -> Option<Arc<dyn crate::cla_observer::PeerObserver>> {
        self.peer_observer.read().await.clone()
    }

    /// Sets the host-only process policy used when spawning or validating managed subprocesses.
    pub async fn set_process_policy(&self, policy: ProcessPolicyConfig) {
        *self.process_policy.write().await = policy;
    }

    /// Returns a snapshot of the host-only process policy.
    pub async fn process_policy(&self) -> ProcessPolicyConfig {
        self.process_policy.read().await.clone()
    }

    /// Registers a managed process configuration loaded from the local config file as trusted
    /// under `LocalFile` policy (keyed by exact `(binary_path, args, working_dir)`).
    pub async fn register_local_trusted_process(&self, cfg: &ModemProcessConfig) {
        if !cfg.binary_path.trim().is_empty() {
            self.local_trusted_processes
                .write()
                .await
                .insert(TrustedProcessKey::from_config(cfg));
        }
    }

    /// Returns `true` if `cfg` matches a process configuration loaded from the local config file.
    pub async fn is_local_trusted_process(&self, cfg: &ModemProcessConfig) -> bool {
        self.local_trusted_processes
            .read()
            .await
            .contains(&TrustedProcessKey::from_config(cfg))
    }

    /// Returns a clone of the stored [`ClaConfig`] for `name`, if registered.
    pub async fn get_cla_config(&self, name: &str) -> Option<ClaConfig> {
        self.managed_clas
            .read()
            .await
            .get(name)
            .map(|e| e.config.clone())
    }

    /// Acquires (or reuses) a shared `rigctld` supervisor keyed by `addr` so multiple CLAs
    /// targeting the same `rigctld` socket never double-spawn.
    pub async fn acquire_cat_supervisor(
        &self,
        cla_name: &str,
        addr: SocketAddr,
        proc_cfg: ModemProcessConfig,
        console: Arc<ClaConsoleBuffer>,
        source: ConfigTrustSource,
    ) -> Arc<ModemProcessSupervisor> {
        let policy = self.process_policy().await;
        let mut map = self.cat_supervisors.write().await;
        if let Some((sup, refs)) = map.get_mut(&addr) {
            refs.insert(cla_name.to_string());
            return sup.clone();
        }
        let sup = Arc::new(ModemProcessSupervisor::with_options(
            cla_name.to_string(),
            proc_cfg,
            console,
            policy,
            source,
            Some(addr),
            "CAT",
        ));
        let mut refs = HashSet::new();
        refs.insert(cla_name.to_string());
        map.insert(addr, (sup.clone(), refs));
        sup
    }

    /// Releases `cla_name`'s reference to any shared `rigctld` supervisor, stopping it only
    /// when the last referencing CLA is removed/disabled/reloaded.
    pub async fn release_cat_supervisor(&self, cla_name: &str) {
        let mut to_stop = Vec::new();
        {
            let mut map = self.cat_supervisors.write().await;
            let mut empty_addrs = Vec::new();
            for (addr, (sup, refs)) in map.iter_mut() {
                if refs.remove(cla_name) && refs.is_empty() {
                    empty_addrs.push(*addr);
                    to_stop.push(sup.clone());
                }
            }
            for addr in empty_addrs {
                map.remove(&addr);
            }
        }
        for sup in to_stop {
            sup.stop().await;
        }
    }

    /// Ensures any configured external modem and `rigctld` processes for `cla_name` are running
    /// (skipping launch if their control/CAT addresses are already reachable).
    pub async fn ensure_aux_processes_running(&self, cla_name: &str) {
        let (modem_sup, cat_sup) = {
            let guard = self.managed_clas.read().await;
            match guard.get(cla_name) {
                Some(entry) => (entry.modem_supervisor.clone(), entry.cat_supervisor.clone()),
                None => return,
            }
        };
        if let Some(sup) = cat_sup
            && let Err(e) = sup.ensure_running().await
        {
            warn!(cla = %cla_name, "Failed to auto-launch CAT rigctld: {e}");
        }
        if let Some(sup) = modem_sup
            && let Err(e) = sup.ensure_running().await
        {
            warn!(cla = %cla_name, "Failed to auto-launch external modem: {e}");
        }
    }

    /// Registers or updates a managed CLA entry.
    pub async fn register_managed_cla(&self, entry: ManagedClaEntry) {
        self.initialized
            .store(true, std::sync::atomic::Ordering::Release);
        let name = entry.config.name.clone();
        let mut order = self.cla_order.write().await;
        if !order.contains(&name) {
            order.push(name.clone());
        }
        self.managed_clas.write().await.insert(name, entry);
    }

    /// Updates operational state for a managed CLA.
    pub async fn set_cla_state(
        &self,
        name: &str,
        state: ClaOperationalState,
        active_peer: Option<String>,
        error_detail: Option<String>,
    ) {
        let mut guard = self.managed_clas.write().await;
        if let Some(entry) = guard.get_mut(name) {
            entry.state = state;
            entry.active_peer = active_peer;
            entry.error_detail = error_detail;
        }
    }

    /// Updates live in-flight transfer progress for a CLA synchronously in strict call order.
    pub fn update_in_flight_sync(&self, name: &str, transfer: Option<InFlightTransferDto>) {
        if let Ok(mut map) = self.in_flight_map.lock() {
            match transfer {
                Some(t) => {
                    map.insert(name.to_string(), t);
                }
                None => {
                    map.remove(name);
                }
            }
        }
    }

    /// Updates live in-flight transfer progress for a CLA.
    pub async fn update_in_flight(&self, name: &str, transfer: Option<InFlightTransferDto>) {
        self.update_in_flight_sync(name, transfer);
    }

    /// Returns the shared console ring buffer for a managed CLA, if registered.
    pub async fn console_buffer(&self, name: &str) -> Option<Arc<ClaConsoleBuffer>> {
        let guard = self.managed_clas.read().await;
        guard.get(name).map(|e| e.console.clone())
    }

    /// Returns current `Vec<ClaConfig>` in registration order.
    pub async fn current_clas_config(&self) -> Vec<ClaConfig> {
        let order = self.cla_order.read().await;
        let map = self.managed_clas.read().await;
        order
            .iter()
            .filter_map(|n| map.get(n).map(|e| e.config.clone()))
            .collect()
    }

    /// Subscribes to console lines for a specific CLA if it exists.
    pub async fn subscribe_console(
        &self,
        name: &str,
    ) -> Option<tokio::sync::broadcast::Receiver<ClaConsoleEntry>> {
        let map = self.managed_clas.read().await;
        map.get(name).map(|e| e.console.subscribe())
    }

    /// Pushes a log line into a CLA's console buffer if it exists.
    pub async fn push_console(&self, name: &str, tag: &str, line: impl Into<String>) {
        let console_opt = {
            let map = self.managed_clas.read().await;
            map.get(name).map(|e| e.console.clone())
        };
        if let Some(console) = console_opt {
            console.push(name, tag, line).await;
        }
    }

    /// Subscribes to the shared 1 Hz telemetry broadcast channel (spawns a single background ticker per manager).
    pub async fn subscribe_telemetry(
        &self,
    ) -> tokio::sync::broadcast::Receiver<Vec<ClaTelemetryItem>> {
        let tx = self
            .telemetry_tx
            .get_or_init(|| async {
                let (tx, _rx) = tokio::sync::broadcast::channel(16);
                let mgr = self.clone();
                let tx_clone = tx.clone();
                tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(1));
                    loop {
                        interval.tick().await;
                        if tx_clone.receiver_count() == 0 {
                            continue;
                        }
                        let clas = mgr.collect_telemetry_tick().await;
                        let _ = tx_clone.send(clas);
                    }
                });
                tx
            })
            .await;
        tx.subscribe()
    }

    /// Snapshot of entry handles extracted under a short read lock so `.await` calls never hold `managed_clas`.
    fn snapshot_entry_handles(&self, entry: &ManagedClaEntry) -> EntrySnapshotInput {
        let mut peers: Vec<ManagedPeerEntry> = entry.peers.values().cloned().collect();
        peers.sort_by(|a, b| a.id.cmp(&b.id));
        EntrySnapshotInput {
            config: entry.config.clone(),
            state: entry.state,
            active_peer: entry.active_peer.clone(),
            error_detail: entry.error_detail.clone(),
            runtime_handle: entry.runtime_handle.clone(),
            coordinator_status: entry.coordinator_status.clone(),
            manual_window_deadline: entry.manual_window_deadline,
            manual_window_until_drained: entry.manual_window_until_drained,
            manual_window_peer: entry.manual_window_peer.clone(),
            peers,
            modem_supervisor: entry.modem_supervisor.clone(),
            cat_supervisor: entry.cat_supervisor.clone(),
            cat_rx: entry.cat_rx.clone(),
            ptt_tracker: entry.ptt_tracker.clone(),
            console: entry.console.clone(),
            in_flight: self
                .in_flight_map
                .lock()
                .ok()
                .and_then(|m| m.get(&entry.config.name).cloned())
                .or_else(|| entry.in_flight.clone()),
        }
    }

    /// Builds a `ClaSummaryItem` from an [`EntrySnapshotInput`] without holding any map lock.
    async fn build_summary_item(snap: EntrySnapshotInput) -> ClaSummaryItem {
        let tnc = if let Some(ref handle) = snap.runtime_handle {
            handle.snapshot_tnc().await
        } else {
            TncTelemetryDto {
                protocol: snap.config.cla_type.type_name().to_string(),
                ..Default::default()
            }
        };
        let cat = snap
            .cat_rx
            .as_ref()
            .map(|rx| rx.borrow().clone())
            .unwrap_or_default();
        let modem_process = if let Some(ref sup) = snap.modem_supervisor {
            sup.status().await
        } else {
            ModemProcessStatus::default()
        };
        let cat_process = if let Some(ref sup) = snap.cat_supervisor {
            sup.status().await
        } else {
            ModemProcessStatus::default()
        };
        let window = snap
            .coordinator_status
            .as_ref()
            .map(|rx| rx.borrow().clone())
            .or_else(|| {
                snap.manual_window_deadline.and_then(|deadline| {
                    let now = Instant::now();
                    if !snap.manual_window_until_drained && now >= deadline {
                        return None;
                    }
                    let remaining = deadline.saturating_duration_since(now).as_secs();
                    Some(CoordinatorWindowStatus {
                        mode: "opportunistic".to_string(),
                        suspended: false,
                        draining: false,
                        active_peer: snap.manual_window_peer.clone(),
                        remaining_sec: if snap.manual_window_until_drained {
                            None
                        } else {
                            Some(remaining)
                        },
                        grace_remaining_sec: None,
                        next_window_utc: None,
                    })
                })
            })
            .unwrap_or_else(|| CoordinatorWindowStatus {
                mode: if snap.config.schedule.is_some() {
                    "scheduled".to_string()
                } else {
                    "manual".to_string()
                },
                ..Default::default()
            });

        // Derive PTT from CAT first, then TNC
        let ptt_src = cat.ptt_tx.or_else(|| {
            if tnc.online {
                Some(snap.state == ClaOperationalState::Connected && snap.in_flight.is_some())
            } else {
                None
            }
        });
        let ptt = match snap.ptt_tracker.lock() {
            Ok(mut tracker) => tracker.update(ptt_src, Instant::now()),
            Err(poisoned) => poisoned.into_inner().update(ptt_src, Instant::now()),
        };

        let queue = ClaQueueSummaryDto {
            queued_bundles: usize::from(snap.in_flight.is_some()),
            queued_bytes: snap
                .in_flight
                .as_ref()
                .map_or(0, |f| f.total_bytes as usize),
            min_ttl_sec: None,
            high_queue_warning: false,
            in_flight: snap.in_flight.clone(),
        };

        let cla_type_str = snap.config.cla_type.type_name().to_string();
        let unidirectional = cla_type_str.eq_ignore_ascii_case("hqfbp");
        let quick = recommended_quick_action(snap.state).to_string();

        ClaSummaryItem {
            name: snap.config.name.clone(),
            cla_type: cla_type_str,
            enabled: snap.config.enabled,
            unidirectional,
            effective_aliases: snap.config.effective_aliases(),
            configured_aliases: snap.config.aliases.clone(),
            state: snap.state,
            active_peer: snap.active_peer,
            error_detail: snap.error_detail,
            window,
            peers: snap.peers,
            modem_process,
            cat_process,
            ptt,
            cat,
            tnc,
            queue,
            recommended_quick_action: quick,
            config: snap.config,
        }
    }

    /// Returns the priority-sorted Multi-CLA overview list.
    pub async fn list_clas_overview(&self) -> ClaOverviewListResponse {
        self.reconcile_all_tcp_statuses().await;
        let snapshots: Vec<EntrySnapshotInput> = {
            let guard = self.managed_clas.read().await;
            guard
                .values()
                .map(|e| self.snapshot_entry_handles(e))
                .collect()
        };
        let mut items = Vec::with_capacity(snapshots.len());
        let mut summary = NodeLinkHealthSummary::default();

        for snap in snapshots {
            let item = Self::build_summary_item(snap).await;
            if item.state.is_active() {
                summary.active_count += 1;
            } else if item.state == ClaOperationalState::IdleScheduled {
                summary.scheduled_idle_count += 1;
            } else if item.state == ClaOperationalState::Error {
                summary.error_count += 1;
            }
            summary.total_queued_bundles += item.queue.queued_bundles;
            items.push(item);
        }

        sort_clas_by_priority(&mut items);
        ClaOverviewListResponse {
            server_ts_ms: now_epoch_ms(),
            node_summary: summary,
            clas: items,
        }
    }

    /// Returns detailed status, capabilities, and console backlog for a single CLA.
    pub async fn get_cla_detail(&self, name: &str) -> Option<ClaDetailResponse> {
        self.reconcile_all_tcp_statuses().await;
        let inherited_callsign = self.root_callsign.read().await.clone();
        let snap = {
            let guard = self.managed_clas.read().await;
            self.snapshot_entry_handles(guard.get(name)?)
        };
        let console_arc = snap.console.clone();
        let has_cat = snap.config.cat_control.as_ref().is_some_and(|c| c.enabled);
        let has_managed_cat = snap
            .config
            .cat_control
            .as_ref()
            .is_some_and(|c| c.enabled && c.process.as_ref().is_some_and(|p| p.enabled));
        let has_modem = snap
            .config
            .modem_process
            .as_ref()
            .is_some_and(|m| m.enabled);
        let summary = Self::build_summary_item(snap).await;
        let console_backlog = console_arc.snapshot(100).await;
        let is_rf = matches!(
            summary.cla_type.to_ascii_lowercase().as_str(),
            "mercury-arq" | "mercury" | "ltp" | "hqfbp" | "aprs-kiss" | "aprs"
        );
        let capabilities = ClaCapabilitiesDto {
            supports_kiss_set_hardware: summary
                .tnc
                .kiss_hw
                .as_ref()
                .is_some_and(|k| k.supports_set_hardware),
            has_cat_rigctld: has_cat,
            has_managed_modem: has_modem,
            has_managed_cat,
            is_rf,
            unidirectional: summary.unidirectional,
            config_locked_by_session: summary.state.is_config_network_locked(),
        };
        let queue_items: Vec<ClaQueuedBundleDto> = Vec::new();
        Some(ClaDetailResponse {
            server_ts_ms: now_epoch_ms(),
            summary,
            inherited_callsign,
            capabilities,
            queue_items,
            console_backlog,
        })
    }

    /// Collects 1 Hz telemetry snapshots for all managed CLAs (for SSE `cla_telemetry`).
    pub async fn collect_telemetry_tick(&self) -> Vec<ClaTelemetryItem> {
        self.reconcile_all_tcp_statuses().await;
        let snapshots: Vec<EntrySnapshotInput> = {
            let guard = self.managed_clas.read().await;
            guard
                .values()
                .map(|e| self.snapshot_entry_handles(e))
                .collect()
        };
        let mut out = Vec::with_capacity(snapshots.len());
        let now_ms = now_epoch_ms();
        for snap in snapshots {
            let summary = Self::build_summary_item(snap).await;
            out.push(ClaTelemetryItem {
                name: summary.name,
                sampled_at_ms: now_ms,
                state: summary.state,
                active_peer: summary.active_peer,
                error_detail: summary.error_detail,
                window: summary.window,
                peers: summary.peers,
                ptt: summary.ptt,
                cat: summary.cat,
                tnc: summary.tnc,
                queue: summary.queue,
            });
        }
        out
    }

    /// Opens an opportunistic contact window on a CLA.
    /// Opens an opportunistic contact window for `cla` (if not disabled or paused).
    pub async fn open_window(
        &self,
        name: &str,
        peer: Option<String>,
        duration: Duration,
        until_drained: bool,
    ) -> Result<(), String> {
        let (coord_cmds, handle) = {
            let guard = self.managed_clas.read().await;
            let entry = guard
                .get(name)
                .ok_or_else(|| format!("CLA '{name}' not found"))?;
            if entry.state == ClaOperationalState::Disabled || !entry.config.enabled {
                return Err("Cannot open window on a disabled CLA".to_string());
            }
            if entry.state == ClaOperationalState::PausedByUser {
                return Err("Cannot open window on a paused CLA".to_string());
            }
            if let Some(ref peer_id) = peer
                && let Some(p) = entry.peers.get(peer_id)
                && (!p.enabled || p.paused_by_user)
            {
                return Err(format!(
                    "Cannot open window: peer '{peer_id}' is disabled or paused"
                ));
            }
            (entry.all_coordinator_cmds(), entry.runtime_handle.clone())
        };

        self.ensure_aux_processes_running(name).await;

        if !coord_cmds.is_empty() {
            let mut sent = false;
            for tx in &coord_cmds {
                if tx
                    .send(CoordinatorCommand::OpenOpportunisticWindow {
                        callsign: peer.clone(),
                        duration,
                        until_drained,
                    })
                    .await
                    .is_ok()
                {
                    sent = true;
                }
            }
            if !sent {
                return Err(format!("Coordinator for CLA '{name}' is closed"));
            }
            self.push_console(
                name,
                "CMD",
                format!(
                    "Opening scheduled/opportunistic window (peer={}, duration={}s, until_drained={})",
                    peer.as_deref().unwrap_or("default"),
                    duration.as_secs(),
                    until_drained
                ),
            )
            .await;
            return Ok(());
        }
        if let Some(h) = handle {
            h.open_window(peer.clone(), duration, until_drained).await?;
            self.push_console(
                name,
                "CMD",
                format!(
                    "Opening manual window (peer={}, duration={}s, until_drained={})",
                    peer.as_deref().unwrap_or("default"),
                    duration.as_secs(),
                    until_drained
                ),
            )
            .await;
            return Ok(());
        }
        Err(format!("CLA '{name}' has no active runtime handle"))
    }

    /// Runtime-only pause (`PAUSED_BY_USER`): immediately aborts active TX/sessions, silences
    /// inbound connections, and cascades to all peers without modifying the config file.
    pub async fn pause_cla(&self, name: &str) -> Result<(), String> {
        let _mutation_guard = self.mutation_lock.lock().await;
        let (coord_cmds, handle, gate, peer_keys) = {
            let mut guard = self.managed_clas.write().await;
            let entry = guard
                .get_mut(name)
                .ok_or_else(|| format!("CLA '{name}' not found"))?;
            if entry.state == ClaOperationalState::Disabled {
                return Err(format!("CLA '{name}' is disabled"));
            }
            entry.state = ClaOperationalState::PausedByUser;
            entry.active_peer = None;
            entry.manual_window_deadline = None;
            entry.manual_window_until_drained = false;
            entry.manual_window_peer = None;
            entry.manual_window_gen = entry.manual_window_gen.wrapping_add(1);
            let mut keys = Vec::with_capacity(entry.peers.len());
            for (k, p) in entry.peers.iter_mut() {
                if p.enabled {
                    p.paused_by_user = true;
                }
                p.reset_runtime_state();
                keys.push(k.clone());
            }
            (
                entry.all_coordinator_cmds(),
                entry.runtime_handle.clone(),
                entry.lifecycle_gate.clone(),
                keys,
            )
        };

        if let Some(g) = gate {
            g.silence_and_withdraw_peers().await;
        }
        for tx in coord_cmds {
            let _ = tx.send(CoordinatorCommand::PauseByUser).await;
        }
        for k in peer_keys {
            self.set_status_by_key(&k, PeerConnectionStatus::Disconnected)
                .await;
        }
        if let Some(h) = handle {
            h.pause().await?;
        }
        Ok(())
    }

    /// Aborts active session/burst and transitions CLA to `PAUSED_BY_USER` (runtime-only).
    pub async fn abort_cla(&self, name: &str) -> Result<(), String> {
        self.pause_cla(name).await
    }

    /// Runtime-only resume from `PAUSED_BY_USER` or `ERROR` (never mutates the config file).
    /// Uniformly clears `PAUSED_BY_USER` on the CLA and all its `enabled == true` peers.
    pub async fn resume_cla(&self, name: &str) -> Result<ClaOperationalState, String> {
        let _mutation_guard = self.mutation_lock.lock().await;
        let (coord_cmds, handle, gate, next_state) = {
            let mut guard = self.managed_clas.write().await;
            let entry = guard
                .get_mut(name)
                .ok_or_else(|| format!("CLA '{name}' not found"))?;
            if !entry.config.enabled || entry.state == ClaOperationalState::Disabled {
                return Err(format!(
                    "CLA '{name}' is disabled; use enable instead of resume"
                ));
            }
            entry.error_detail = None;
            for p in entry.peers.values_mut() {
                if p.enabled {
                    p.paused_by_user = false;
                }
            }
            let next = if entry.config.is_scheduled_or_oneshot() {
                ClaOperationalState::IdleScheduled
            } else {
                ClaOperationalState::IdleManual
            };
            entry.state = next;
            (
                entry.all_coordinator_cmds(),
                entry.runtime_handle.clone(),
                entry.lifecycle_gate.clone(),
                next,
            )
        };

        if let Some(g) = gate {
            g.unsilence_and_restore_peers().await;
        }
        for tx in coord_cmds {
            let _ = tx.send(CoordinatorCommand::Resume).await;
        }
        if let Some(h) = handle {
            h.resume().await?;
        }
        Ok(next_state)
    }

    /// Persisted enable (`enabled = true`, persist-first): writes config atomically first,
    /// then reuses existing runtime structures in-place without reinstantiation.
    pub async fn enable_cla(&self, name: &str) -> Result<ClaOperationalState, String> {
        let _mutation_guard = self.mutation_lock.lock().await;
        let (has_handle, is_sched, cfg_for_build, next_state) = {
            let guard = self.managed_clas.read().await;
            let entry = guard
                .get(name)
                .ok_or_else(|| format!("CLA '{name}' not found"))?;
            let is_sched = entry.config.is_scheduled_or_oneshot();
            let next = if is_sched {
                ClaOperationalState::IdleScheduled
            } else {
                ClaOperationalState::IdleManual
            };
            let mut cfg = entry.config.clone();
            cfg.enabled = true;
            (entry.runtime_handle.is_some(), is_sched, cfg, next)
        };

        // Persist-first: abort without mutating runtime state if disk persistence fails.
        self.persist_cla_enabled_if_configured(name, true).await?;

        if !has_handle {
            let factory_opt = self.engine_factory.read().await.clone();
            if let Some(factory) = factory_opt {
                let root_cs = self.root_callsign.read().await.clone();
                match factory
                    .build_and_register(&cfg_for_build, root_cs.as_deref())
                    .await
                {
                    Ok(built) => {
                        let final_state = if built.initial_error.is_some() {
                            ClaOperationalState::Error
                        } else {
                            next_state
                        };
                        let mut guard = self.managed_clas.write().await;
                        if let Some(entry) = guard.get_mut(name) {
                            entry.config.enabled = true;
                            entry.runtime_handle = Some(built.runtime_handle);
                            entry.coordinator_cmd = built.coordinator_cmd;
                            entry.coordinator_cmds = built.coordinator_cmds;
                            entry.coordinator_status = built.coordinator_status;
                            entry.modem_supervisor = built.modem_supervisor;
                            entry.cat_supervisor = built.cat_supervisor;
                            entry.cat_rx = built.cat_rx;
                            entry.cancel_tx = built.cancel_tx;
                            entry.lifecycle_gate = built.lifecycle_gate;
                            entry.error_detail = built.initial_error;
                            entry.state = final_state;
                        }
                        return Ok(final_state);
                    }
                    Err(e) => {
                        let mut guard = self.managed_clas.write().await;
                        if let Some(entry) = guard.get_mut(name) {
                            entry.config.enabled = true;
                            entry.state = ClaOperationalState::Error;
                            entry.error_detail = Some(e.to_string());
                        }
                        return Err(format!("Failed to initialize CLA '{name}': {e}"));
                    }
                }
            }
        }

        let (coord_cmds, handle, gate) = {
            let mut guard = self.managed_clas.write().await;
            let entry = guard
                .get_mut(name)
                .ok_or_else(|| format!("CLA '{name}' not found"))?;
            entry.config.enabled = true;
            entry.error_detail = None;
            entry.state = next_state;
            for p in entry.peers.values_mut() {
                if p.enabled {
                    p.paused_by_user = false;
                }
            }
            (
                entry.all_coordinator_cmds(),
                entry.runtime_handle.clone(),
                entry.lifecycle_gate.clone(),
            )
        };

        if let Some(g) = gate {
            g.unsilence_and_restore_peers().await;
        }
        for tx in coord_cmds {
            let _ = tx.send(CoordinatorCommand::Enable).await;
        }
        if let Some(h) = handle {
            h.enable().await?;
        }
        if !is_sched {
            self.ensure_aux_processes_running(name).await;
        }
        Ok(next_state)
    }

    /// Administratively disables a CLA (`DISABLED`, persist-first): persists `cla.enabled = false`
    /// atomically first (preserving per-peer `enabled` flags), then immediately aborts TX,
    /// silences inbound connections, cascades to all peers, and keeps runtime structures in-place.
    pub async fn disable_cla(&self, name: &str) -> Result<(), String> {
        let _mutation_guard = self.mutation_lock.lock().await;
        {
            let guard = self.managed_clas.read().await;
            if !guard.contains_key(name) {
                return Err(format!("CLA '{name}' not found"));
            }
        }

        // Persist-first: if disk persistence fails, leave runtime untouched.
        self.persist_cla_enabled_if_configured(name, false).await?;

        let (handle, modem, coord_cmds, gate, peer_keys) = {
            let mut guard = self.managed_clas.write().await;
            let entry = guard
                .get_mut(name)
                .ok_or_else(|| format!("CLA '{name}' not found"))?;
            entry.config.enabled = false;
            entry.state = ClaOperationalState::Disabled;
            entry.active_peer = None;
            entry.manual_window_deadline = None;
            entry.manual_window_until_drained = false;
            entry.manual_window_peer = None;
            entry.manual_window_gen = entry.manual_window_gen.wrapping_add(1);
            let mut keys = Vec::with_capacity(entry.peers.len());
            for (k, p) in entry.peers.iter_mut() {
                p.reset_runtime_state();
                keys.push(k.clone());
            }
            (
                entry.runtime_handle.clone(),
                entry.modem_supervisor.clone(),
                entry.all_coordinator_cmds(),
                entry.lifecycle_gate.clone(),
                keys,
            )
        };

        if let Some(g) = gate {
            g.silence_and_withdraw_peers().await;
        }
        for tx in coord_cmds {
            let _ = tx.send(CoordinatorCommand::Disable).await;
        }
        for k in peer_keys {
            self.set_status_by_key(&k, PeerConnectionStatus::Disconnected)
                .await;
        }
        if let Some(h) = handle {
            h.disable().await?;
        }
        if let Some(m) = modem {
            m.stop().await;
        }
        Ok(())
    }

    /// Re-applies `disable()` to all `Disabled` CLA runtime handles (called after `bpa.start()`
    /// spawns driver tasks so disabled drivers immediately enter paused/silenced state).
    pub async fn enforce_disabled_runtime_handles(&self) {
        let handles: Vec<Arc<dyn ClaRuntimeHandle>> = {
            let guard = self.managed_clas.read().await;
            guard
                .values()
                .filter(|e| !e.config.enabled || e.state == ClaOperationalState::Disabled)
                .filter_map(|e| e.runtime_handle.clone())
                .collect()
        };
        for h in handles {
            let _ = h.disable().await;
        }
    }

    /// Lists per-peer runtime entries for `cla_name`.
    pub async fn list_cla_peers(&self, cla_name: &str) -> Result<Vec<ManagedPeerEntry>, String> {
        let guard = self.managed_clas.read().await;
        let entry = guard
            .get(cla_name)
            .ok_or_else(|| format!("CLA '{cla_name}' not found"))?;
        let mut peers: Vec<ManagedPeerEntry> = entry.peers.values().cloned().collect();
        peers.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(peers)
    }

    /// Resolves a peer key case-insensitively inside `entry.peers`.
    fn find_peer_key(entry: &ManagedClaEntry, peer_id: &str) -> Option<String> {
        entry
            .peers
            .keys()
            .find(|k| k.eq_ignore_ascii_case(peer_id))
            .cloned()
    }

    /// Tears down any active contact session for `peer_key`.
    async fn disconnect_peer_session(&self, cla_name: &str, peer_key: &str) {
        let matched_contact = {
            let guard = self.contact_peers.read().await;
            guard
                .iter()
                .find(|p| p.callsign.eq_ignore_ascii_case(peer_key))
                .cloned()
        };
        if let Some(peer) = matched_contact {
            let _ = peer.endpoint.end_contact(&peer.callsign).await;
        }
        let handle = {
            let mut guard = self.managed_clas.write().await;
            if let Some(entry) = guard.get_mut(cla_name)
                && entry
                    .active_peer
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(peer_key))
            {
                entry.active_peer = None;
                entry.runtime_handle.clone()
            } else {
                None
            }
        };
        if let Some(h) = handle {
            let _ = h.abort().await;
        }
    }

    /// Persisted peer disable (`peer.enabled = false`, persist-first).
    pub async fn disable_peer(&self, cla_name: &str, peer_id: &str) -> Result<(), String> {
        let _mutation_guard = self.mutation_lock.lock().await;
        let canonical_key = {
            let guard = self.managed_clas.read().await;
            let entry = guard
                .get(cla_name)
                .ok_or_else(|| format!("CLA '{cla_name}' not found"))?;
            Self::find_peer_key(entry, peer_id)
                .ok_or_else(|| format!("Peer '{peer_id}' not found on CLA '{cla_name}'"))?
        };
        self.persist_peer_enabled_if_configured(cla_name, &canonical_key, false)
            .await?;

        let mut guard = self.managed_clas.write().await;
        if let Some(entry) = guard.get_mut(cla_name) {
            if let Some(p) = entry.peers.get_mut(&canonical_key) {
                p.enabled = false;
                p.reset_runtime_state();
            }
            match &mut entry.config.cla_type {
                crate::config::cla::ClaType::MercuryArq(m) => {
                    for p in &mut m.peers {
                        if p.callsign.eq_ignore_ascii_case(&canonical_key) {
                            p.enabled = false;
                        }
                    }
                }
                crate::config::cla::ClaType::TcpClv4(t)
                    if !t.disabled_peers.iter().any(|d| d == &canonical_key) =>
                {
                    t.disabled_peers.push(canonical_key.clone());
                }
                crate::config::cla::ClaType::Other { cla_type, config } => {
                    set_other_cla_peer_enabled(cla_type, config, &canonical_key, false);
                }
                _ => {}
            }
        }
        drop(guard);
        self.disconnect_peer_session(cla_name, &canonical_key).await;
        self.set_status_by_key(&canonical_key, PeerConnectionStatus::Disconnected)
            .await;
        Ok(())
    }

    /// Persisted peer enable (`peer.enabled = true`, persist-first).
    pub async fn enable_peer(&self, cla_name: &str, peer_id: &str) -> Result<(), String> {
        let _mutation_guard = self.mutation_lock.lock().await;
        let canonical_key = {
            let guard = self.managed_clas.read().await;
            let entry = guard
                .get(cla_name)
                .ok_or_else(|| format!("CLA '{cla_name}' not found"))?;
            Self::find_peer_key(entry, peer_id)
                .ok_or_else(|| format!("Peer '{peer_id}' not found on CLA '{cla_name}'"))?
        };
        self.persist_peer_enabled_if_configured(cla_name, &canonical_key, true)
            .await?;

        let mut guard = self.managed_clas.write().await;
        if let Some(entry) = guard.get_mut(cla_name) {
            if let Some(p) = entry.peers.get_mut(&canonical_key) {
                p.enabled = true;
                p.paused_by_user = false;
            }
            match &mut entry.config.cla_type {
                crate::config::cla::ClaType::MercuryArq(m) => {
                    for p in &mut m.peers {
                        if p.callsign.eq_ignore_ascii_case(&canonical_key) {
                            p.enabled = true;
                        }
                    }
                }
                crate::config::cla::ClaType::TcpClv4(t) => {
                    t.disabled_peers.retain(|d| d != &canonical_key);
                }
                crate::config::cla::ClaType::Other { cla_type, config } => {
                    set_other_cla_peer_enabled(cla_type, config, &canonical_key, true);
                }
            }
        }
        Ok(())
    }

    /// Runtime-only peer pause (`paused_by_user = true`, never modifies config file).
    pub async fn pause_peer(&self, cla_name: &str, peer_id: &str) -> Result<(), String> {
        let _mutation_guard = self.mutation_lock.lock().await;
        let canonical_key = {
            let mut guard = self.managed_clas.write().await;
            let entry = guard
                .get_mut(cla_name)
                .ok_or_else(|| format!("CLA '{cla_name}' not found"))?;
            let key = Self::find_peer_key(entry, peer_id)
                .ok_or_else(|| format!("Peer '{peer_id}' not found on CLA '{cla_name}'"))?;
            if let Some(peer) = entry.peers.get_mut(&key) {
                peer.paused_by_user = true;
                peer.reset_runtime_state();
            }
            key
        };
        self.disconnect_peer_session(cla_name, &canonical_key).await;
        self.set_status_by_key(&canonical_key, PeerConnectionStatus::Disconnected)
            .await;
        Ok(())
    }

    /// Runtime-only peer resume (`paused_by_user = false`, never modifies config file).
    pub async fn resume_peer(&self, cla_name: &str, peer_id: &str) -> Result<(), String> {
        let _mutation_guard = self.mutation_lock.lock().await;
        let mut guard = self.managed_clas.write().await;
        let entry = guard
            .get_mut(cla_name)
            .ok_or_else(|| format!("CLA '{cla_name}' not found"))?;
        let key = Self::find_peer_key(entry, peer_id)
            .ok_or_else(|| format!("Peer '{peer_id}' not found on CLA '{cla_name}'"))?;
        let peer = entry
            .peers
            .get_mut(&key)
            .ok_or_else(|| format!("Peer '{peer_id}' not found on CLA '{cla_name}'"))?;
        if !peer.enabled {
            return Err(format!(
                "Peer '{peer_id}' is disabled; use enable instead of resume"
            ));
        }
        peer.paused_by_user = false;
        Ok(())
    }

    /// Returns `true` if `cla_name` (or `peer_id`, if found) is currently `Disabled` or `PausedByUser`.
    pub async fn is_cla_or_peer_silenced(&self, cla_name: &str, peer_id: Option<&str>) -> bool {
        let guard = self.managed_clas.read().await;
        let Some(entry) = guard.get(cla_name) else {
            return false;
        };
        if !entry.config.enabled
            || matches!(
                entry.state,
                ClaOperationalState::Disabled | ClaOperationalState::PausedByUser
            )
        {
            return true;
        }
        if let Some(pid) = peer_id
            && let Some(p) = entry.peers.get(pid)
        {
            return !p.enabled || p.paused_by_user;
        }
        false
    }

    /// Returns `true` if any managed CLA owning `peer_key` is disabled/paused, or the peer itself is disabled/paused.
    pub async fn is_peer_silenced_by_addr(&self, peer_key: &str) -> bool {
        let guard = self.managed_clas.read().await;
        for entry in guard.values() {
            if let Some(p) = entry
                .peers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(peer_key))
                .map(|(_, v)| v)
            {
                if !entry.config.enabled
                    || matches!(
                        entry.state,
                        ClaOperationalState::Disabled | ClaOperationalState::PausedByUser
                    )
                {
                    return true;
                }
                return !p.enabled || p.paused_by_user;
            }
        }
        false
    }

    /// Restarts the managed external modem CLI subprocess for a CLA.
    pub async fn restart_modem(&self, name: &str) -> Result<Option<u32>, String> {
        let sup = {
            let mut guard = self.managed_clas.write().await;
            let entry = guard
                .get_mut(name)
                .ok_or_else(|| format!("CLA '{name}' not found"))?;
            let sup = entry
                .modem_supervisor
                .clone()
                .ok_or_else(|| "No managed modem process configured for this CLA".to_string())?;
            entry.state = ClaOperationalState::ModemStarting;
            entry.error_detail = None;
            sup
        };
        sup.restart().await
    }

    /// Sends a generic KISS `SetHardware (0x06)` or timing command to a CLA.
    pub async fn apply_kiss_hardware(
        &self,
        name: &str,
        req: KissHardwareRequest,
    ) -> Result<(), String> {
        let handle = {
            let guard = self.managed_clas.read().await;
            let entry = guard
                .get(name)
                .ok_or_else(|| format!("CLA '{name}' not found"))?;
            entry
                .runtime_handle
                .clone()
                .ok_or_else(|| "CLA is not active".to_string())?
        };
        handle.apply_kiss_hardware(req).await
    }

    /// Sends a sanitized raw TNC command to a CLA and logs `[CMD]` to its console.
    pub async fn send_raw_command(&self, name: &str, command: &str) -> Result<(), String> {
        let trimmed = command.trim();
        if trimmed.is_empty() || trimmed.len() > 128 {
            return Err("Command must be 1..=128 characters".to_string());
        }
        if !trimmed.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
            return Err("Command contains disallowed control characters".to_string());
        }
        let (handle, console) = {
            let guard = self.managed_clas.read().await;
            let entry = guard
                .get(name)
                .ok_or_else(|| format!("CLA '{name}' not found"))?;
            let h = entry
                .runtime_handle
                .clone()
                .ok_or_else(|| "CLA is not active".to_string())?;
            (h, entry.console.clone())
        };
        console.push(name, "CMD", trimmed).await;
        handle.send_raw_command(trimmed).await
    }

    /// Creates or updates a CLA configuration, enforcing soft session lock on active sessions
    /// and unregistering existing CLA before re-registering on BPA.
    pub async fn upsert_cla(
        &self,
        cfg: ClaConfig,
        is_create: bool,
        persist: bool,
    ) -> Result<(), (u16, String)> {
        let _mutation_guard = self.mutation_lock.lock().await;
        let name = cfg.name.clone();
        let mut only_aliases_or_peers = false;
        {
            let guard = self.managed_clas.read().await;
            if is_create && guard.contains_key(&name) {
                return Err((409, format!("CLA '{name}' already exists")));
            }
            if !is_create {
                let existing = guard
                    .get(&name)
                    .ok_or_else(|| (404, format!("CLA '{name}' not found")))?;
                if existing.state.is_config_network_locked() {
                    let mut old_norm = serde_json::to_value(&existing.config).map_err(|e| {
                        (500, format!("Failed to serialize existing CLA config: {e}"))
                    })?;
                    let mut new_norm = serde_json::to_value(&cfg)
                        .map_err(|e| (400, format!("Failed to serialize CLA config: {e}")))?;
                    if let (Some(o), Some(n)) = (old_norm.as_object_mut(), new_norm.as_object_mut())
                    {
                        o.remove("aliases");
                        n.remove("aliases");
                        o.remove("peers");
                        n.remove("peers");
                        o.remove("advertise");
                        n.remove("advertise");
                        o.remove("disabled-peers");
                        n.remove("disabled-peers");
                    }
                    if old_norm != new_norm {
                        return Err((
                            409,
                            "SESSION_ACTIVE_LOCK: End the active session before changing network ports or CLA engine".to_string(),
                        ));
                    }
                    only_aliases_or_peers = true;
                }
            }
        }

        if only_aliases_or_peers {
            let (updated_config, clas_to_persist) = if persist {
                let order = self.cla_order.read().await;
                let guard = self.managed_clas.read().await;
                let existing = guard
                    .get(&name)
                    .ok_or_else(|| (404, format!("CLA '{name}' not found")))?;
                let updated = Self::apply_live_aliases_and_peers(&existing.config, &cfg);
                let mut list = Vec::with_capacity(guard.len());
                let mut included_target = false;
                for n in order.iter() {
                    if n == &name {
                        list.push(updated.clone());
                        included_target = true;
                    } else if let Some(entry) = guard.get(n) {
                        list.push(entry.config.clone());
                    }
                }
                if !included_target {
                    list.push(updated.clone());
                }
                (updated, Some(list))
            } else {
                let guard = self.managed_clas.read().await;
                let existing = guard
                    .get(&name)
                    .ok_or_else(|| (404, format!("CLA '{name}' not found")))?;
                (
                    Self::apply_live_aliases_and_peers(&existing.config, &cfg),
                    None,
                )
            };

            // Persist-first (ADR 0026): abort without mutating runtime state or notifying observers on I/O failure.
            if let Some(clas) = clas_to_persist {
                self.persist_clas_if_configured(clas)
                    .await
                    .map_err(|e| (500, e))?;
            }

            let (
                cla_type_name,
                effective_aliases,
                gate_observer,
                removed_peers,
                newly_disabled_peers,
            ) = {
                let mut guard = self.managed_clas.write().await;
                let existing = guard
                    .get_mut(&name)
                    .ok_or_else(|| (404, format!("CLA '{name}' not found")))?;

                let existing_peers = std::mem::take(&mut existing.peers);
                let sync = sync_peers_for_live_edit(
                    &existing.config.cla_type,
                    &updated_config.cla_type,
                    existing_peers,
                    existing.active_peer.as_deref(),
                );

                existing.config = updated_config;
                existing.peers = sync.peers;

                let cla_type_name = existing.config.cla_type.type_name().to_string();
                let effective_aliases = existing.config.effective_aliases();
                let gate_observer = existing.lifecycle_gate.as_ref().and_then(|g| g.observer());

                (
                    cla_type_name,
                    effective_aliases,
                    gate_observer,
                    sync.removed_peers,
                    sync.newly_disabled_peers,
                )
            };

            // Perform async peer teardown and manager-table cleanup outside the managed_clas lock.
            for (peer_key, should_disconnect) in newly_disabled_peers {
                if should_disconnect {
                    self.disconnect_peer_session(&name, &peer_key).await;
                }
                self.set_status_by_key(&peer_key, PeerConnectionStatus::Disconnected)
                    .await;
            }
            self.cleanup_removed_peers(&name, removed_peers).await;

            // Notify registered PeerObserver(s) outside locks so RegoRoutingEngine immediately
            // picks up updated cla_aliases without restarting the CLA.
            let manager_observer = self.peer_observer.read().await.clone();
            if let Some(ref obs) = gate_observer {
                obs.on_cla_registered(&name, &cla_type_name, &effective_aliases);
            }
            if let Some(ref obs) = manager_observer {
                let already_notified = gate_observer
                    .as_ref()
                    .is_some_and(|g| std::ptr::addr_eq(Arc::as_ptr(g), Arc::as_ptr(obs)));
                if !already_notified {
                    obs.on_cla_registered(&name, &cla_type_name, &effective_aliases);
                }
            }

            return Ok(());
        }

        // Unregister existing CLA BEFORE re-registering on Hardy BPA (avoids AlreadyExists).
        if !is_create {
            let (old_handle, old_modem, old_cancel, old_coord) = {
                let mut guard = self.managed_clas.write().await;
                if let Some(e) = guard.get_mut(&name) {
                    (
                        e.runtime_handle.take(),
                        e.modem_supervisor.take(),
                        e.cancel_tx.take(),
                        e.coordinator_cmd.take(),
                    )
                } else {
                    (None, None, None, None)
                }
            };
            if let Some(cmd) = old_coord {
                let _ = cmd.send(CoordinatorCommand::PauseByUser).await;
            }
            if let Some(tx) = old_cancel {
                let _ = tx.send(true);
            }
            if let Some(h) = old_handle {
                h.shutdown_and_unregister().await;
            }
            if let Some(m) = old_modem {
                m.stop().await;
            }
            self.release_cat_supervisor(&name).await;
        }

        let mut entry = ManagedClaEntry::from_config(cfg.clone());
        let factory_opt = self.engine_factory.read().await.clone();
        if let Some(factory) = factory_opt {
            let root_cs = self.root_callsign.read().await.clone();
            match factory.build_and_register(&cfg, root_cs.as_deref()).await {
                Ok(built) => {
                    entry.runtime_handle = Some(built.runtime_handle);
                    entry.coordinator_cmd = built.coordinator_cmd;
                    entry.coordinator_cmds = built.coordinator_cmds;
                    entry.coordinator_status = built.coordinator_status;
                    entry.modem_supervisor = built.modem_supervisor;
                    entry.cat_supervisor = built.cat_supervisor;
                    entry.cat_rx = built.cat_rx;
                    entry.cancel_tx = built.cancel_tx;
                    entry.lifecycle_gate = built.lifecycle_gate;
                    if let Some(err) = built.initial_error {
                        entry.state = ClaOperationalState::Error;
                        entry.error_detail = Some(err);
                    } else if !cfg.enabled {
                        entry.state = ClaOperationalState::Disabled;
                    } else if entry.state == ClaOperationalState::ModemStarting {
                        entry.state = if cfg.is_scheduled_or_oneshot() {
                            ClaOperationalState::IdleScheduled
                        } else {
                            ClaOperationalState::IdleManual
                        };
                    }
                }
                Err(e) => {
                    entry.state = ClaOperationalState::Error;
                    entry.error_detail = Some(e.to_string());
                }
            }
        }

        self.register_managed_cla(entry).await;
        if persist {
            self.persist_if_configured().await.map_err(|e| (500, e))?;
        }
        Ok(())
    }

    /// Deletes a CLA, unregisters it from BPA, and persists removal.
    pub async fn delete_cla(&self, name: &str) -> Result<(), String> {
        let _mutation_guard = self.mutation_lock.lock().await;
        let removed = {
            let mut guard = self.managed_clas.write().await;
            guard.remove(name)
        };
        let Some(entry) = removed else {
            return Err(format!("CLA '{name}' not found"));
        };
        self.cla_order.write().await.retain(|n| n != name);
        if let Some(cmd) = entry.coordinator_cmd {
            let _ = cmd.send(CoordinatorCommand::PauseByUser).await;
        }
        if let Some(tx) = entry.cancel_tx {
            let _ = tx.send(true);
        }
        if let Some(h) = entry.runtime_handle {
            h.shutdown_and_unregister().await;
        }
        if let Some(sup) = entry.modem_supervisor {
            sup.stop().await;
        }
        self.release_cat_supervisor(name).await;
        self.prune_local_trusted_processes(&entry.config).await;
        self.persist_if_configured().await?;
        Ok(())
    }

    /// Removes any [`TrustedProcessKey`] entries associated with `removed_cfg` that are no
    /// longer referenced by any remaining CLA in `managed_clas`.
    async fn prune_local_trusted_processes(&self, removed_cfg: &ClaConfig) {
        let mut candidates = Vec::new();
        if let Some(ref m) = removed_cfg.modem_process {
            candidates.push(TrustedProcessKey::from_config(m));
        }
        if let Some(ref c) = removed_cfg.cat_control
            && let Some(ref p) = c.process
        {
            candidates.push(TrustedProcessKey::from_config(p));
        }
        if candidates.is_empty() {
            return;
        }
        let still_used: HashSet<TrustedProcessKey> = {
            let guard = self.managed_clas.read().await;
            let mut used = HashSet::new();
            for entry in guard.values() {
                if let Some(ref m) = entry.config.modem_process {
                    used.insert(TrustedProcessKey::from_config(m));
                }
                if let Some(ref c) = entry.config.cat_control
                    && let Some(ref p) = c.process
                {
                    used.insert(TrustedProcessKey::from_config(p));
                }
            }
            used
        };
        let mut trusted = self.local_trusted_processes.write().await;
        for key in candidates {
            if !still_used.contains(&key) {
                trusted.remove(&key);
            }
        }
    }

    fn apply_live_aliases_and_peers(existing: &ClaConfig, incoming: &ClaConfig) -> ClaConfig {
        let mut updated = existing.clone();
        updated.aliases = incoming.aliases.clone();
        updated.advertise = incoming.advertise;
        match (&mut updated.cla_type, &incoming.cla_type) {
            (
                crate::config::cla::ClaType::MercuryArq(old_m),
                crate::config::cla::ClaType::MercuryArq(new_m),
            ) => {
                old_m.peers = new_m.peers.clone();
            }
            (
                crate::config::cla::ClaType::TcpClv4(old_t),
                crate::config::cla::ClaType::TcpClv4(new_t),
            ) => {
                old_t.peers = new_t.peers.clone();
                old_t.disabled_peers = new_t
                    .disabled_peers
                    .iter()
                    .filter(|d| {
                        old_t
                            .peers
                            .as_ref()
                            .is_some_and(|list| list.iter().any(|p| p.eq_ignore_ascii_case(d)))
                    })
                    .cloned()
                    .collect();
            }
            (
                crate::config::cla::ClaType::Other {
                    config: old_cfg, ..
                },
                crate::config::cla::ClaType::Other {
                    config: new_cfg, ..
                },
            ) => {
                if let (Some(o_obj), Some(n_obj)) = (old_cfg.as_object_mut(), new_cfg.as_object()) {
                    match n_obj.get("peers") {
                        Some(p) => {
                            o_obj.insert("peers".to_string(), p.clone());
                        }
                        None => {
                            o_obj.remove("peers");
                        }
                    }
                }
            }
            _ => {}
        }
        updated
    }

    async fn cleanup_removed_peers(&self, cla_name: &str, removed_peers: Vec<(String, bool)>) {
        if removed_peers.is_empty() {
            return;
        }
        for (key, should_disconnect) in &removed_peers {
            if *should_disconnect {
                self.disconnect_peer_session(cla_name, key).await;
            }
        }
        let (still_referenced, still_referenced_addrs): (HashSet<String>, HashSet<SocketAddr>) = {
            let guard = self.managed_clas.read().await;
            let mut names = HashSet::new();
            let mut addrs = HashSet::new();
            for entry in guard.values() {
                for key in entry.peers.keys() {
                    names.insert(key.to_ascii_lowercase());
                    if let Ok(addr) = key.parse::<SocketAddr>() {
                        addrs.insert(addr);
                    }
                }
            }
            (names, addrs)
        };
        let orphan_keys: Vec<String> = removed_peers
            .into_iter()
            .map(|(k, _)| k)
            .filter(|k| {
                !still_referenced.contains(&k.to_ascii_lowercase())
                    && k.parse::<SocketAddr>()
                        .ok()
                        .is_none_or(|a| !still_referenced_addrs.contains(&a))
            })
            .collect();
        if orphan_keys.is_empty() {
            return;
        }
        {
            let mut guard = self.contact_peers.write().await;
            guard.retain(|p| {
                !orphan_keys
                    .iter()
                    .any(|k| p.callsign.eq_ignore_ascii_case(k))
            });
        }
        let orphan_addrs: HashSet<SocketAddr> = orphan_keys
            .iter()
            .filter_map(|k| k.parse::<SocketAddr>().ok())
            .filter(|a| !still_referenced_addrs.contains(a))
            .collect();
        if !orphan_addrs.is_empty() {
            {
                let mut guard = self.tcp_peers.write().await;
                guard.retain(|(_, addr)| !orphan_addrs.contains(addr));
            }
            {
                let mut locks = self.tcp_dial_locks.write().await;
                locks.retain(|addr, _| !orphan_addrs.contains(addr));
            }
        }
        {
            let mut st = self.statuses.write().await;
            st.retain(|k, _| {
                !orphan_keys.iter().any(|ok| k.eq_ignore_ascii_case(ok))
                    && k.parse::<SocketAddr>()
                        .ok()
                        .is_none_or(|a| !orphan_addrs.contains(&a))
            });
        }
    }

    async fn persist_if_configured(&self) -> Result<(), String> {
        let _persist_guard = self.persist_lock.lock().await;
        let Some(path) = self.config_path.read().await.clone() else {
            return Ok(());
        };
        let clas = self.current_clas_config().await;
        Self::write_clas_atomic(path, clas).await
    }

    async fn persist_clas_if_configured(&self, clas: Vec<ClaConfig>) -> Result<(), String> {
        let _persist_guard = self.persist_lock.lock().await;
        let Some(path) = self.config_path.read().await.clone() else {
            return Ok(());
        };
        Self::write_clas_atomic(path, clas).await
    }

    async fn write_clas_atomic(path: PathBuf, clas: Vec<ClaConfig>) -> Result<(), String> {
        let _write_guard = crate::config::HamConfig::config_write_lock().lock().await;
        tokio::task::spawn_blocking(move || {
            crate::config::HamConfig::persist_clas_atomic(&path, &clas)
        })
        .await
        .map_err(|e| format!("Persistence task panicked: {e}"))?
        .map_err(|e| {
            warn!("Failed to persist CLAs: {e}");
            format!("Failed to persist CLA configuration: {e}")
        })
    }

    async fn persist_cla_enabled_if_configured(
        &self,
        cla_name: &str,
        enabled: bool,
    ) -> Result<(), String> {
        let _persist_guard = self.persist_lock.lock().await;
        let path_opt = self.config_path.read().await.clone();
        let Some(path) = path_opt else {
            return Ok(());
        };
        let mut fallback_clas = self.current_clas_config().await;
        for c in &mut fallback_clas {
            if c.name == cla_name {
                c.enabled = enabled;
            }
        }
        let cla_owned = cla_name.to_string();
        let _write_guard = crate::config::HamConfig::config_write_lock().lock().await;
        tokio::task::spawn_blocking(
            move || match crate::config::HamConfig::patch_cla_enabled_atomic(
                &path, &cla_owned, enabled,
            ) {
                Ok(()) => Ok(()),
                Err(e) if path.exists() && e.to_string().contains("not found in") => {
                    crate::config::HamConfig::persist_clas_atomic(&path, &fallback_clas)
                }
                Err(e) => Err(e),
            },
        )
        .await
        .map_err(|e| format!("Persistence task panicked: {e}"))?
        .map_err(|e| {
            warn!("Failed to persist CLA enabled state: {e}");
            format!("Failed to persist CLA enabled state: {e}")
        })
    }

    async fn persist_peer_enabled_if_configured(
        &self,
        cla_name: &str,
        peer_id: &str,
        enabled: bool,
    ) -> Result<(), String> {
        let _persist_guard = self.persist_lock.lock().await;
        let path_opt = self.config_path.read().await.clone();
        let Some(path) = path_opt else {
            return Ok(());
        };
        let cla_owned = cla_name.to_string();
        let peer_owned = peer_id.to_string();
        let _write_guard = crate::config::HamConfig::config_write_lock().lock().await;
        tokio::task::spawn_blocking(move || {
            crate::config::HamConfig::patch_peer_enabled_atomic(
                &path,
                &cla_owned,
                &peer_owned,
                enabled,
            )
        })
        .await
        .map_err(|e| format!("Persistence task panicked: {e}"))?
        .map_err(|e| {
            warn!("Failed to persist peer enabled state: {e}");
            format!("Failed to persist peer enabled state: {e}")
        })
    }

    /// Registers a TCPCLv4 instance with a remote peer socket address, replacing any stale entry for `addr`.
    pub async fn register_tcp_peer(&self, cla: Arc<hardy_tcpclv4::Tcpclv4>, addr: SocketAddr) {
        let mut guard = self.tcp_peers.write().await;
        guard.retain(|(_, existing_addr)| *existing_addr != addr);
        guard.push((cla, addr));

        let key = addr.to_string();
        let mut st = self.statuses.write().await;
        st.entry(key.clone()).or_insert_with(|| PeerStatusInfo {
            address: key,
            status: PeerConnectionStatus::Disconnected,
            last_attempt_at: None,
        });
    }

    /// Removes all `tcp_peers` entries associated with a shutting-down TCPCLv4 CLA instance,
    /// along with any tracked peer statuses and dial locks no longer referenced by any remaining CLA.
    pub async fn unregister_tcp_cla(&self, cla: &Arc<hardy_tcpclv4::Tcpclv4>) {
        let (removed_addrs, remaining_addrs): (Vec<SocketAddr>, HashSet<SocketAddr>) = {
            let mut guard = self.tcp_peers.write().await;
            let mut removed = Vec::new();
            guard.retain(|(existing_cla, addr)| {
                if Arc::ptr_eq(existing_cla, cla) {
                    removed.push(*addr);
                    false
                } else {
                    true
                }
            });
            let remaining = guard.iter().map(|(_, addr)| *addr).collect();
            (removed, remaining)
        };
        if !removed_addrs.is_empty() {
            {
                let mut st = self.statuses.write().await;
                for addr in &removed_addrs {
                    if !remaining_addrs.contains(addr) {
                        st.remove(&addr.to_string());
                    }
                }
            }
            let mut locks = self.tcp_dial_locks.write().await;
            locks.retain(|addr, _| remaining_addrs.contains(addr));
        }
    }

    /// Registers a [`ContactExecutionEndpoint`] (such as Mercury Connected ARQ) for a peer callsign,
    /// replacing any stale entry for the same callsign.
    pub async fn register_contact_peer(
        &self,
        callsign: String,
        node_id: Option<NodeId>,
        endpoint: Arc<dyn ContactExecutionEndpoint>,
    ) {
        let normalized = callsign.trim().to_uppercase();
        let mut guard = self.contact_peers.write().await;
        guard.retain(|p| p.callsign != normalized);
        guard.push(RegisteredContactPeer {
            callsign: normalized.clone(),
            node_id,
            endpoint,
        });

        let mut st = self.statuses.write().await;
        st.entry(normalized.clone())
            .or_insert_with(|| PeerStatusInfo {
                address: normalized,
                status: PeerConnectionStatus::Disconnected,
                last_attempt_at: None,
            });
    }

    /// Removes all `contact_peers` entries associated with a shutting-down [`ContactExecutionEndpoint`],
    /// along with their tracked peer statuses.
    pub async fn unregister_contact_endpoint(&self, endpoint: &Arc<dyn ContactExecutionEndpoint>) {
        let removed_keys: Vec<String> = {
            let mut guard = self.contact_peers.write().await;
            let mut removed = Vec::new();
            guard.retain(|p| {
                if std::ptr::addr_eq(Arc::as_ptr(&p.endpoint), Arc::as_ptr(endpoint)) {
                    removed.push(p.callsign.clone());
                    false
                } else {
                    true
                }
            });
            removed
        };
        if !removed_keys.is_empty() {
            let mut st = self.statuses.write().await;
            for key in removed_keys {
                st.remove(&key);
            }
        }
    }

    /// Sets opportunistic manual window tracking for a managed CLA and returns its generation ID.
    pub async fn set_opportunistic_window(
        &self,
        cla_name: &str,
        peer: Option<String>,
        duration: Option<Duration>,
        until_drained: bool,
    ) -> u64 {
        let mut guard = self.managed_clas.write().await;
        if let Some(entry) = guard.get_mut(cla_name) {
            entry.manual_window_gen = entry.manual_window_gen.wrapping_add(1);
            entry.manual_window_deadline = duration.map(|d| Instant::now() + d);
            entry.manual_window_until_drained = until_drained;
            entry.manual_window_peer = peer;
            return entry.manual_window_gen;
        }
        0
    }

    /// Clears opportunistic manual window tracking only if `expected_gen` matches the active generation.
    pub async fn clear_opportunistic_window(&self, cla_name: &str, expected_gen: u64) {
        let mut guard = self.managed_clas.write().await;
        if let Some(entry) = guard.get_mut(cla_name)
            && entry.manual_window_gen == expected_gen
        {
            entry.manual_window_deadline = None;
            entry.manual_window_until_drained = false;
            entry.manual_window_peer = None;
        }
    }

    fn sync_entry_peer_status(
        entry: &mut ManagedClaEntry,
        key: &str,
        status: PeerConnectionStatus,
        now: &str,
    ) -> Option<String> {
        if let Some(canonical_key) = Self::find_peer_key(entry, key)
            && let Some(peer) = entry.peers.get_mut(&canonical_key)
        {
            peer.status = status;
            peer.last_attempt_at = Some(now.to_string());
            match status {
                PeerConnectionStatus::Connected => {
                    peer.retry_attempt = 0;
                    peer.next_retry_in_sec = None;
                    peer.last_error = None;
                    if peer.connected_since_ms.is_none() {
                        peer.connected_since_ms = Some(now_epoch_ms());
                    }
                }
                PeerConnectionStatus::Connecting | PeerConnectionStatus::Disconnected => {
                    peer.connected_since_ms = None;
                }
            }
            return Some(canonical_key);
        }
        None
    }

    /// Updates per-peer runtime dial/backoff/error state on a managed CLA and syncs `self.statuses`.
    /// If `peer_id` is an ad-hoc peer not present in `config.peers`, it is tracked in `entry.peers`
    /// with a bounded retention cap (max 12 disconnected ad-hoc peers per CLA).
    #[allow(clippy::too_many_arguments)]
    pub async fn update_peer_runtime_state(
        &self,
        cla_name: &str,
        peer_id: &str,
        status: PeerConnectionStatus,
        retry_attempt: Option<u32>,
        next_retry_in_sec: Option<Option<u64>>,
        last_error: Option<Option<String>>,
    ) {
        const MAX_DISCONNECTED_ADHOC_PEERS: usize = 12;
        let now = now_iso();
        let (canonical_key, evicted_keys) = {
            let mut guard = self.managed_clas.write().await;
            if let Some(entry) = guard.get_mut(cla_name) {
                let key =
                    Self::find_peer_key(entry, peer_id).unwrap_or_else(|| peer_id.to_string());
                let peer = entry
                    .peers
                    .entry(key.clone())
                    .or_insert_with(|| ManagedPeerEntry::new(key.clone(), true));
                peer.status = status;
                peer.last_attempt_at = Some(now.clone());
                if let Some(attempt) = retry_attempt {
                    peer.retry_attempt = attempt;
                }
                if let Some(next_sec) = next_retry_in_sec {
                    peer.next_retry_in_sec = next_sec;
                }
                if let Some(err) = last_error {
                    peer.last_error = err;
                }
                match status {
                    PeerConnectionStatus::Connected => {
                        peer.retry_attempt = 0;
                        peer.next_retry_in_sec = None;
                        peer.last_error = None;
                        if peer.connected_since_ms.is_none() {
                            peer.connected_since_ms = Some(now_epoch_ms());
                        }
                    }
                    PeerConnectionStatus::Connecting | PeerConnectionStatus::Disconnected => {
                        peer.connected_since_ms = None;
                    }
                }

                // Bound disconnected ad-hoc peers so repeated ad-hoc dials cannot grow memory unboundedly
                let configured_lower: HashSet<String> =
                    configured_peers_from_cla_type(&entry.config.cla_type)
                        .into_iter()
                        .map(|(id, _)| id.to_ascii_lowercase())
                        .collect();
                let mut disconnected_adhoc: Vec<(String, String)> = entry
                    .peers
                    .iter()
                    .filter(|(k, p)| {
                        !configured_lower.contains(&k.to_ascii_lowercase())
                            && p.status == PeerConnectionStatus::Disconnected
                            && !k.eq_ignore_ascii_case(&key)
                    })
                    .map(|(k, p)| (p.last_attempt_at.clone().unwrap_or_default(), k.clone()))
                    .collect();
                let mut evicted = Vec::new();
                if disconnected_adhoc.len() > MAX_DISCONNECTED_ADHOC_PEERS {
                    disconnected_adhoc.sort();
                    let to_remove = disconnected_adhoc.len() - MAX_DISCONNECTED_ADHOC_PEERS;
                    for (_, evict_key) in disconnected_adhoc.into_iter().take(to_remove) {
                        entry.peers.remove(&evict_key);
                        evicted.push(evict_key);
                    }
                }
                (key, evicted)
            } else {
                (peer_id.to_string(), Vec::new())
            }
        };
        let mut st = self.statuses.write().await;
        for evict_key in evicted_keys {
            st.remove(&evict_key);
        }
        st.insert(
            canonical_key.clone(),
            PeerStatusInfo {
                address: canonical_key,
                status,
                last_attempt_at: Some(now),
            },
        );
    }

    /// Updates the connection status for a peer identified by key string.
    /// Acquires `managed_clas` before `statuses` to match `update_peer_runtime_state` lock ordering.
    async fn set_status_by_key(&self, key: &str, status: PeerConnectionStatus) {
        let now = now_iso();
        let canonical_key = {
            let mut guard = self.managed_clas.write().await;
            let mut matched = None;
            for entry in guard.values_mut() {
                if let Some(canon) = Self::sync_entry_peer_status(entry, key, status, &now)
                    && matched.is_none()
                {
                    matched = Some(canon);
                }
            }
            matched.unwrap_or_else(|| key.to_string())
        };
        let mut st = self.statuses.write().await;
        st.insert(
            canonical_key.clone(),
            PeerStatusInfo {
                address: canonical_key,
                status,
                last_attempt_at: Some(now),
            },
        );
    }

    /// Updates the connection status for a TCPCL peer.
    pub async fn set_peer_status(&self, addr: SocketAddr, status: PeerConnectionStatus) {
        self.set_status_by_key(&addr.to_string(), status).await;
    }

    async fn tcp_dial_lock(&self, addr: SocketAddr) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.tcp_dial_locks.write().await;
        guard
            .entry(addr)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    async fn reconcile_tcp_status(
        &self,
        cla: &Arc<hardy_tcpclv4::Tcpclv4>,
        addr: &SocketAddr,
    ) -> bool {
        let live = cla.is_connected(addr);
        let cached = {
            let st = self.statuses.read().await;
            st.get(&addr.to_string()).map(|info| info.status)
        };
        if live && cached != Some(PeerConnectionStatus::Connected) {
            self.set_peer_status(*addr, PeerConnectionStatus::Connected)
                .await;
        } else if !live && cached == Some(PeerConnectionStatus::Connected) {
            self.set_peer_status(*addr, PeerConnectionStatus::Disconnected)
                .await;
        }
        live
    }

    /// Checks if a peer is currently connected, preferring live TCPCLv4 session
    /// state for registered TCP peers and reconciling cached status on drift.
    pub async fn is_peer_connected(&self, addr: &SocketAddr) -> bool {
        let matched_cla = {
            let guard = self.tcp_peers.read().await;
            guard
                .iter()
                .find(|(_, peer_addr)| peer_addr == addr)
                .map(|(cla, _)| cla.clone())
        };

        if let Some(cla) = matched_cla {
            return self.reconcile_tcp_status(&cla, addr).await;
        }

        let st = self.statuses.read().await;
        st.get(&addr.to_string())
            .map(|info| info.status == PeerConnectionStatus::Connected)
            .unwrap_or(false)
    }

    async fn reconcile_all_tcp_statuses(&self) {
        let tcp_snapshot: Vec<RegisteredTcpPeer> = self.tcp_peers.read().await.clone();
        for (cla, addr) in tcp_snapshot {
            let _ = self.reconcile_tcp_status(&cla, &addr).await;
        }
    }

    /// Returns a list of all tracked peer statuses, reconciling TCPCLv4 peers
    /// against their live session state so dropped peers never appear `Connected`.
    pub async fn list_peer_statuses(&self) -> Vec<PeerStatusInfo> {
        self.reconcile_all_tcp_statuses().await;
        let st = self.statuses.read().await;
        st.values().cloned().collect()
    }

    /// Initiates a serialized TCPCLv4 connection to `addr` on `cla`, skipping
    /// the dial if a live session already exists.
    ///
    /// When `update_status` is `false`, `ClaManager` peer status updates are omitted
    /// so an outer retry loop (`retry_until_deadline`) owns `Connecting`/`Disconnected` transitions.
    pub async fn connect_tcp_peer_with_status(
        &self,
        cla: &Arc<hardy_tcpclv4::Tcpclv4>,
        addr: SocketAddr,
        update_status: bool,
    ) -> anyhow::Result<bool> {
        if self.is_peer_silenced_by_addr(&addr.to_string()).await {
            anyhow::bail!("TCPCL peer {} is disabled or paused", addr);
        }

        let dial_lock = self.tcp_dial_lock(addr).await;
        let _dial_guard = dial_lock.lock().await;

        if cla.is_connected(&addr) {
            tracing::debug!(
                "TCPCL peer {} already has an active session; skipping duplicate dial",
                addr
            );
            if update_status {
                self.set_peer_status(addr, PeerConnectionStatus::Connected)
                    .await;
            }
            return Ok(false);
        }

        info!("Connection attempt initiated for TCPCL peer {}", addr);
        if update_status {
            self.set_peer_status(addr, PeerConnectionStatus::Connecting)
                .await;
        }

        match cla.connect(&addr).await {
            Ok(()) => {
                info!("TCPCL connection to {} established successfully", addr);
                if update_status {
                    self.set_peer_status(addr, PeerConnectionStatus::Connected)
                        .await;
                }
                Ok(true)
            }
            Err(e) => {
                warn!("TCPCL connection to {} failed: {}", addr, e);
                if update_status {
                    self.set_peer_status(addr, PeerConnectionStatus::Disconnected)
                        .await;
                }
                anyhow::bail!("TCPCL connection to {} failed: {e}", addr);
            }
        }
    }

    /// Initiates a serialized TCPCLv4 connection to `addr` on `cla`, skipping
    /// the dial if a live session already exists.
    ///
    /// Returns `Ok(true)` if a new session was established, or `Ok(false)` if
    /// a live session was already present.
    pub async fn connect_tcp_peer(
        &self,
        cla: &Arc<hardy_tcpclv4::Tcpclv4>,
        addr: SocketAddr,
    ) -> anyhow::Result<bool> {
        self.connect_tcp_peer_with_status(cla, addr, true).await
    }

    /// Initiates an active connection attempt to a specified peer address or callsign.
    pub async fn connect_peer(&self, peer_str: &str) -> anyhow::Result<()> {
        let target_str = peer_str.trim();

        let matched_tcp = {
            let guard = self.tcp_peers.read().await;
            guard
                .iter()
                .find(|(_, addr)| {
                    addr.to_string() == target_str
                        || target_str
                            .parse::<SocketAddr>()
                            .map(|a| a == *addr)
                            .unwrap_or(false)
                })
                .cloned()
        };

        if let Some((cla, addr)) = matched_tcp {
            self.connect_tcp_peer(&cla, addr).await?;
            return Ok(());
        }

        let matched_contact = {
            let guard = self.contact_peers.read().await;
            guard
                .iter()
                .find(|p| {
                    p.callsign.eq_ignore_ascii_case(target_str)
                        || p.node_id
                            .as_ref()
                            .is_some_and(|n| n.to_string() == target_str)
                })
                .cloned()
        };

        if let Some(peer) = matched_contact {
            if self.is_peer_silenced_by_addr(&peer.callsign).await {
                anyhow::bail!("Contact peer {} is disabled or paused", peer.callsign);
            }
            info!(
                "Connection attempt initiated for contact peer {}",
                peer.callsign
            );
            self.set_status_by_key(&peer.callsign, PeerConnectionStatus::Connecting)
                .await;

            match peer
                .endpoint
                .start_contact(&peer.callsign, peer.node_id.as_ref())
                .await
            {
                Ok(()) => {
                    info!(
                        "Contact connection to {} established successfully",
                        peer.callsign
                    );
                    self.set_status_by_key(&peer.callsign, PeerConnectionStatus::Connected)
                        .await;
                    return Ok(());
                }
                Err(e) => {
                    warn!("Contact connection to {} failed: {}", peer.callsign, e);
                    self.set_status_by_key(&peer.callsign, PeerConnectionStatus::Disconnected)
                        .await;
                    anyhow::bail!("Connection to {} failed: {e}", peer.callsign);
                }
            }
        }

        let matched_managed = {
            let guard = self.managed_clas.read().await;
            guard.iter().find_map(|(cla_name, entry)| {
                if let Some(canon) = Self::find_peer_key(entry, target_str) {
                    return Some((cla_name.clone(), canon));
                }
                configured_peers_from_cla_type(&entry.config.cla_type)
                    .into_iter()
                    .find(|(id, _)| id.eq_ignore_ascii_case(target_str))
                    .map(|(id, _)| (cla_name.clone(), id))
            })
        };

        if let Some((cla_name, canonical_peer)) = matched_managed {
            self.open_window(
                &cla_name,
                Some(canonical_peer),
                Duration::from_secs(600),
                false,
            )
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
            return Ok(());
        }

        anyhow::bail!("No configured CLA adapter found for peer '{}'", target_str)
    }

    /// Attaches the persistent [`crate::heard_store::HeardStore`] to this manager.
    pub async fn set_heard_store(&self, store: Arc<crate::heard_store::HeardStore>) {
        *self.heard_store.write().await = Some(store);
    }

    /// Returns the attached [`crate::heard_store::HeardStore`], if initialized.
    pub async fn heard_store(&self) -> Option<Arc<crate::heard_store::HeardStore>> {
        self.heard_store.read().await.clone()
    }

    /// Records a heard-station observation if a [`crate::heard_store::HeardStore`] is attached.
    pub async fn record_heard(&self, obs: crate::heard_store::HeardObservation) {
        if let Some(store) = self.heard_store().await {
            match tokio::task::spawn_blocking(move || store.record(obs)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => warn!("Failed to record heard observation: {e}"),
                Err(e) => warn!("Heard observation task failed: {e}"),
            }
        }
    }

    /// Returns a read-only snapshot of all managed CLAs, their aliases, schedules, and declared peers.
    pub async fn atlas_cla_snapshot(&self) -> Vec<AtlasClaSummary> {
        let order = self.cla_order.read().await;
        let entries = self.managed_clas.read().await;

        let mut out = Vec::with_capacity(entries.len());
        let mut seen = std::collections::HashSet::with_capacity(entries.len());

        let mut push_entry = |name: &str, entry: &ManagedClaEntry| {
            let coord = entry
                .coordinator_status
                .as_ref()
                .map(|rx| rx.borrow().clone());
            let configured_peers = extract_configured_peers(&entry.config.cla_type);
            out.push(AtlasClaSummary {
                name: name.to_string(),
                cla_type: entry.config.cla_type.type_name().to_string(),
                advertise: entry.config.advertise,
                effective_aliases: entry.config.effective_aliases(),
                state: entry.state,
                active_peer: entry.active_peer.clone(),
                cla_schedule: entry.config.schedule.clone(),
                coordinator_status: coord,
                configured_peers,
            });
        };

        for name in order.iter() {
            if let Some(entry) = entries.get(name) {
                seen.insert(name.clone());
                push_entry(name, entry);
            }
        }
        for (name, entry) in entries.iter() {
            if !seen.contains(name) {
                push_entry(name, entry);
            }
        }
        out
    }
}

fn configured_peers_from_cla_type(cla_type: &crate::config::cla::ClaType) -> Vec<(String, bool)> {
    match cla_type {
        crate::config::cla::ClaType::MercuryArq(m) => m
            .peers
            .iter()
            .map(|p| (p.callsign.clone(), p.enabled))
            .collect(),
        crate::config::cla::ClaType::TcpClv4(t) => t
            .peers
            .as_ref()
            .map(|list| {
                list.iter()
                    .map(|addr| {
                        let enabled = !t
                            .disabled_peers
                            .iter()
                            .any(|d| d.eq_ignore_ascii_case(addr));
                        (addr.clone(), enabled)
                    })
                    .collect()
            })
            .unwrap_or_default(),
        crate::config::cla::ClaType::Other { cla_type, config } => {
            let norm = cla_type.trim().to_ascii_lowercase();
            if norm == "file-cla" || norm == "file" {
                let Some(map) = config.get("peers").and_then(|v| v.as_object()) else {
                    return Vec::new();
                };
                let mut out: Vec<(String, bool)> = map
                    .keys()
                    .map(|k| k.trim())
                    .filter(|k| !k.is_empty())
                    .map(|k| (k.to_string(), true))
                    .collect();
                out.sort_by(|a, b| a.0.cmp(&b.0));
                return out;
            }
            if !matches!(
                norm.as_str(),
                "cscl-bluetooth" | "bluetooth" | "ltp" | "hqfbp"
            ) {
                return Vec::new();
            }
            let Some(peers) = config.get("peers").and_then(|v| v.as_array()) else {
                return Vec::new();
            };
            peers
                .iter()
                .filter_map(|item| {
                    let obj = item.as_object()?;
                    let id = extract_other_peer_id(&norm, obj)?;
                    let enabled = obj.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
                    Some((id, enabled))
                })
                .collect()
        }
    }
}

struct LivePeerSyncResult {
    peers: HashMap<String, ManagedPeerEntry>,
    removed_peers: Vec<(String, bool)>,
    newly_disabled_peers: Vec<(String, bool)>,
}

fn should_disconnect_peer(
    active_peer: Option<&str>,
    peer_key: &str,
    status: PeerConnectionStatus,
) -> bool {
    match active_peer {
        Some(active) => active.eq_ignore_ascii_case(peer_key),
        None => status != PeerConnectionStatus::Disconnected,
    }
}

fn sync_peers_for_live_edit(
    old_cla_type: &crate::config::cla::ClaType,
    new_cla_type: &crate::config::cla::ClaType,
    mut remaining_old: HashMap<String, ManagedPeerEntry>,
    active_peer: Option<&str>,
) -> LivePeerSyncResult {
    let old_cfg_peers = configured_peers_from_cla_type(old_cla_type);
    let new_cfg_peers = configured_peers_from_cla_type(new_cla_type);
    let mut seen_new = HashSet::with_capacity(new_cfg_peers.len());
    let mut synced = HashMap::with_capacity(new_cfg_peers.len());
    let mut newly_disabled_peers = Vec::new();

    for (peer_id, new_cfg_enabled) in new_cfg_peers {
        if !seen_new.insert(peer_id.to_ascii_lowercase()) {
            continue;
        }
        let old_key = remaining_old
            .keys()
            .find(|k| k.eq_ignore_ascii_case(&peer_id))
            .cloned();
        if let Some(old_k) = old_key
            && let Some(mut prev) = remaining_old.remove(&old_k)
        {
            prev.id = peer_id.clone();
            let old_cfg_enabled = old_cfg_peers
                .iter()
                .find(|(id, _)| id.eq_ignore_ascii_case(&peer_id))
                .map(|(_, en)| *en);
            if old_cfg_enabled != Some(new_cfg_enabled) && prev.enabled != new_cfg_enabled {
                let prev_status = prev.status;
                prev.enabled = new_cfg_enabled;
                if !new_cfg_enabled {
                    prev.status = PeerConnectionStatus::Disconnected;
                    let should_disconnect =
                        should_disconnect_peer(active_peer, &peer_id, prev_status);
                    newly_disabled_peers.push((peer_id.clone(), should_disconnect));
                } else {
                    prev.paused_by_user = false;
                }
            }
            synced.insert(peer_id, prev);
        } else {
            synced.insert(
                peer_id.clone(),
                ManagedPeerEntry::new(peer_id, new_cfg_enabled),
            );
        }
    }

    let removed_peers = remaining_old
        .into_iter()
        .map(|(k, entry)| {
            let should_disconnect = should_disconnect_peer(active_peer, &k, entry.status);
            (k, should_disconnect)
        })
        .collect();

    LivePeerSyncResult {
        peers: synced,
        removed_peers,
        newly_disabled_peers,
    }
}

fn extract_configured_peers(cla_type: &crate::config::cla::ClaType) -> Vec<AtlasConfiguredPeer> {
    use crate::config::cla::ClaType;
    match cla_type {
        ClaType::TcpClv4(cfg) => cfg
            .peers
            .as_ref()
            .map(|peers| {
                peers
                    .iter()
                    .filter_map(|addr| {
                        let trimmed = addr.trim();
                        (!trimmed.is_empty()).then(|| AtlasConfiguredPeer {
                            target: trimmed.to_string(),
                            node_id: None,
                            schedule: None,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default(),
        ClaType::MercuryArq(cfg) => cfg
            .peers
            .iter()
            .filter_map(|p| {
                let trimmed = p.callsign.trim();
                (!trimmed.is_empty()).then(|| AtlasConfiguredPeer {
                    target: trimmed.to_ascii_uppercase(),
                    node_id: Some(p.effective_node_id()),
                    schedule: p.schedule.clone(),
                })
            })
            .collect(),
        ClaType::Other { cla_type, config } => {
            let norm = cla_type.trim().to_ascii_lowercase();
            let is_bluetooth = matches!(norm.as_str(), "cscl-bluetooth" | "bluetooth");
            config
                .get("peers")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| {
                            if let Some(s) = item.as_str() {
                                let trimmed = s.trim();
                                return (!trimmed.is_empty()).then(|| AtlasConfiguredPeer {
                                    target: if is_bluetooth {
                                        trimmed.to_ascii_uppercase()
                                    } else {
                                        trimmed.to_string()
                                    },
                                    node_id: None,
                                    schedule: None,
                                });
                            }
                            let obj = item.as_object()?;
                            let target = extract_other_peer_id(&norm, obj)?;
                            let node_id = obj
                                .get("node-id")
                                .or_else(|| obj.get("node_id"))
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string);
                            let schedule = obj
                                .get("schedule")
                                .and_then(|v| serde_json::from_value(v.clone()).ok());
                            Some(AtlasConfiguredPeer {
                                target,
                                node_id,
                                schedule,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default()
        }
    }
}

fn extract_other_peer_id(
    norm_cla_type: &str,
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Option<String> {
    let str_field = |k: &str| {
        obj.get(k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    if matches!(norm_cla_type, "cscl-bluetooth" | "bluetooth") {
        return str_field("mac")
            .map(|s| s.to_ascii_uppercase())
            .or_else(|| str_field("node-id"))
            .or_else(|| str_field("node_id"));
    }
    str_field("address")
        .or_else(|| str_field("callsign"))
        .or_else(|| str_field("mac").map(|s| s.to_ascii_uppercase()))
        .or_else(|| str_field("node-id"))
        .or_else(|| str_field("node_id"))
        .or_else(|| {
            obj.get("engine-id")
                .or_else(|| obj.get("engine_id"))
                .and_then(|v| {
                    v.as_u64().map(|n| n.to_string()).or_else(|| {
                        v.as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                })
        })
}

fn set_other_cla_peer_enabled(
    cla_type: &str,
    config: &mut serde_json::Value,
    peer_id: &str,
    enabled: bool,
) {
    let norm = cla_type.trim().to_ascii_lowercase();
    let Some(peers) = config.get_mut("peers").and_then(|v| v.as_array_mut()) else {
        return;
    };
    for item in peers.iter_mut() {
        let Some(obj) = item.as_object_mut() else {
            continue;
        };
        if extract_other_peer_id(&norm, obj).is_some_and(|id| id.eq_ignore_ascii_case(peer_id)) {
            obj.insert("enabled".to_string(), serde_json::Value::Bool(enabled));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hardy_bpa::async_trait;

    struct DummyCla;
    #[hardy_async::async_trait]
    impl hardy_bpa::cla::Cla for DummyCla {
        async fn on_register(
            &self,
            _sink: Box<dyn hardy_bpa::cla::Sink>,
            _node_ids: &[NodeId],
            _max_bundle_size: Option<std::num::NonZeroU64>,
        ) {
        }
        async fn on_unregister(&self) {}
        async fn forward(
            &self,
            _lane: Option<u32>,
            _cla_addr: &hardy_bpa::cla::ClaAddress,
            _bundle_id: &hardy_bpv7::bundle::Id,
            _data_len: u64,
            _data: &mut dyn hardy_bpa::stream::Receiver<hardy_bpa::cla::Segment>,
        ) -> hardy_bpa::cla::Result<hardy_bpa::cla::ForwardBundleResult> {
            Ok(hardy_bpa::cla::ForwardBundleResult::NoNeighbour)
        }
    }

    struct MockEndpoint {
        succeed: bool,
    }

    #[async_trait]
    impl ContactExecutionEndpoint for MockEndpoint {
        async fn start_contact(
            &self,
            _callsign: &str,
            _node_id: Option<&NodeId>,
        ) -> Result<(), String> {
            if self.succeed {
                Ok(())
            } else {
                Err("modem timeout".to_string())
            }
        }

        async fn end_contact(&self, _callsign: &str) -> Result<(), String> {
            Ok(())
        }

        async fn is_active(&self) -> bool {
            self.succeed
        }
    }

    #[tokio::test]
    async fn test_register_and_connect_contact_peer() {
        let manager = ClaManager::new();
        let endpoint = Arc::new(MockEndpoint { succeed: true });
        let node_id: NodeId = "dtn://va3nb/".parse().unwrap();

        manager
            .register_contact_peer("va3nb".to_string(), Some(node_id), endpoint)
            .await;

        manager.connect_peer("VA3NB").await.unwrap();

        let statuses = manager.list_peer_statuses().await;
        assert_eq!(statuses.len(), 1);
        assert_eq!(statuses[0].address, "VA3NB");
        assert_eq!(statuses[0].status, PeerConnectionStatus::Connected);
    }

    #[tokio::test]
    async fn test_connect_contact_peer_failure_resets_status() {
        let manager = ClaManager::new();
        let endpoint = Arc::new(MockEndpoint { succeed: false });

        manager
            .register_contact_peer("F4TEST".to_string(), None, endpoint)
            .await;

        let err = manager.connect_peer("F4TEST").await.unwrap_err();
        assert!(err.to_string().contains("modem timeout"));

        let statuses = manager.list_peer_statuses().await;
        assert_eq!(statuses[0].status, PeerConnectionStatus::Disconnected);
    }

    #[tokio::test]
    async fn test_connect_unknown_peer_errors() {
        let manager = ClaManager::new();
        let err = manager.connect_peer("UNKNOWN").await.unwrap_err();
        assert!(
            err.to_string()
                .contains("No configured CLA adapter found for peer 'UNKNOWN'")
        );
    }

    #[tokio::test]
    async fn test_hot_lifecycle_upsert_disable_resume_delete() {
        use crate::cla_supervisor::ClaBuiltRuntime;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        struct MockHandle {
            unregistered: Arc<AtomicUsize>,
        }
        #[hardy_async::async_trait]
        impl ClaRuntimeHandle for MockHandle {
            async fn snapshot_tnc(&self) -> TncTelemetryDto {
                TncTelemetryDto::default()
            }
            async fn shutdown_and_unregister(&self) {
                self.unregistered.fetch_add(1, Ordering::SeqCst);
            }
        }
        struct MockFactory {
            built_count: Arc<AtomicUsize>,
            unregistered_count: Arc<AtomicUsize>,
            cancel_observed: Arc<AtomicBool>,
        }
        #[hardy_async::async_trait]
        impl ClaEngineFactory for MockFactory {
            async fn build_and_register(
                &self,
                _cfg: &ClaConfig,
                _root_callsign: Option<&str>,
            ) -> anyhow::Result<ClaBuiltRuntime> {
                self.built_count.fetch_add(1, Ordering::SeqCst);
                let (cancel_tx, mut cancel_rx) = watch::channel(false);
                let flag = self.cancel_observed.clone();
                tokio::spawn(async move {
                    let _ = cancel_rx.changed().await;
                    if *cancel_rx.borrow() {
                        flag.store(true, Ordering::SeqCst);
                    }
                });
                Ok(ClaBuiltRuntime {
                    cla: Arc::new(DummyCla),
                    init: hardy_bpa::cla::ClaInit::default(),
                    runtime_handle: Arc::new(MockHandle {
                        unregistered: self.unregistered_count.clone(),
                    }),
                    coordinator_cmd: None,
                    coordinator_cmds: Vec::new(),
                    coordinator_status: None,
                    modem_supervisor: None,
                    cat_supervisor: None,
                    cat_rx: None,
                    cancel_tx: Some(cancel_tx),
                    lifecycle_gate: None,
                    initial_error: None,
                })
            }
        }

        let built_count = Arc::new(AtomicUsize::new(0));
        let unregistered_count = Arc::new(AtomicUsize::new(0));
        let cancel_observed = Arc::new(AtomicBool::new(false));
        let factory = Arc::new(MockFactory {
            built_count: built_count.clone(),
            unregistered_count: unregistered_count.clone(),
            cancel_observed: cancel_observed.clone(),
        });

        let mgr = ClaManager::new();
        mgr.configure_runtime(None, Some("STATA".to_string()), Some(factory))
            .await;

        let cfg = ClaConfig {
            name: "test-cla".to_string(),
            enabled: true,
            advertise: true,
            aliases: vec![],
            schedule: None,
            max_retries: None,
            policy: None,
            modem_process: None,
            cat_control: None,
            cla_type: crate::config::cla::ClaType::Other {
                cla_type: "custom".to_string(),
                config: serde_json::json!({}),
            },
        };

        mgr.upsert_cla(cfg.clone(), true, false).await.unwrap();
        assert_eq!(built_count.load(Ordering::SeqCst), 1);

        // Disable reuses runtime structures in-place without unregistering or dropping.
        mgr.disable_cla("test-cla").await.unwrap();
        assert!(!cancel_observed.load(Ordering::SeqCst));
        assert_eq!(unregistered_count.load(Ordering::SeqCst), 0);

        // Enable reuses the same runtime structures without reinstantiating.
        mgr.enable_cla("test-cla").await.unwrap();
        assert_eq!(built_count.load(Ordering::SeqCst), 1);

        // Pause & Resume also reuse in-place.
        mgr.pause_cla("test-cla").await.unwrap();
        mgr.resume_cla("test-cla").await.unwrap();
        assert_eq!(built_count.load(Ordering::SeqCst), 1);
        assert_eq!(unregistered_count.load(Ordering::SeqCst), 0);

        mgr.delete_cla("test-cla").await.unwrap();
        assert_eq!(unregistered_count.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn test_open_window_uses_coordinator_without_falling_through() {
        struct DefaultUnsupportedHandle;
        #[hardy_async::async_trait]
        impl ClaRuntimeHandle for DefaultUnsupportedHandle {
            async fn snapshot_tnc(&self) -> TncTelemetryDto {
                TncTelemetryDto::default()
            }
            async fn shutdown_and_unregister(&self) {}
        }

        let mgr = ClaManager::new();
        let (coord_tx, mut coord_rx) = mpsc::channel(4);
        let mut entry = ManagedClaEntry::from_config(ClaConfig {
            name: "sched-cla".to_string(),
            enabled: true,
            advertise: true,
            aliases: vec![],
            schedule: None,
            max_retries: None,
            policy: None,
            modem_process: None,
            cat_control: None,
            cla_type: crate::config::cla::ClaType::Other {
                cla_type: "custom".to_string(),
                config: serde_json::json!({}),
            },
        });
        entry.state = ClaOperationalState::IdleScheduled;
        entry.coordinator_cmd = Some(coord_tx);
        entry.runtime_handle = Some(Arc::new(DefaultUnsupportedHandle));
        mgr.register_managed_cla(entry).await;

        mgr.open_window(
            "sched-cla",
            Some("STATB".to_string()),
            Duration::from_secs(60),
            false,
        )
        .await
        .expect("coordinator should handle open_window without calling unsupported handle");

        let cmd = coord_rx.recv().await.expect("expected coordinator command");
        assert!(matches!(
            cmd,
            CoordinatorCommand::OpenOpportunisticWindow {
                callsign: Some(ref cs),
                duration,
                until_drained: false,
            } if cs == "STATB" && duration == Duration::from_secs(60)
        ));
    }

    #[tokio::test]
    async fn test_tcp_peer_reregister_replaces_stale_cla() {
        let mgr = ClaManager::new();
        let cla1 = Arc::new(
            hardy_tcpclv4::Tcpclv4::builder()
                .listen("127.0.0.1:0".parse().unwrap())
                .build()
                .unwrap(),
        );
        let cla2 = Arc::new(
            hardy_tcpclv4::Tcpclv4::builder()
                .listen("127.0.0.1:0".parse().unwrap())
                .build()
                .unwrap(),
        );
        let addr: SocketAddr = "127.0.0.1:4556".parse().unwrap();

        mgr.register_tcp_peer(cla1.clone(), addr).await;
        mgr.register_tcp_peer(cla2.clone(), addr).await;

        let peers = mgr.tcp_peers.read().await;
        assert_eq!(peers.len(), 1);
        assert!(Arc::ptr_eq(&peers[0].0, &cla2));
        drop(peers);

        mgr.unregister_tcp_cla(&cla2).await;
        assert!(mgr.tcp_peers.read().await.is_empty());
        assert!(
            !mgr.list_peer_statuses()
                .await
                .iter()
                .any(|s| s.address == addr.to_string())
        );
        assert!(mgr.connect_peer(&addr.to_string()).await.is_err());
    }

    #[tokio::test]
    async fn test_contact_peer_reregister_and_unregister_replaces_stale_endpoint() {
        let mgr = ClaManager::new();
        let ep1: Arc<dyn ContactExecutionEndpoint> = Arc::new(MockEndpoint { succeed: false });
        let ep2: Arc<dyn ContactExecutionEndpoint> = Arc::new(MockEndpoint { succeed: true });

        mgr.register_contact_peer("va3nb".to_string(), None, ep1)
            .await;
        mgr.register_contact_peer("VA3NB".to_string(), None, ep2.clone())
            .await;

        assert_eq!(mgr.contact_peers.read().await.len(), 1);
        mgr.connect_peer("VA3NB")
            .await
            .expect("re-registered healthy endpoint should replace stale one");

        mgr.unregister_contact_endpoint(&ep2).await;
        assert!(mgr.contact_peers.read().await.is_empty());
        assert!(
            !mgr.list_peer_statuses()
                .await
                .iter()
                .any(|s| s.address == "VA3NB")
        );
        assert!(mgr.connect_peer("VA3NB").await.is_err());
    }

    #[tokio::test]
    async fn test_disable_and_resume_cla_with_toml_persistence_no_deadlock() {
        use crate::cla_supervisor::ClaBuiltRuntime;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct TempFileGuard(std::path::PathBuf);
        impl Drop for TempFileGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }

        struct NoopHandle;
        #[hardy_async::async_trait]
        impl ClaRuntimeHandle for NoopHandle {
            async fn snapshot_tnc(&self) -> TncTelemetryDto {
                TncTelemetryDto::default()
            }
            async fn shutdown_and_unregister(&self) {}
        }

        struct NoopFactory(Arc<AtomicUsize>);
        #[hardy_async::async_trait]
        impl ClaEngineFactory for NoopFactory {
            async fn build_and_register(
                &self,
                _cfg: &ClaConfig,
                _root_callsign: Option<&str>,
            ) -> anyhow::Result<ClaBuiltRuntime> {
                self.0.fetch_add(1, Ordering::SeqCst);
                let (cancel_tx, _cancel_rx) = tokio::sync::watch::channel(false);
                Ok(ClaBuiltRuntime {
                    cla: Arc::new(DummyCla),
                    init: hardy_bpa::cla::ClaInit::default(),
                    runtime_handle: Arc::new(NoopHandle),
                    coordinator_cmd: None,
                    coordinator_cmds: Vec::new(),
                    coordinator_status: None,
                    modem_supervisor: None,
                    cat_supervisor: None,
                    cat_rx: None,
                    cancel_tx: Some(cancel_tx),
                    lifecycle_gate: None,
                    initial_error: None,
                })
            }
        }

        let tmp_guard = TempFileGuard(std::env::temp_dir().join(format!(
            "dtnpm-cla-manager-test-{}-{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
        let tmp_path = &tmp_guard.0;
        std::fs::write(
            tmp_path,
            "callsign = \"VA3NB-10\"\nnode-id = \"dtn://va3nb-10/\"\n\n[storage]\nin-memory = true\n",
        )
        .unwrap();

        let mgr = ClaManager::new();
        let built_count = Arc::new(AtomicUsize::new(0));
        mgr.configure_runtime(
            Some(tmp_path.clone()),
            Some("VA3NB-10".to_string()),
            Some(Arc::new(NoopFactory(built_count.clone()))),
        )
        .await;

        let cfg = ClaConfig {
            name: "tcpcl-f4jxq".to_string(),
            enabled: true,
            advertise: true,
            aliases: vec![],
            schedule: Some(crate::config::cla::ScheduleConfig::Recurring {
                cron: "*/43 * * * *".to_string(),
                duration: Duration::from_secs(300),
                max_retries: None,
            }),
            max_retries: None,
            policy: None,
            modem_process: None,
            cat_control: None,
            cla_type: crate::config::cla::ClaType::TcpClv4(crate::config::cla::Tcpclv4HamConfig {
                address: Some("0.0.0.0:4556".parse().unwrap()),
                listeners: None,
                require_tls: Some(false),
                peers: Some(vec!["44.27.131.233:4556".to_string()]),
                disabled_peers: Vec::new(),
                segment_mru: None,
                transfer_mru: None,
            }),
        };

        mgr.upsert_cla(cfg, true, false).await.unwrap();
        assert_eq!(built_count.load(Ordering::SeqCst), 1);

        mgr.disable_cla("tcpcl-f4jxq").await.unwrap();

        // Runtime-only resume on a disabled CLA must fail without mutating config.
        assert!(mgr.resume_cla("tcpcl-f4jxq").await.is_err());

        let enable_res =
            tokio::time::timeout(Duration::from_secs(3), mgr.enable_cla("tcpcl-f4jxq"))
                .await
                .expect("enable_cla deadlocked while persisting config");
        enable_res.expect("enable_cla should succeed");
        // In-place reuse: no reinstantiation!
        assert_eq!(built_count.load(Ordering::SeqCst), 1);

        let content = std::fs::read_to_string(tmp_path).unwrap();
        let doc: toml::Value = toml::from_str(&content).expect("persisted TOML should be valid");
        assert!(
            doc["clas"][0]
                .as_table()
                .and_then(|t| t.get("enabled"))
                .is_none_or(|v| v == &toml::Value::Boolean(true)),
            "persisted TOML should reflect re-enabled CLA"
        );
        let reloaded = crate::config::HamConfig::load(Some(tmp_path))
            .expect("persisted TOML should round-trip through HamConfig::load");
        assert_eq!(reloaded.clas.len(), 1);
        assert!(reloaded.clas[0].enabled);
    }

    #[tokio::test]
    async fn test_shared_cat_supervisor_deduplication() {
        let mgr = ClaManager::new();
        let addr: SocketAddr = "127.0.0.1:4532".parse().unwrap();
        let console = Arc::new(ClaConsoleBuffer::new());
        let proc_cfg = ModemProcessConfig {
            enabled: true,
            preset: Default::default(),
            binary_path: "/usr/bin/rigctld".to_string(),
            args: vec!["-m".to_string(), "1".to_string()],
            working_dir: None,
            auto_restart: true,
            max_retries: None,
        };

        let sup1 = mgr
            .acquire_cat_supervisor(
                "cla-a",
                addr,
                proc_cfg.clone(),
                console.clone(),
                ConfigTrustSource::WebApi,
            )
            .await;
        let sup2 = mgr
            .acquire_cat_supervisor(
                "cla-b",
                addr,
                proc_cfg.clone(),
                console.clone(),
                ConfigTrustSource::WebApi,
            )
            .await;
        assert!(Arc::ptr_eq(&sup1, &sup2));

        // Releasing cla-a keeps the shared entry until cla-b is also released
        mgr.release_cat_supervisor("cla-a").await;
        assert_eq!(mgr.cat_supervisors.read().await.len(), 1);

        mgr.release_cat_supervisor("cla-b").await;
        assert_eq!(mgr.cat_supervisors.read().await.len(), 0);
    }

    #[tokio::test]
    async fn test_local_trusted_process_requires_exact_args_and_workdir() {
        let mgr = ClaManager::new();
        let proc_cfg = ModemProcessConfig {
            enabled: true,
            preset: Default::default(),
            binary_path: "/opt/custom/bin/my-modem".to_string(),
            args: vec!["-p".to_string(), "8300".to_string()],
            working_dir: Some(PathBuf::from("/var/lib/dtnpm")),
            auto_restart: true,
            max_retries: None,
        };
        mgr.register_local_trusted_process(&proc_cfg).await;
        assert!(mgr.is_local_trusted_process(&proc_cfg).await);

        let mut modified_args = proc_cfg.clone();
        modified_args.args = vec!["-e".to_string(), "/bin/sh".to_string()];
        assert!(!mgr.is_local_trusted_process(&modified_args).await);

        let mut modified_wd = proc_cfg.clone();
        modified_wd.working_dir = Some(PathBuf::from("/etc"));
        assert!(!mgr.is_local_trusted_process(&modified_wd).await);

        // Registering a CLA with this process, then deleting it, prunes the trusted key
        let mut cla_cfg = ClaConfig {
            name: "prune-test".to_string(),
            enabled: true,
            advertise: true,
            cla_type: crate::config::cla::ClaType::TcpClv4(Default::default()),
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: Some(proc_cfg.clone()),
            cat_control: None,
        };
        cla_cfg.modem_process = Some(proc_cfg.clone());
        mgr.register_managed_cla(ManagedClaEntry::from_config(cla_cfg))
            .await;
        mgr.delete_cla("prune-test").await.unwrap();
        assert!(!mgr.is_local_trusted_process(&proc_cfg).await);
    }

    #[tokio::test]
    async fn test_persist_first_rollback_and_runtime_only_pause_and_cascade() {
        use crate::config::cla::{ClaType, MercuryArqHamConfig, MercuryPeerHamConfig};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let initial_toml = r#"# User header comment
callsign = "STATA"

[[clas]]
# Keep this comment
name = "merc-1"
type = "mercury-arq"
enabled = true

[[clas.peers]]
callsign = "STATB"
enabled = true

[[clas.peers]]
callsign = "STATC"
enabled = false
"#;
        std::fs::write(&cfg_path, initial_toml).unwrap();

        let mgr = ClaManager::new();
        mgr.configure_runtime(Some(cfg_path.clone()), Some("STATA".to_string()), None)
            .await;

        let mut entry = ManagedClaEntry::from_config(ClaConfig {
            name: "merc-1".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::MercuryArq(MercuryArqHamConfig {
                peers: vec![
                    MercuryPeerHamConfig {
                        callsign: "STATB".to_string(),
                        enabled: true,
                        node_id: None,
                        schedule: None,
                        max_retries: None,
                    },
                    MercuryPeerHamConfig {
                        callsign: "STATC".to_string(),
                        enabled: false,
                        node_id: None,
                        schedule: None,
                        max_retries: None,
                    },
                ],
                ..Default::default()
            }),
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        });
        let (coord_tx, mut coord_rx) = mpsc::channel(8);
        entry.coordinator_cmds.push(coord_tx);
        let gate = crate::cla_observer::ClaLifecycleGate::new();
        entry.lifecycle_gate = Some(gate.clone());
        mgr.register_managed_cla(entry).await;

        // 1. Runtime-only pause & resume MUST NOT touch config.toml and MUST cascade to peers.
        mgr.pause_cla("merc-1").await.unwrap();
        assert!(gate.is_silenced());
        assert!(matches!(
            coord_rx.try_recv(),
            Ok(CoordinatorCommand::PauseByUser)
        ));
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), initial_toml);
        assert!(
            mgr.open_window("merc-1", None, Duration::from_secs(10), false)
                .await
                .is_err()
        );

        mgr.resume_cla("merc-1").await.unwrap();
        assert!(!gate.is_silenced());
        assert!(matches!(
            coord_rx.try_recv(),
            Ok(CoordinatorCommand::Resume)
        ));
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), initial_toml);

        // Individually paused STATB is also cleared by Resume CLA, while STATC stays disabled.
        mgr.pause_peer("merc-1", "STATB").await.unwrap();
        mgr.pause_cla("merc-1").await.unwrap();
        let _ = coord_rx.try_recv();
        mgr.resume_cla("merc-1").await.unwrap();
        let _ = coord_rx.try_recv();
        let peers = mgr.list_cla_peers("merc-1").await.unwrap();
        let statb = peers.iter().find(|p| p.id == "STATB").unwrap();
        let statc = peers.iter().find(|p| p.id == "STATC").unwrap();
        assert!(statb.enabled && !statb.paused_by_user);
        assert!(!statc.enabled);

        // 2. Disable/Enable preserves comments AND per-peer enabled flags.
        mgr.disable_cla("merc-1").await.unwrap();
        assert!(gate.is_silenced());
        let after_disable = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(after_disable.contains("# User header comment"));
        assert!(after_disable.contains("# Keep this comment"));
        let reloaded = crate::config::HamConfig::load(Some(&cfg_path)).unwrap();
        assert!(!reloaded.clas[0].enabled);
        if let ClaType::MercuryArq(m) = &reloaded.clas[0].cla_type {
            assert!(m.peers[0].enabled);
            assert!(!m.peers[1].enabled);
        } else {
            panic!("expected mercury-arq");
        }
        mgr.enable_cla("merc-1").await.unwrap();
        assert!(!gate.is_silenced());

        // 3. Persist-first rollback: pointing config_path to a non-existent directory causes disable_cla to fail without mutating runtime state.
        let bad_path = dir.path().join("nonexistent-subdir").join("config.toml");
        mgr.configure_runtime(Some(bad_path), Some("STATA".to_string()), None)
            .await;
        assert!(mgr.disable_cla("merc-1").await.is_err());
        assert!(!gate.is_silenced());
        assert!(mgr.get_cla_config("merc-1").await.unwrap().enabled);
    }

    struct RecordingObserver {
        events: std::sync::Mutex<Vec<(String, String, Vec<String>)>>,
        lock_probe: Option<Arc<RwLock<HashMap<String, ManagedClaEntry>>>>,
        lock_was_free: std::sync::atomic::AtomicBool,
    }

    impl RecordingObserver {
        fn new(lock_probe: Option<Arc<RwLock<HashMap<String, ManagedClaEntry>>>>) -> Self {
            Self {
                events: std::sync::Mutex::new(Vec::new()),
                lock_probe,
                lock_was_free: std::sync::atomic::AtomicBool::new(true),
            }
        }

        fn snapshot(&self) -> Vec<(String, String, Vec<String>)> {
            self.events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }

        fn clear(&self) {
            self.events
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
    }

    impl crate::cla_observer::PeerObserver for RecordingObserver {
        fn on_cla_registered(&self, cla_name: &str, cla_type: &str, aliases: &[String]) {
            if let Some(ref probe) = self.lock_probe
                && probe.try_read().is_err()
            {
                self.lock_was_free
                    .store(false, std::sync::atomic::Ordering::SeqCst);
            }
            self.events.lock().unwrap_or_else(|e| e.into_inner()).push((
                cla_name.to_string(),
                cla_type.to_string(),
                aliases.to_vec(),
            ));
        }

        fn on_peer_up(
            &self,
            _cla_name: &str,
            _cla_type: &str,
            _addr: &hardy_bpa::cla::ClaAddress,
            _node_ids: &[NodeId],
        ) {
        }

        fn on_peer_down(&self, _cla_name: &str, _addr: &hardy_bpa::cla::ClaAddress) {}
    }

    #[tokio::test]
    async fn test_live_alias_update_under_session_active_lock_notifies_observer()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::cla_observer::{ClaLifecycleGate, ObservedCla};
        use crate::config::cla::{ClaType, MercuryArqHamConfig, MercuryPeerHamConfig};

        let dir = tempfile::tempdir()?;
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            "callsign = \"STATA\"\nnode-id = \"dtn://stata/\"\n\n[storage]\nin-memory = true\n",
        )?;

        let mgr = ClaManager::new();
        mgr.configure_runtime(Some(cfg_path.clone()), Some("STATA".to_string()), None)
            .await;

        let observer = Arc::new(RecordingObserver::new(Some(mgr.managed_clas.clone())));
        let gate = ClaLifecycleGate::new();
        let _observed_cla = ObservedCla::wrap_with_gate(
            "merc-live",
            "mercury-arq",
            vec!["MERCURY".to_string()],
            Arc::new(DummyCla),
            observer.clone(),
            gate.clone(),
        );
        // Also register the same observer at manager level to verify deduplication.
        mgr.set_peer_observer(observer.clone()).await;
        observer.clear();

        let base_cfg = ClaConfig {
            name: "merc-live".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::MercuryArq(MercuryArqHamConfig {
                peers: vec![MercuryPeerHamConfig {
                    callsign: "STATB".to_string(),
                    enabled: true,
                    node_id: None,
                    schedule: None,
                    max_retries: None,
                }],
                ..Default::default()
            }),
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: vec!["VHF".to_string()],
            modem_process: None,
            cat_control: None,
        };

        let mut entry = ManagedClaEntry::from_config(base_cfg.clone());
        entry.state = ClaOperationalState::Connected;
        entry.active_peer = Some("STATB".to_string());
        entry.lifecycle_gate = Some(gate);
        mgr.register_managed_cla(entry).await;

        // Structural edit while Connected must be rejected with 409 SESSION_ACTIVE_LOCK.
        let mut locked_cfg = base_cfg.clone();
        if let ClaType::MercuryArq(ref mut m) = locked_cfg.cla_type {
            m.control_addr = "127.0.0.1:9300".parse()?;
        }
        let locked_err = mgr.upsert_cla(locked_cfg, false, true).await;
        assert!(matches!(locked_err, Err((409, ref msg)) if msg.contains("SESSION_ACTIVE_LOCK")));
        assert!(observer.snapshot().is_empty());

        // Live alias + advertise edit while Connected persists and notifies observer outside locks.
        let mut updated_cfg = base_cfg.clone();
        updated_cfg.aliases = vec!["40m".to_string(), "qrp".to_string()];
        updated_cfg.advertise = false;
        mgr.upsert_cla(updated_cfg, false, true)
            .await
            .map_err(|(code, msg)| format!("upsert_cla failed ({code}): {msg}"))?;

        assert!(
            observer
                .lock_was_free
                .load(std::sync::atomic::Ordering::SeqCst),
            "on_cla_registered must be called outside managed_clas lock"
        );
        let events = observer.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "merc-live");
        assert_eq!(events[0].1, "mercury-arq");
        assert_eq!(
            events[0].2,
            vec!["40M".to_string(), "MERCURY".to_string(), "QRP".to_string()]
        );

        let reloaded = crate::config::HamConfig::load(Some(&cfg_path))?;
        assert_eq!(reloaded.clas.len(), 1);
        assert_eq!(reloaded.clas[0].aliases, vec!["40m", "qrp"]);
        assert!(!reloaded.clas[0].advertise);

        // Clearing aliases notifies observer with only the built-in transport tag.
        observer.clear();
        let mut cleared_cfg = base_cfg;
        cleared_cfg.aliases = Vec::new();
        cleared_cfg.advertise = true;
        mgr.upsert_cla(cleared_cfg, false, false)
            .await
            .map_err(|(code, msg)| format!("upsert_cla failed ({code}): {msg}"))?;

        let events = observer.snapshot();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].2, vec!["MERCURY".to_string()]);

        // Also verify manager-level observer works when a CLA has no lifecycle_gate.
        let mgr_only = ClaManager::new();
        let mgr_obs = Arc::new(RecordingObserver::new(Some(mgr_only.managed_clas.clone())));
        mgr_only.set_peer_observer(mgr_obs.clone()).await;
        let tcp_cfg = ClaConfig {
            name: "tcp-live".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::TcpClv4(Default::default()),
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        let mut tcp_entry = ManagedClaEntry::from_config(tcp_cfg.clone());
        tcp_entry.state = ClaOperationalState::Connected;
        mgr_only.register_managed_cla(tcp_entry).await;

        let mut tcp_updated = tcp_cfg;
        tcp_updated.aliases = vec!["HAMNET".to_string()];
        mgr_only
            .upsert_cla(tcp_updated, false, false)
            .await
            .map_err(|(code, msg)| format!("upsert_cla failed ({code}): {msg}"))?;
        let mgr_events = mgr_obs.snapshot();
        assert_eq!(mgr_events.len(), 1);
        assert_eq!(mgr_events[0].0, "tcp-live");
        assert_eq!(mgr_events[0].1, "tcpclv4");
        assert_eq!(
            mgr_events[0].2,
            vec!["HAMNET".to_string(), "TCPCL".to_string()]
        );
        assert!(
            mgr_obs
                .lock_was_free
                .load(std::sync::atomic::Ordering::SeqCst)
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_live_peer_edit_under_session_active_lock_syncs_peers_and_preserves_state()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::config::cla::{
            ClaType, MercuryArqHamConfig, MercuryPeerHamConfig, Tcpclv4HamConfig,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct SpyEndpoint {
            ended_callsigns: Arc<std::sync::Mutex<Vec<String>>>,
        }
        #[async_trait]
        impl ContactExecutionEndpoint for SpyEndpoint {
            async fn start_contact(
                &self,
                _callsign: &str,
                _node_id: Option<&NodeId>,
            ) -> Result<(), String> {
                Ok(())
            }
            async fn end_contact(&self, callsign: &str) -> Result<(), String> {
                self.ended_callsigns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(callsign.to_string());
                Ok(())
            }
            async fn is_active(&self) -> bool {
                true
            }
        }

        struct SpyHandle {
            abort_calls: Arc<AtomicUsize>,
        }
        #[hardy_async::async_trait]
        impl ClaRuntimeHandle for SpyHandle {
            async fn abort(&self) -> Result<(), String> {
                self.abort_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            async fn snapshot_tnc(&self) -> TncTelemetryDto {
                TncTelemetryDto::default()
            }
            async fn shutdown_and_unregister(&self) {}
        }

        let mk_peer = |callsign: &str, enabled: bool| MercuryPeerHamConfig {
            callsign: callsign.to_string(),
            enabled,
            node_id: None,
            schedule: None,
            max_retries: None,
        };

        let mgr = ClaManager::new();
        let ended_callsigns = Arc::new(std::sync::Mutex::new(Vec::new()));
        let abort_calls = Arc::new(AtomicUsize::new(0));
        let endpoint: Arc<dyn ContactExecutionEndpoint> = Arc::new(SpyEndpoint {
            ended_callsigns: ended_callsigns.clone(),
        });

        let base_cfg = ClaConfig {
            name: "merc-peers".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::MercuryArq(MercuryArqHamConfig {
                peers: vec![
                    mk_peer("STATB", true),
                    mk_peer("STATC", false),
                    mk_peer("STATD", true),
                ],
                ..Default::default()
            }),
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };

        let mut entry = ManagedClaEntry::from_config(base_cfg.clone());
        entry.state = ClaOperationalState::Connected;
        entry.active_peer = Some("STATB".to_string());
        entry.runtime_handle = Some(Arc::new(SpyHandle {
            abort_calls: abort_calls.clone(),
        }));
        if let Some(p) = entry.peers.get_mut("STATB") {
            p.status = PeerConnectionStatus::Connected;
            p.last_attempt_at = Some("2026-01-01T12:00:00Z".to_string());
        }
        if let Some(p) = entry.peers.get_mut("STATC") {
            p.paused_by_user = true;
            p.last_attempt_at = Some("2026-01-01T11:00:00Z".to_string());
        }
        mgr.register_managed_cla(entry).await;

        for cs in ["STATB", "STATC", "STATD"] {
            mgr.register_contact_peer(cs.to_string(), None, endpoint.clone())
                .await;
        }

        // 1. Retain STATB & STATC (including a duplicate STATB entry), delete idle STATD,
        // add STATE (disabled) & STATF (enabled).
        let mut edit1 = base_cfg.clone();
        if let ClaType::MercuryArq(ref mut m) = edit1.cla_type {
            m.peers = vec![
                mk_peer("STATB", true),
                mk_peer("statb", true),
                mk_peer("STATC", false),
                mk_peer("STATE", false),
                mk_peer("STATF", true),
            ];
        }
        mgr.upsert_cla(edit1.clone(), false, false)
            .await
            .map_err(|(code, msg)| format!("upsert_cla failed ({code}): {msg}"))?;

        let peers = mgr.list_cla_peers("merc-peers").await?;
        let ids: Vec<&str> = peers.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["STATB", "STATC", "STATE", "STATF"]);

        let statb = peers
            .iter()
            .find(|p| p.id == "STATB")
            .ok_or("STATB missing")?;
        assert!(statb.enabled);
        assert!(!statb.paused_by_user);
        assert_eq!(statb.status, PeerConnectionStatus::Connected);
        assert_eq!(
            statb.last_attempt_at.as_deref(),
            Some("2026-01-01T12:00:00Z")
        );

        let statc = peers
            .iter()
            .find(|p| p.id == "STATC")
            .ok_or("STATC missing")?;
        assert!(!statc.enabled);
        assert!(statc.paused_by_user);
        assert_eq!(statc.status, PeerConnectionStatus::Disconnected);
        assert_eq!(
            statc.last_attempt_at.as_deref(),
            Some("2026-01-01T11:00:00Z")
        );

        let state_peer = peers
            .iter()
            .find(|p| p.id == "STATE")
            .ok_or("STATE missing")?;
        assert!(!state_peer.enabled);
        assert!(!state_peer.paused_by_user);
        assert_eq!(state_peer.status, PeerConnectionStatus::Disconnected);
        assert!(state_peer.last_attempt_at.is_none());

        let statf = peers
            .iter()
            .find(|p| p.id == "STATF")
            .ok_or("STATF missing")?;
        assert!(statf.enabled);
        assert!(!statf.paused_by_user);
        assert_eq!(statf.status, PeerConnectionStatus::Disconnected);
        assert!(statf.last_attempt_at.is_none());

        // Idle peer deletion must NOT abort the active STATB session, and must prune STATD.
        assert!(
            ended_callsigns
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_empty()
        );
        assert_eq!(abort_calls.load(Ordering::SeqCst), 0);
        assert!(
            !mgr.list_peer_statuses()
                .await
                .iter()
                .any(|s| s.address == "STATD")
        );
        assert!(
            !mgr.contact_peers
                .read()
                .await
                .iter()
                .any(|p| p.callsign == "STATD")
        );

        // 2. Deleting the active peer STATB cleanly disconnects it and clears active_peer.
        let mut edit2 = edit1;
        if let ClaType::MercuryArq(ref mut m) = edit2.cla_type {
            m.peers = vec![mk_peer("STATC", false), mk_peer("STATF", true)];
        }
        mgr.upsert_cla(edit2, false, false)
            .await
            .map_err(|(code, msg)| format!("upsert_cla failed ({code}): {msg}"))?;

        assert_eq!(
            *ended_callsigns.lock().unwrap_or_else(|e| e.into_inner()),
            vec!["STATB".to_string()]
        );
        assert_eq!(abort_calls.load(Ordering::SeqCst), 1);
        let active_after = mgr
            .managed_clas
            .read()
            .await
            .get("merc-peers")
            .and_then(|e| e.active_peer.clone());
        assert!(active_after.is_none());
        let peers_after = mgr.list_cla_peers("merc-peers").await?;
        let ids_after: Vec<&str> = peers_after.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids_after, vec!["STATC", "STATF"]);

        // 3. TcpClv4 peer sync preserves retained peer runtime state and prunes removed disabled_peers.
        let tcp_cfg = ClaConfig {
            name: "tcp-peers".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::TcpClv4(Tcpclv4HamConfig {
                address: Some("127.0.0.1:4556".parse()?),
                peers: Some(vec![
                    "10.0.0.1:4556".to_string(),
                    "10.0.0.2:4556".to_string(),
                ]),
                disabled_peers: vec!["10.0.0.2:4556".to_string()],
                ..Default::default()
            }),
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        let mut tcp_entry = ManagedClaEntry::from_config(tcp_cfg.clone());
        tcp_entry.state = ClaOperationalState::Connected;
        if let Some(p) = tcp_entry.peers.get_mut("10.0.0.1:4556") {
            p.paused_by_user = true;
            p.status = PeerConnectionStatus::Connected;
            p.last_attempt_at = Some("2026-01-01T13:00:00Z".to_string());
        }
        mgr.register_managed_cla(tcp_entry).await;

        let mut tcp_edit = tcp_cfg;
        if let ClaType::TcpClv4(ref mut t) = tcp_edit.cla_type {
            t.peers = Some(vec![
                "10.0.0.1:4556".to_string(),
                "10.0.0.3:4556".to_string(),
            ]);
        }
        mgr.upsert_cla(tcp_edit, false, false)
            .await
            .map_err(|(code, msg)| format!("upsert_cla failed ({code}): {msg}"))?;

        let tcp_peers = mgr.list_cla_peers("tcp-peers").await?;
        let tcp_ids: Vec<&str> = tcp_peers.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(tcp_ids, vec!["10.0.0.1:4556", "10.0.0.3:4556"]);
        let p1 = tcp_peers
            .iter()
            .find(|p| p.id == "10.0.0.1:4556")
            .ok_or("10.0.0.1:4556 missing")?;
        assert!(p1.enabled);
        assert!(p1.paused_by_user);
        assert_eq!(p1.status, PeerConnectionStatus::Connected);
        assert_eq!(p1.last_attempt_at.as_deref(), Some("2026-01-01T13:00:00Z"));
        let p3 = tcp_peers
            .iter()
            .find(|p| p.id == "10.0.0.3:4556")
            .ok_or("10.0.0.3:4556 missing")?;
        assert!(p3.enabled);
        assert!(!p3.paused_by_user);
        assert_eq!(p3.status, PeerConnectionStatus::Disconnected);

        let updated_tcp_cfg = mgr
            .get_cla_config("tcp-peers")
            .await
            .ok_or("tcp-peers config missing")?;
        if let ClaType::TcpClv4(t) = updated_tcp_cfg.cla_type {
            assert!(t.disabled_peers.is_empty());
        } else {
            return Err("expected TcpClv4 config".into());
        }

        Ok(())
    }

    #[tokio::test]
    async fn test_live_edit_under_session_active_lock_persist_failure_rolls_back()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::cla_observer::{ClaLifecycleGate, ObservedCla};
        use crate::config::cla::{ClaType, MercuryArqHamConfig, MercuryPeerHamConfig};

        let dir = tempfile::tempdir()?;
        let bad_path = dir.path().join("nonexistent-subdir").join("config.toml");

        let mgr = ClaManager::new();
        mgr.configure_runtime(Some(bad_path), Some("STATA".to_string()), None)
            .await;

        let observer = Arc::new(RecordingObserver::new(None));
        let gate = ClaLifecycleGate::new();
        let _observed = ObservedCla::wrap_with_gate(
            "merc-fail",
            "mercury-arq",
            vec!["MERCURY".to_string(), "VHF".to_string()],
            Arc::new(DummyCla),
            observer.clone(),
            gate.clone(),
        );
        mgr.set_peer_observer(observer.clone()).await;
        observer.clear();

        let mk_peer = |callsign: &str, enabled: bool| MercuryPeerHamConfig {
            callsign: callsign.to_string(),
            enabled,
            node_id: None,
            schedule: None,
            max_retries: None,
        };

        let initial_cfg = ClaConfig {
            name: "merc-fail".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::MercuryArq(MercuryArqHamConfig {
                peers: vec![mk_peer("STATB", true), mk_peer("STATC", false)],
                ..Default::default()
            }),
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: vec!["VHF".to_string()],
            modem_process: None,
            cat_control: None,
        };

        let mut entry = ManagedClaEntry::from_config(initial_cfg.clone());
        entry.state = ClaOperationalState::Connected;
        entry.active_peer = Some("STATB".to_string());
        entry.lifecycle_gate = Some(gate);
        if let Some(p) = entry.peers.get_mut("STATB") {
            p.paused_by_user = true;
            p.status = PeerConnectionStatus::Connected;
            p.last_attempt_at = Some("2026-01-01T14:00:00Z".to_string());
        }
        mgr.register_managed_cla(entry).await;

        let mut attempted_cfg = initial_cfg;
        attempted_cfg.aliases = vec!["UHF".to_string()];
        attempted_cfg.advertise = false;
        if let ClaType::MercuryArq(ref mut m) = attempted_cfg.cla_type {
            m.peers = vec![mk_peer("STATB", true), mk_peer("STATD", true)];
        }

        let res = mgr.upsert_cla(attempted_cfg, false, true).await;
        assert!(matches!(res, Err((500, _))));

        // Config, live peers, and observer must all remain untouched on persistence failure.
        let stored_cfg = mgr
            .get_cla_config("merc-fail")
            .await
            .ok_or("merc-fail missing")?;
        assert_eq!(stored_cfg.aliases, vec!["VHF".to_string()]);
        assert!(stored_cfg.advertise);

        let peers = mgr.list_cla_peers("merc-fail").await?;
        let ids: Vec<&str> = peers.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["STATB", "STATC"]);
        let statb = peers
            .iter()
            .find(|p| p.id == "STATB")
            .ok_or("STATB missing")?;
        assert!(statb.enabled);
        assert!(statb.paused_by_user);
        assert_eq!(statb.status, PeerConnectionStatus::Connected);
        assert_eq!(
            statb.last_attempt_at.as_deref(),
            Some("2026-01-01T14:00:00Z")
        );

        assert!(
            observer.snapshot().is_empty(),
            "observer must not be notified when persistence fails"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_peer_runtime_state_sync_and_telemetry_tick()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::config::cla::{ClaType, MercuryArqHamConfig, MercuryPeerHamConfig};

        let mgr = ClaManager::new();
        let cfg = ClaConfig {
            name: "merc-sync".to_string(),
            enabled: true,
            advertise: true,
            aliases: vec![],
            cla_type: ClaType::MercuryArq(MercuryArqHamConfig {
                peers: vec![MercuryPeerHamConfig {
                    callsign: "STATB".to_string(),
                    node_id: None,
                    enabled: true,
                    schedule: None,
                    max_retries: None,
                }],
                ..Default::default()
            }),
            policy: None,
            schedule: None,
            max_retries: None,
            modem_process: None,
            cat_control: None,
        };
        mgr.register_managed_cla(ManagedClaEntry::from_config(cfg))
            .await;

        mgr.set_opportunistic_window(
            "merc-sync",
            Some("STATB".to_string()),
            Some(Duration::from_secs(120)),
            false,
        )
        .await;
        mgr.update_peer_runtime_state(
            "merc-sync",
            "STATB",
            PeerConnectionStatus::Connecting,
            Some(2),
            Some(Some(4)),
            Some(Some("no carrier".to_string())),
        )
        .await;

        let tick = mgr.collect_telemetry_tick().await;
        assert_eq!(tick.len(), 1);
        assert_eq!(tick[0].window.mode, "opportunistic");
        assert_eq!(tick[0].window.active_peer.as_deref(), Some("STATB"));
        assert!(tick[0].window.remaining_sec.is_some());
        assert_eq!(tick[0].peers.len(), 1);
        assert_eq!(tick[0].peers[0].status, PeerConnectionStatus::Connecting);
        assert_eq!(tick[0].peers[0].retry_attempt, 2);
        assert_eq!(tick[0].peers[0].next_retry_in_sec, Some(4));
        assert_eq!(tick[0].peers[0].last_error.as_deref(), Some("no carrier"));

        // Status list stays synchronized
        let statuses = mgr.list_peer_statuses().await;
        assert!(
            statuses
                .iter()
                .any(|s| s.address == "STATB" && s.status == PeerConnectionStatus::Connecting)
        );

        // Case-insensitive update uses canonical configured key in self.statuses
        mgr.update_peer_runtime_state(
            "merc-sync",
            "statb",
            PeerConnectionStatus::Connecting,
            Some(1),
            Some(Some(2)),
            None,
        )
        .await;
        let statuses_after_lower = mgr.list_peer_statuses().await;
        assert_eq!(
            statuses_after_lower
                .iter()
                .filter(|s| s.address.eq_ignore_ascii_case("STATB"))
                .count(),
            1
        );
        assert!(
            statuses_after_lower
                .iter()
                .any(|s| s.address == "STATB" && s.status == PeerConnectionStatus::Connecting)
        );

        // Connected resets retry metadata & sets connected_since_ms
        mgr.update_peer_runtime_state(
            "merc-sync",
            "STATB",
            PeerConnectionStatus::Connected,
            Some(0),
            Some(None),
            Some(None),
        )
        .await;
        let peers = mgr.list_cla_peers("merc-sync").await?;
        assert_eq!(peers[0].status, PeerConnectionStatus::Connected);
        assert_eq!(peers[0].retry_attempt, 0);
        assert_eq!(peers[0].next_retry_in_sec, None);
        assert_eq!(peers[0].last_error, None);
        assert!(peers[0].connected_since_ms.is_some());

        // Window generation guard: stale generation does not clear a newer window
        let g1 = mgr
            .set_opportunistic_window(
                "merc-sync",
                Some("STATB".to_string()),
                Some(Duration::from_secs(60)),
                false,
            )
            .await;
        let g2 = mgr
            .set_opportunistic_window(
                "merc-sync",
                Some("STATC".to_string()),
                Some(Duration::from_secs(60)),
                false,
            )
            .await;
        mgr.clear_opportunistic_window("merc-sync", g1).await;
        let tick_gen = mgr.collect_telemetry_tick().await;
        assert_eq!(tick_gen[0].window.mode, "opportunistic");
        assert_eq!(tick_gen[0].window.active_peer.as_deref(), Some("STATC"));
        mgr.clear_opportunistic_window("merc-sync", g2).await;

        // Expired manual_window_deadline falls back to mode "manual"
        mgr.set_opportunistic_window(
            "merc-sync",
            Some("STATB".to_string()),
            Some(Duration::from_nanos(1)),
            false,
        )
        .await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        let tick_expired = mgr.collect_telemetry_tick().await;
        assert_eq!(tick_expired[0].window.mode, "manual");
        assert_eq!(tick_expired[0].window.remaining_sec, None);

        // Disconnected ad-hoc peers are bounded to 12 entries
        for i in 0..16 {
            mgr.update_peer_runtime_state(
                "merc-sync",
                &format!("ADHOC{i}"),
                PeerConnectionStatus::Disconnected,
                None,
                None,
                None,
            )
            .await;
        }
        let bounded_peers = mgr.list_cla_peers("merc-sync").await?;
        let adhoc_count = bounded_peers
            .iter()
            .filter(|p| p.id.starts_with("ADHOC"))
            .count();
        assert!(
            adhoc_count <= 13,
            "expected bounded ad-hoc peers, got {adhoc_count}"
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_ltp_peer_extraction_and_connect_peer_routes_to_open_window()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::cla_supervisor::{ClaRuntimeHandle, TncTelemetryDto};
        use crate::config::cla::ClaType;
        use std::sync::atomic::{AtomicBool, Ordering};

        struct RecordingLtpHandle {
            opened: Arc<AtomicBool>,
        }

        #[hardy_async::async_trait]
        impl ClaRuntimeHandle for RecordingLtpHandle {
            async fn open_window(
                &self,
                peer: Option<String>,
                _duration: Duration,
                _until_drained: bool,
            ) -> Result<(), String> {
                assert_eq!(peer.as_deref(), Some("dtn://esp32c5/"));
                self.opened.store(true, Ordering::SeqCst);
                Ok(())
            }

            async fn snapshot_tnc(&self) -> TncTelemetryDto {
                TncTelemetryDto::default()
            }

            async fn shutdown_and_unregister(&self) {}
        }

        let mgr = ClaManager::new();
        let opened = Arc::new(AtomicBool::new(false));
        let cfg = ClaConfig {
            name: "ltp-esp".to_string(),
            enabled: true,
            advertise: true,
            aliases: vec![],
            cla_type: ClaType::Other {
                cla_type: "ltp".to_string(),
                config: serde_json::json!({
                    "engine-id": 1,
                    "peers": [
                        { "engine-id": 2, "node-id": "dtn://esp32c5/" }
                    ]
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            modem_process: None,
            cat_control: None,
        };
        let mut entry = ManagedClaEntry::from_config(cfg);
        entry.runtime_handle = Some(Arc::new(RecordingLtpHandle {
            opened: opened.clone(),
        }));
        mgr.register_managed_cla(entry).await;

        let peers = mgr.list_cla_peers("ltp-esp").await?;
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].id, "dtn://esp32c5/");

        mgr.connect_peer("dtn://esp32c5/").await?;
        assert!(opened.load(Ordering::SeqCst));

        // HQFBP peer extraction by callsign
        let hq_cfg = ClaConfig {
            name: "hq-esp".to_string(),
            enabled: true,
            advertise: true,
            aliases: vec![],
            cla_type: ClaType::Other {
                cla_type: "hqfbp".to_string(),
                config: serde_json::json!({
                    "peers": [
                        { "callsign": "F4JXQ" }
                    ]
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            modem_process: None,
            cat_control: None,
        };
        mgr.register_managed_cla(ManagedClaEntry::from_config(hq_cfg))
            .await;
        let hq_peers = mgr.list_cla_peers("hq-esp").await?;
        assert_eq!(hq_peers.len(), 1);
        assert_eq!(hq_peers[0].id, "F4JXQ");

        // file-cla peer extraction from EID->path map
        let file_cfg = ClaConfig {
            name: "file-spool".to_string(),
            enabled: true,
            advertise: true,
            aliases: vec![],
            cla_type: ClaType::Other {
                cla_type: "file-cla".to_string(),
                config: serde_json::json!({
                    "peers": {
                        "dtn://sneakernet/": "/var/spool/dtn/in"
                    }
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            modem_process: None,
            cat_control: None,
        };
        mgr.register_managed_cla(ManagedClaEntry::from_config(file_cfg))
            .await;
        let file_peers = mgr.list_cla_peers("file-spool").await?;
        assert_eq!(file_peers.len(), 1);
        assert_eq!(file_peers[0].id, "dtn://sneakernet/");

        Ok(())
    }

    #[tokio::test]
    async fn test_bluetooth_extract_peers_and_connect_peer()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::cla_supervisor::{ClaRuntimeHandle, TncTelemetryDto};
        use crate::config::cla::ClaType;

        struct RecordingBtHandle {
            dialed: Arc<std::sync::Mutex<Vec<Option<String>>>>,
        }

        #[hardy_async::async_trait]
        impl ClaRuntimeHandle for RecordingBtHandle {
            async fn open_window(
                &self,
                peer: Option<String>,
                _duration: Duration,
                _until_drained: bool,
            ) -> Result<(), String> {
                self.dialed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(peer);
                Ok(())
            }
            async fn snapshot_tnc(&self) -> TncTelemetryDto {
                TncTelemetryDto::default()
            }
            async fn shutdown_and_unregister(&self) {}
        }

        let bt_type = ClaType::Other {
            cla_type: "cscl-bluetooth".to_string(),
            config: serde_json::json!({
                "adapter": "hci0",
                "peers": [
                    { "mac": "04:29:2e:cf:df:b4", "node-id": "dtn://phone/", "enabled": true },
                    { "mac": "aa:bb:cc:dd:ee:ff", "enabled": false }
                ]
            }),
        };

        let extracted = extract_configured_peers(&bt_type);
        assert_eq!(extracted.len(), 2);
        assert_eq!(extracted[0].target, "04:29:2E:CF:DF:B4");
        assert_eq!(extracted[0].node_id.as_deref(), Some("dtn://phone/"));
        assert_eq!(extracted[1].target, "AA:BB:CC:DD:EE:FF");
        assert!(extracted[1].node_id.is_none());

        let mgr = ClaManager::new();
        let dialed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let cfg = ClaConfig {
            name: "bt0".to_string(),
            enabled: true,
            advertise: true,
            aliases: vec!["HANDHELD".to_string()],
            cla_type: bt_type,
            policy: None,
            schedule: None,
            max_retries: None,
            modem_process: None,
            cat_control: None,
        };
        let mut entry = ManagedClaEntry::from_config(cfg);
        entry.runtime_handle = Some(Arc::new(RecordingBtHandle {
            dialed: dialed.clone(),
        }));
        mgr.register_managed_cla(entry).await;

        let peers = mgr.list_cla_peers("bt0").await?;
        assert_eq!(peers.len(), 2);
        let p0 = peers
            .iter()
            .find(|p| p.id == "04:29:2E:CF:DF:B4")
            .ok_or("phone peer missing")?;
        assert!(p0.enabled);
        let p1 = peers
            .iter()
            .find(|p| p.id == "AA:BB:CC:DD:EE:FF")
            .ok_or("disabled peer missing")?;
        assert!(!p1.enabled);

        // Atlas snapshot surfaces both peers with canonical MAC targets and BLUETOOTH alias.
        let atlas = mgr.atlas_cla_snapshot().await;
        assert_eq!(atlas.len(), 1);
        assert_eq!(
            atlas[0].effective_aliases,
            vec!["BLUETOOTH".to_string(), "HANDHELD".to_string()]
        );
        assert_eq!(atlas[0].configured_peers.len(), 2);
        assert_eq!(atlas[0].configured_peers[0].target, "04:29:2E:CF:DF:B4");

        // Case-insensitive connect_peer resolves to normalized uppercase MAC and calls open_window.
        mgr.connect_peer("04:29:2e:cf:df:b4").await?;
        assert_eq!(
            *dialed.lock().unwrap_or_else(|e| e.into_inner()),
            vec![Some("04:29:2E:CF:DF:B4".to_string())]
        );

        // Disabled peer cannot be dialed via connect_peer.
        assert!(mgr.connect_peer("aa:bb:cc:dd:ee:ff").await.is_err());

        Ok(())
    }

    #[tokio::test]
    async fn test_upsert_and_peer_toggle_lossless_persistence_bluetooth_and_aprs()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::config::cla::ClaType;

        let dir = tempfile::tempdir()?;
        let cfg_path = dir.path().join("config.toml");
        let initial_toml = r#"# Top-level operator comment
callsign = "F4JXQ"
node-id = "dtn://f4jxq/"

[storage]
# Volatile test storage
in-memory = true

[[clas]]
# Bluetooth link to Android phone
name = "bt0"
type = "cscl-bluetooth"
enabled = true
adapter = "hci0"

[clas.cscl]
# CSCL framing parameters
local-mru = 16384
ack-rto = "15s"

[[clas.peers]]
# Operator phone
mac = "04:29:2E:CF:DF:B4"
node-id = "dtn://phone/"
enabled = true

[[clas]]
# VHF 2m APRS gateway
name = "aprs0"
type = "aprs-kiss"
enabled = true
aliases = ["2M"]
callsign = "F4JXQ-10"
kiss-addr = "127.0.0.1:8001"
local-callsigns = ["F4JXQ"]
tx-path = ["WIDE1-1", "WIDE2-1"]
explicit-destinations = ["F4ABC-7"]
senml-target-eid = "dtn://f4jxq/senml"
"#;
        std::fs::write(&cfg_path, initial_toml)?;

        let loaded = crate::config::HamConfig::load(Some(&cfg_path))?;
        let mgr = ClaManager::new();
        mgr.configure_runtime(Some(cfg_path.clone()), Some("F4JXQ".to_string()), None)
            .await;
        for cla in loaded.clas {
            mgr.register_managed_cla(ManagedClaEntry::from_config(cla))
                .await;
        }

        // Verify get_cla_detail marks aprs-kiss as RF and cscl-bluetooth as non-RF.
        let bt_detail = mgr.get_cla_detail("bt0").await.ok_or("bt0 missing")?;
        assert!(!bt_detail.capabilities.is_rf);
        assert_eq!(bt_detail.summary.effective_aliases, vec!["BLUETOOTH"]);
        let aprs_detail = mgr.get_cla_detail("aprs0").await.ok_or("aprs0 missing")?;
        assert!(aprs_detail.capabilities.is_rf);
        assert_eq!(aprs_detail.summary.effective_aliases, vec!["2M", "APRS"]);

        // 1. disable_peer / enable_peer on Bluetooth peer persists via toml_edit and updates in-memory config.
        mgr.disable_peer("bt0", "04:29:2e:cf:df:b4").await?;
        let bt_peers = mgr.list_cla_peers("bt0").await?;
        assert!(!bt_peers[0].enabled);
        let bt_cfg_mem = mgr.get_cla_config("bt0").await.ok_or("bt0 missing")?;
        if let ClaType::Other { config, .. } = &bt_cfg_mem.cla_type {
            assert_eq!(config["peers"][0]["enabled"], serde_json::json!(false));
        } else {
            return Err("expected Other for bt0".into());
        }

        let after_disable = std::fs::read_to_string(&cfg_path)?;
        assert!(after_disable.contains("# Top-level operator comment"));
        assert!(after_disable.contains("# Bluetooth link to Android phone"));
        assert!(after_disable.contains("# CSCL framing parameters"));
        assert!(after_disable.contains("# Operator phone"));
        assert!(after_disable.contains("# VHF 2m APRS gateway"));

        mgr.enable_peer("bt0", "04:29:2E:CF:DF:B4").await?;
        assert!(mgr.list_cla_peers("bt0").await?[0].enabled);

        // 2. upsert_cla on aprs0 updates fields while preserving comments on both CLAs.
        let mut aprs_cfg = mgr.get_cla_config("aprs0").await.ok_or("aprs0 missing")?;
        if let ClaType::Other { config, .. } = &mut aprs_cfg.cla_type {
            config["tx-path"] = serde_json::json!(["WIDE1-1"]);
            config["explicit-destinations"] = serde_json::json!(["F4ABC-7", "dtn://k2stat/**"]);
            config["local-callsigns"] = serde_json::json!(["F4JXQ", "F4JXQ-9"]);
            config["senml-target-eid"] = serde_json::json!("dtn://f4jxq/wx");
        }
        mgr.upsert_cla(aprs_cfg, false, true)
            .await
            .map_err(|(code, msg)| format!("upsert aprs0 failed ({code}): {msg}"))?;

        // 3. upsert_cla on bt0 updates nested [clas.cscl] and [[clas.peers]] while preserving comments.
        let mut bt_cfg = mgr.get_cla_config("bt0").await.ok_or("bt0 missing")?;
        if let ClaType::Other { config, .. } = &mut bt_cfg.cla_type {
            config["cscl"]["local-mru"] = serde_json::json!(4096);
            config["peers"]
                .as_array_mut()
                .ok_or("peers array missing")?
                .push(serde_json::json!({
                    "mac": "11:22:33:44:55:66",
                    "node-id": "dtn://tablet/",
                    "enabled": true
                }));
        }
        mgr.upsert_cla(bt_cfg, false, true)
            .await
            .map_err(|(code, msg)| format!("upsert bt0 failed ({code}): {msg}"))?;

        let final_toml = std::fs::read_to_string(&cfg_path)?;
        for comment in [
            "# Top-level operator comment",
            "# Volatile test storage",
            "# Bluetooth link to Android phone",
            "# CSCL framing parameters",
            "# Operator phone",
            "# VHF 2m APRS gateway",
        ] {
            assert!(
                final_toml.contains(comment),
                "missing comment '{comment}' in:\n{final_toml}"
            );
        }

        let reloaded = crate::config::HamConfig::load(Some(&cfg_path))?;
        assert_eq!(reloaded.clas.len(), 2);
        let reloaded_bt = reloaded
            .clas
            .iter()
            .find(|c| c.name == "bt0")
            .ok_or("bt0 missing")?;
        if let ClaType::Other { config, .. } = &reloaded_bt.cla_type {
            assert_eq!(config["cscl"]["local-mru"], serde_json::json!(4096));
            assert_eq!(config["peers"].as_array().map(Vec::len), Some(2));
        } else {
            return Err("expected Other for bt0".into());
        }
        let reloaded_aprs = reloaded
            .clas
            .iter()
            .find(|c| c.name == "aprs0")
            .ok_or("aprs0 missing")?;
        if let ClaType::Other { config, .. } = &reloaded_aprs.cla_type {
            assert_eq!(config["tx-path"], serde_json::json!(["WIDE1-1"]));
            assert_eq!(
                config["local-callsigns"],
                serde_json::json!(["F4JXQ", "F4JXQ-9"])
            );
            assert_eq!(
                config["explicit-destinations"],
                serde_json::json!(["F4ABC-7", "dtn://k2stat/**"])
            );
            assert_eq!(
                config["senml-target-eid"],
                serde_json::json!("dtn://f4jxq/wx")
            );
        } else {
            return Err("expected Other for aprs0".into());
        }

        Ok(())
    }
}
