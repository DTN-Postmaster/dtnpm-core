//! Runtime CLA supervision, 10-state operational machine, external modem CLI process manager,
//! console ring buffer, and dry-run configuration validator.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hardy_async::async_trait;
use hardy_bpa::cla::{Cla, ClaInit};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::{Mutex, RwLock, broadcast};
use tracing::info;

use crate::cat_rigctld::{CatTelemetrySnapshot, PttTelemetryDto};
use crate::config::cla::{ClaConfig, ClaType, ModemProcessConfig, ScheduleConfig};
use crate::coordinator::CoordinatorWindowStatus;
use crate::coordinator::cron::CronExpr;
use crate::kiss_hw::{KissHardwareRequest, KissHardwareState};

/// Returns current UTC epoch milliseconds.
#[must_use]
pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Exclusive 10-state operational machine for a Convergence Layer Adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ClaOperationalState {
    Disabled,
    ModemStarting,
    IdleScheduled,
    IdleManual,
    Listening,
    Connecting,
    Connected,
    Draining,
    PausedByUser,
    Error,
}

impl ClaOperationalState {
    /// Returns `true` when network/port/engine fields must be locked in the UI & PUT API.
    #[must_use]
    pub fn is_config_network_locked(&self) -> bool {
        matches!(
            self,
            Self::ModemStarting | Self::Connecting | Self::Connected | Self::Draining
        )
    }

    /// Returns `true` when the CLA counts as active/healthy in the node summary banner.
    #[must_use]
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Listening | Self::Connecting | Self::Connected | Self::Draining
        )
    }

    /// Returns the canonical `snake_case` identifier for this operational state.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ModemStarting => "modem_starting",
            Self::IdleScheduled => "idle_scheduled",
            Self::IdleManual => "idle_manual",
            Self::Listening => "listening",
            Self::Connecting => "connecting",
            Self::Connected => "connected",
            Self::Draining => "draining",
            Self::PausedByUser => "paused_by_user",
            Self::Error => "error",
        }
    }
}

/// A single line in a CLA's live TNC/Modem/CAT console backlog.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaConsoleEntry {
    pub id: u64,
    pub server_ts_ms: u64,
    pub cla: String,
    pub tag: String, // "CMD" | "TNC" | "CAT" | "LTP" | "HQFBP" | "MODEM"
    pub line: String,
}

/// Bounded 200-entry ring buffer + broadcast channel for per-CLA console lines.
pub struct ClaConsoleBuffer {
    entries: Mutex<VecDeque<ClaConsoleEntry>>,
    next_id: std::sync::atomic::AtomicU64,
    tx: broadcast::Sender<ClaConsoleEntry>,
}

impl Default for ClaConsoleBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl ClaConsoleBuffer {
    #[must_use]
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            entries: Mutex::new(VecDeque::with_capacity(200)),
            next_id: std::sync::atomic::AtomicU64::new(1),
            tx,
        }
    }

    pub async fn push(&self, cla: &str, tag: &str, line: impl Into<String>) {
        let entry = ClaConsoleEntry {
            id: self
                .next_id
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            server_ts_ms: now_epoch_ms(),
            cla: cla.to_string(),
            tag: tag.to_string(),
            line: line.into(),
        };
        {
            let mut guard = self.entries.lock().await;
            if guard.len() >= 200 {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.tx.send(entry);
    }

    pub async fn snapshot(&self, limit: usize) -> Vec<ClaConsoleEntry> {
        let guard = self.entries.lock().await;
        let skip = guard.len().saturating_sub(limit);
        guard.iter().skip(skip).cloned().collect()
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ClaConsoleEntry> {
        self.tx.subscribe()
    }
}

/// Managed external modem CLI subprocess state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModemProcessStatus {
    pub managed: bool,
    pub running: bool,
    pub pid: Option<u32>,
    pub last_exit: Option<String>,
}

/// In-flight bundle transfer progress on a CLA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InFlightTransferDto {
    pub bundle_id: String,
    pub display_name: String,
    pub sent_bytes: u64,
    pub total_bytes: u64,
    pub progress_pct: u8,
}

/// Queued bundle summary item for a CLA.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaQueuedBundleDto {
    pub id: String,
    pub destination: String,
    pub routing_mode: String,
    pub size: usize,
    pub ttl_remaining_sec: u64,
    pub status: String,
}

/// Queue summary for a CLA.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClaQueueSummaryDto {
    pub queued_bundles: usize,
    pub queued_bytes: usize,
    pub min_ttl_sec: Option<u64>,
    pub high_queue_warning: bool,
    pub in_flight: Option<InFlightTransferDto>,
}

/// Protocol-specific TNC telemetry snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TncTelemetryDto {
    pub online: bool,
    pub sampled_at_ms: Option<u64>,
    pub protocol: String,
    pub snr_db: Option<f32>,
    pub bandwidth_hz: Option<u32>,
    pub phy_rate_bps: Option<u32>,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub retries: u32,
    pub ltp_turnaround: Option<LtpTurnaroundDto>,
    pub hqfbp_burst: Option<HqfbpBurstDto>,
    pub kiss_hw: Option<KissHardwareState>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LtpTurnaroundDto {
    pub mode: String,
    pub waiting: bool,
    pub elapsed_ms: u64,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HqfbpBurstDto {
    pub encoding_summary: String,
    pub emitted_blocks: usize,
    pub total_blocks: usize,
}

/// Per-CLA live telemetry item pushed over SSE (`cla_telemetry` at 1 Hz).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaTelemetryItem {
    pub name: String,
    pub sampled_at_ms: u64,
    pub state: ClaOperationalState,
    pub active_peer: Option<String>,
    pub ptt: PttTelemetryDto,
    pub cat: CatTelemetrySnapshot,
    pub tnc: TncTelemetryDto,
    pub queue: ClaQueueSummaryDto,
}

/// Overview item for `GET /api/v1/clas`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaSummaryItem {
    pub name: String,
    pub cla_type: String,
    pub enabled: bool,
    pub unidirectional: bool,
    pub effective_aliases: Vec<String>,
    pub configured_aliases: Vec<String>,
    pub state: ClaOperationalState,
    pub active_peer: Option<String>,
    pub error_detail: Option<String>,
    pub window: CoordinatorWindowStatus,
    pub modem_process: ModemProcessStatus,
    pub ptt: PttTelemetryDto,
    pub cat: CatTelemetrySnapshot,
    pub tnc: TncTelemetryDto,
    pub queue: ClaQueueSummaryDto,
    pub recommended_quick_action: String,
    pub config: ClaConfig,
}

/// Node health summary counts for the Multi-CLA dashboard banner.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeLinkHealthSummary {
    pub active_count: usize,
    pub scheduled_idle_count: usize,
    pub error_count: usize,
    pub total_queued_bundles: usize,
}

/// Response payload for `GET /api/v1/clas`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaOverviewListResponse {
    pub server_ts_ms: u64,
    pub node_summary: NodeLinkHealthSummary,
    pub clas: Vec<ClaSummaryItem>,
}

/// Capability flags discovered for a CLA.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClaCapabilitiesDto {
    pub supports_kiss_set_hardware: bool,
    pub has_cat_rigctld: bool,
    pub has_managed_modem: bool,
    pub is_rf: bool,
    pub unidirectional: bool,
    pub config_locked_by_session: bool,
}

/// Detailed response payload for `GET /api/v1/clas/{name}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaDetailResponse {
    pub server_ts_ms: u64,
    pub summary: ClaSummaryItem,
    pub inherited_callsign: Option<String>,
    pub capabilities: ClaCapabilitiesDto,
    pub queue_items: Vec<ClaQueuedBundleDto>,
    pub console_backlog: Vec<ClaConsoleEntry>,
}

/// Validation issue for `POST /api/v1/clas/validate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaValidationIssue {
    pub field: String,
    pub message: String,
}

/// Response payload for `POST /api/v1/clas/validate`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaValidateResponse {
    pub valid: bool,
    pub errors: Vec<ClaValidationIssue>,
    pub warnings: Vec<ClaValidationIssue>,
    pub effective_aliases: Vec<String>,
    pub next_windows_utc: Vec<String>,
}

/// Runtime control handle implemented by concrete CLA wrappers in `dtnpm`.
#[async_trait]
pub trait ClaRuntimeHandle: Send + Sync {
    async fn open_window(
        &self,
        _peer: Option<String>,
        _duration: Duration,
        _until_drained: bool,
    ) -> Result<(), String> {
        Err("Manual window opening not supported for this CLA".to_string())
    }

    async fn abort(&self) -> Result<(), String> {
        Ok(())
    }

    async fn resume(&self) -> Result<(), String> {
        Ok(())
    }

    async fn apply_kiss_hardware(&self, _req: KissHardwareRequest) -> Result<(), String> {
        Err("KISS SetHardware not supported for this CLA".to_string())
    }

    async fn send_raw_command(&self, _cmd: &str) -> Result<(), String> {
        Err("Raw TNC commands not supported for this CLA".to_string())
    }

    async fn snapshot_tnc(&self) -> TncTelemetryDto {
        TncTelemetryDto::default()
    }

    async fn shutdown_and_unregister(&self);
}

/// Runtime bundle returned by [`ClaEngineFactory::build_and_register`] for both startup and hot-reload.
pub struct ClaBuiltRuntime {
    pub cla: Arc<dyn Cla>,
    pub init: ClaInit,
    pub runtime_handle: Arc<dyn ClaRuntimeHandle>,
    pub coordinator_cmd: Option<tokio::sync::mpsc::Sender<crate::coordinator::CoordinatorCommand>>,
    pub coordinator_status:
        Option<tokio::sync::watch::Receiver<crate::coordinator::CoordinatorWindowStatus>>,
    pub modem_supervisor: Option<Arc<ModemProcessSupervisor>>,
    pub cat_rx: Option<tokio::sync::watch::Receiver<CatTelemetrySnapshot>>,
    pub cancel_tx: Option<tokio::sync::watch::Sender<bool>>,
    pub initial_error: Option<String>,
}

/// Factory trait implemented by `dtnpm` to instantiate and hot-register CLAs at runtime.
#[async_trait]
pub trait ClaEngineFactory: Send + Sync {
    async fn build_and_register(
        &self,
        cfg: &ClaConfig,
        root_callsign: Option<&str>,
    ) -> anyhow::Result<ClaBuiltRuntime>;
}

/// Validates a `ClaConfig` dry-run without touching disk or BPA.
#[must_use]
pub fn validate_cla_config_dry_run(cfg: &ClaConfig, preview_windows: usize) -> ClaValidateResponse {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if cfg.name.trim().is_empty() {
        errors.push(ClaValidationIssue {
            field: "name".to_string(),
            message: "CLA name is required".to_string(),
        });
    } else if !cfg
        .name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        errors.push(ClaValidationIssue {
            field: "name".to_string(),
            message: "CLA name must contain only ASCII letters, digits, '-' or '_'".to_string(),
        });
    }

    match &cfg.cla_type {
        ClaType::MercuryArq(m) => {
            if m.control_addr == m.data_addr {
                errors.push(ClaValidationIssue {
                    field: "data-addr".to_string(),
                    message: "Data port must differ from Control port".to_string(),
                });
            }
            for (idx, p) in m.peers.iter().enumerate() {
                if p.callsign.trim().is_empty() {
                    errors.push(ClaValidationIssue {
                        field: format!("peers.{idx}.callsign"),
                        message: "Peer callsign is required".to_string(),
                    });
                }
            }
        }
        ClaType::Other { cla_type, config } => {
            let norm = cla_type.trim().to_ascii_lowercase();
            if norm == "ltp" {
                if let Some(transport) = config.get("transport") {
                    let ttype = transport
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("udp");
                    if ttype == "kiss-tcp"
                        && transport
                            .get("server-addr")
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse::<SocketAddr>().ok())
                            .is_none()
                    {
                        errors.push(ClaValidationIssue {
                            field: "transport.server-addr".to_string(),
                            message: "Valid IP:port SocketAddr is required for kiss-tcp"
                                .to_string(),
                        });
                    }
                }
            } else if norm == "hqfbp" {
                if let Some(transport) = config.get("transport") {
                    let ttype = transport
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("udp");
                    if ttype == "kiss-tcp"
                        && transport
                            .get("server-addr")
                            .and_then(|v| v.as_str())
                            .and_then(|s| s.parse::<SocketAddr>().ok())
                            .is_none()
                    {
                        errors.push(ClaValidationIssue {
                            field: "transport.server-addr".to_string(),
                            message: "Valid IP:port SocketAddr is required for kiss-tcp"
                                .to_string(),
                        });
                    } else if ttype == "kiss-serial" {
                        if transport
                            .get("device")
                            .and_then(|v| v.as_str())
                            .is_none_or(|s| s.trim().is_empty())
                        {
                            errors.push(ClaValidationIssue {
                                field: "transport.device".to_string(),
                                message: "Serial device path is required for kiss-serial"
                                    .to_string(),
                            });
                        }
                        if transport
                            .get("baud-rate")
                            .and_then(|v| v.as_u64())
                            .is_some_and(|b| b == 0)
                        {
                            errors.push(ClaValidationIssue {
                                field: "transport.baud-rate".to_string(),
                                message: "Serial baud-rate must be greater than 0".to_string(),
                            });
                        }
                    }
                }
                let enc = config
                    .get("default-bundle-encodings")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let hw_profile = config
                    .get("transport")
                    .and_then(|t| t.get("hardware-profile"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("auto");
                if hw_profile.eq_ignore_ascii_case("esp-pdu-tnc")
                    && enc.to_ascii_lowercase().contains("rs(255")
                {
                    warnings.push(ClaValidationIssue {
                        field: "default-bundle-encodings".to_string(),
                        message: "Reed-Solomon rs(255,233) exceeds the 250-byte ESP-NOW MTU; use RaptorQ (e.g. 'gzip, crc32, rq(dlen, 140, 2), h')".to_string(),
                    });
                }
            }
        }
        ClaType::TcpClv4(_) => {}
    }

    if let Some(ref cat) = cfg.cat_control
        && cat.enabled
        && cat.poll_interval.is_zero()
    {
        errors.push(ClaValidationIssue {
            field: "cat-control.poll-interval".to_string(),
            message: "CAT poll-interval must be greater than 0".to_string(),
        });
    }

    if let Some(ref modem) = cfg.modem_process
        && modem.enabled
        && let Err(msg) = validate_modem_process_config(modem)
    {
        errors.push(ClaValidationIssue {
            field: "modem-process.binary-path".to_string(),
            message: msg,
        });
    }

    let mut next_windows_utc = Vec::new();
    if let Some(ref sched) = cfg.schedule {
        match sched {
            ScheduleConfig::Recurring { cron, .. } => match CronExpr::parse(cron) {
                Ok(expr) => {
                    for dt in
                        expr.upcoming_windows(OffsetDateTime::now_utc(), preview_windows.min(10))
                    {
                        if let Ok(s) = dt.format(&time::format_description::well_known::Rfc3339) {
                            next_windows_utc.push(s);
                        }
                    }
                }
                Err(e) => {
                    errors.push(ClaValidationIssue {
                        field: "schedule.cron".to_string(),
                        message: format!("Invalid cron expression: {e}"),
                    });
                }
            },
            ScheduleConfig::OneShot { start, .. } => {
                if let Some(s) = start {
                    next_windows_utc.push(s.clone());
                }
            }
        }
    }

    ClaValidateResponse {
        valid: errors.is_empty(),
        errors,
        warnings,
        effective_aliases: cfg.effective_aliases(),
        next_windows_utc,
    }
}

const ALLOWED_MODEM_BINARIES: &[&str] = &[
    "direwolf",
    "mercury",
    "rigctld",
    "esp-pdu-tnc",
    "kissattach",
    "tncattach",
    "soundmodem",
    "ardopcf",
    "vara",
    "pat",
];

const ALLOWED_MODEM_DIRS: &[&str] = &["/usr/bin", "/usr/local/bin", "/bin", "/sbin", "/usr/sbin"];

/// Validates a managed modem process configuration against path/argument injection and binary allowlisting.
pub fn validate_modem_process_config(modem: &ModemProcessConfig) -> Result<(), String> {
    let trimmed = modem.binary_path.trim();
    if trimmed.is_empty() {
        return Err("Modem binary path is required when auto-launch is enabled".to_string());
    }
    if trimmed.contains(['\0', '\r', '\n']) || trimmed.contains("..") {
        return Err("Modem binary path contains unsafe characters".to_string());
    }
    let path = std::path::Path::new(trimmed);
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if !ALLOWED_MODEM_BINARIES.contains(&file_name.as_str()) {
        return Err(format!(
            "Modem binary '{file_name}' is not in the permitted modem allowlist ({})",
            ALLOWED_MODEM_BINARIES.join(", ")
        ));
    }
    if trimmed.contains('/') || trimmed.contains('\\') {
        let parent = path
            .parent()
            .and_then(|p| {
                std::fs::canonicalize(p)
                    .ok()
                    .or_else(|| Some(p.to_path_buf()))
            })
            .unwrap_or_default();
        let parent_str = parent.to_string_lossy();
        if !ALLOWED_MODEM_DIRS.iter().any(|d| parent_str == *d) {
            return Err(format!(
                "Modem binary directory '{}' is not in permitted system directories",
                parent_str
            ));
        }
    }
    for arg in &modem.args {
        if arg.contains(['\0', '\r', '\n']) {
            return Err("Modem arguments contain unsafe control characters".to_string());
        }
    }
    if let Some(ref wd) = modem.working_dir {
        let wd_str = wd.to_string_lossy();
        if wd_str.contains(['\0', '\r', '\n']) || wd_str.contains("..") {
            return Err("Modem working_dir contains unsafe characters".to_string());
        }
    }
    Ok(())
}

/// Manages an external modem CLI child process without invoking a shell.
pub struct ModemProcessSupervisor {
    cla_name: String,
    config: ModemProcessConfig,
    console: Arc<ClaConsoleBuffer>,
    status: Arc<RwLock<ModemProcessStatus>>,
    stop_tx: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    reaper_handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl ModemProcessSupervisor {
    #[must_use]
    pub fn new(
        cla_name: impl Into<String>,
        config: ModemProcessConfig,
        console: Arc<ClaConsoleBuffer>,
    ) -> Self {
        let managed = config.enabled;
        Self {
            cla_name: cla_name.into(),
            config,
            console,
            status: Arc::new(RwLock::new(ModemProcessStatus {
                managed,
                running: false,
                pid: None,
                last_exit: None,
            })),
            stop_tx: Mutex::new(None),
            reaper_handle: Mutex::new(None),
        }
    }

    pub async fn status(&self) -> ModemProcessStatus {
        self.status.read().await.clone()
    }

    async fn spawn_once_for(
        cla_name: &str,
        config: &ModemProcessConfig,
        console: &Arc<ClaConsoleBuffer>,
    ) -> Result<(u32, tokio::process::Child), String> {
        validate_modem_process_config(config)?;
        let mut cmd = tokio::process::Command::new(config.binary_path.trim());
        cmd.args(&config.args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        if let Some(ref wd) = config.working_dir {
            let canon = std::fs::canonicalize(wd)
                .map_err(|e| format!("Invalid modem working_dir '{}': {e}", wd.display()))?;
            cmd.current_dir(canon);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn modem '{}': {e}", config.binary_path))?;
        let pid = child.id().unwrap_or(0);
        info!(cla = %cla_name, pid = pid, "Started managed modem CLI process");

        if let Some(stdout) = child.stdout.take() {
            let console = console.clone();
            let name = cla_name.to_string();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    console.push(&name, "MODEM", line).await;
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let console = console.clone();
            let name = cla_name.to_string();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    console.push(&name, "MODEM", line).await;
                }
            });
        }
        Ok((pid, child))
    }

    pub async fn start(&self) -> Result<Option<u32>, String> {
        if !self.config.enabled {
            return Ok(None);
        }
        self.stop().await;

        let (pid, child) =
            Self::spawn_once_for(&self.cla_name, &self.config, &self.console).await?;
        {
            let mut st = self.status.write().await;
            st.managed = true;
            st.running = true;
            st.pid = (pid > 0).then_some(pid);
            st.last_exit = None;
        }

        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        *self.stop_tx.lock().await = Some(stop_tx);

        let status_arc = self.status.clone();
        let console = self.console.clone();
        let cla_name = self.cla_name.clone();
        let config = self.config.clone();

        let handle = tokio::spawn(async move {
            let mut current_child = child;
            let mut started_at = std::time::Instant::now();
            let mut backoff_secs = 1u64;

            loop {
                let exit_res = tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            let _ = current_child.kill().await;
                            let _ = tokio::time::timeout(Duration::from_millis(400), current_child.wait()).await;
                            let mut st = status_arc.write().await;
                            st.running = false;
                            st.pid = None;
                            break;
                        }
                        continue;
                    }
                    res = current_child.wait() => res,
                };

                match exit_res {
                    Ok(exit) => {
                        let code_str = exit
                            .code()
                            .map_or_else(|| "signal".to_string(), |c| format!("exit {c}"));
                        {
                            let mut st = status_arc.write().await;
                            st.running = false;
                            st.pid = None;
                            st.last_exit = Some(code_str.clone());
                        }
                        console
                            .push(
                                &cla_name,
                                "MODEM",
                                format!("Modem process exited ({code_str})"),
                            )
                            .await;
                    }
                    Err(e) => {
                        let mut st = status_arc.write().await;
                        st.running = false;
                        st.pid = None;
                        st.last_exit = Some(format!("wait error: {e}"));
                    }
                }

                if !config.auto_restart || *stop_rx.borrow() {
                    break;
                }
                if started_at.elapsed() > Duration::from_secs(30) {
                    backoff_secs = 1;
                }

                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                }
                if *stop_rx.borrow() {
                    break;
                }
                backoff_secs = (backoff_secs * 2).min(30);

                match Self::spawn_once_for(&cla_name, &config, &console).await {
                    Ok((new_pid, new_child)) => {
                        current_child = new_child;
                        started_at = std::time::Instant::now();
                        let mut st = status_arc.write().await;
                        st.running = true;
                        st.pid = (new_pid > 0).then_some(new_pid);
                    }
                    Err(e) => {
                        console
                            .push(&cla_name, "MODEM", format!("Auto-restart failed: {e}"))
                            .await;
                    }
                }
            }
        });
        *self.reaper_handle.lock().await = Some(handle);
        Ok((pid > 0).then_some(pid))
    }

    pub async fn stop(&self) {
        if let Some(tx) = self.stop_tx.lock().await.take() {
            let _ = tx.send(true);
        }
        if let Some(mut handle) = self.reaper_handle.lock().await.take()
            && tokio::time::timeout(Duration::from_secs(2), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
        }
        let mut st = self.status.write().await;
        st.running = false;
        st.pid = None;
    }

    pub async fn restart(&self) -> Result<Option<u32>, String> {
        self.stop().await;
        self.start().await
    }
}

/// Sorts CLA summary items by operational priority:
/// `ERROR` -> `CONNECTED` (TX active first) -> `DRAINING` -> `CONNECTING` -> highest queue -> rest.
pub fn sort_clas_by_priority(items: &mut [ClaSummaryItem]) {
    items.sort_by(|a, b| {
        fn rank(item: &ClaSummaryItem) -> (u8, std::cmp::Reverse<usize>, &str) {
            let state_rank = match item.state {
                ClaOperationalState::Error => 0,
                ClaOperationalState::Connected if item.ptt.state == "TX" => 1,
                ClaOperationalState::Connected => 2,
                ClaOperationalState::Draining => 3,
                ClaOperationalState::Connecting => 4,
                ClaOperationalState::ModemStarting => 5,
                ClaOperationalState::PausedByUser => 6,
                ClaOperationalState::Listening => 7,
                ClaOperationalState::IdleScheduled => 8,
                ClaOperationalState::IdleManual => 9,
                ClaOperationalState::Disabled => 10,
            };
            (
                state_rank,
                std::cmp::Reverse(item.queue.queued_bundles),
                item.name.as_str(),
            )
        }
        rank(a).cmp(&rank(b))
    });
}

/// Computes `recommended_quick_action` for a CLA based on its 10-state machine.
#[must_use]
pub fn recommended_quick_action(state: ClaOperationalState) -> &'static str {
    match state {
        ClaOperationalState::Connected
        | ClaOperationalState::Connecting
        | ClaOperationalState::Draining
        | ClaOperationalState::ModemStarting => "abort",
        ClaOperationalState::IdleScheduled
        | ClaOperationalState::IdleManual
        | ClaOperationalState::Listening => "open_window",
        ClaOperationalState::PausedByUser | ClaOperationalState::Disabled => "resume",
        ClaOperationalState::Error => "restart_modem",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::cla::{ClaConfig, ClaType, MercuryArqHamConfig};

    #[test]
    fn test_validate_dry_run_mercury_duplicate_ports_and_cron_windows() {
        let cfg = ClaConfig {
            name: "mercury-a".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::MercuryArq(MercuryArqHamConfig {
                control_addr: "127.0.0.1:8300".parse().unwrap(),
                data_addr: "127.0.0.1:8300".parse().unwrap(),
                ..Default::default()
            }),
            policy: None,
            schedule: Some(ScheduleConfig::Recurring {
                cron: "0 */15 * * * *".to_string(),
                duration: Duration::from_secs(60),
            }),
            aliases: vec!["40m".to_string()],
            modem_process: None,
            cat_control: None,
        };
        let res = validate_cla_config_dry_run(&cfg, 3);
        assert!(!res.valid);
        assert!(res.errors.iter().any(|e| e.field == "data-addr"));
        assert_eq!(res.effective_aliases, vec!["40M", "MERCURY"]);
        assert_eq!(res.next_windows_utc.len(), 3);
    }

    #[test]
    fn test_modem_binary_allowlist_and_path_hardening() {
        let mk = |path: &str| ModemProcessConfig {
            enabled: true,
            preset: Default::default(),
            binary_path: path.to_string(),
            args: Vec::new(),
            working_dir: None,
            auto_restart: false,
        };
        assert!(validate_modem_process_config(&mk("direwolf")).is_ok());
        assert!(validate_modem_process_config(&mk("/usr/bin/direwolf")).is_ok());
        assert!(validate_modem_process_config(&mk("/usr/bin/socat")).is_err());
        assert!(validate_modem_process_config(&mk("socat")).is_err());
        assert!(validate_modem_process_config(&mk("/tmp/direwolf")).is_err());
        assert!(validate_modem_process_config(&mk("/tmp/direwolf.sh")).is_err());
        assert!(validate_modem_process_config(&mk("/usr/bin/direwolf.sh")).is_err());
    }
}
