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
use crate::config::ProcessPolicyConfig;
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
    #[serde(default)]
    pub error_detail: Option<String>,
    #[serde(default)]
    pub window: CoordinatorWindowStatus,
    #[serde(default)]
    pub peers: Vec<crate::cla_manager::ManagedPeerEntry>,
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
    #[serde(default)]
    pub peers: Vec<crate::cla_manager::ManagedPeerEntry>,
    pub modem_process: ModemProcessStatus,
    #[serde(default)]
    pub cat_process: ModemProcessStatus,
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
    #[serde(default)]
    pub has_managed_cat: bool,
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

    /// Runtime-only pause (`PAUSED_BY_USER`): immediately aborts active TX/sessions and silences inbound.
    async fn pause(&self) -> Result<(), String> {
        self.abort().await
    }

    /// Persisted disable (`DISABLED`): immediately aborts active TX/sessions and silences inbound in-place.
    async fn disable(&self) -> Result<(), String> {
        self.pause().await
    }

    /// Persisted enable: restores runtime readiness in-place without reinstantiating.
    async fn enable(&self) -> Result<(), String> {
        self.resume().await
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
    pub coordinator_cmds: Vec<tokio::sync::mpsc::Sender<crate::coordinator::CoordinatorCommand>>,
    pub coordinator_status:
        Option<tokio::sync::watch::Receiver<crate::coordinator::CoordinatorWindowStatus>>,
    pub modem_supervisor: Option<Arc<ModemProcessSupervisor>>,
    pub cat_supervisor: Option<Arc<ModemProcessSupervisor>>,
    pub cat_rx: Option<tokio::sync::watch::Receiver<CatTelemetrySnapshot>>,
    pub cancel_tx: Option<tokio::sync::watch::Sender<bool>>,
    pub lifecycle_gate: Option<Arc<crate::cla_observer::ClaLifecycleGate>>,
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

/// Origin of a process configuration used to enforce the host/WebUI trust boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigTrustSource {
    /// Loaded from the local `dtnpm.toml` / `dtnpm.yaml` file on disk.
    LocalFile,
    /// Submitted or modified through the WebUI / REST API.
    WebApi,
}

/// Validates a `ClaConfig` dry-run against the default WebUI trust policy.
#[must_use]
pub fn validate_cla_config_dry_run(cfg: &ClaConfig, preview_windows: usize) -> ClaValidateResponse {
    validate_cla_config_dry_run_with_policy(
        cfg,
        preview_windows,
        &ProcessPolicyConfig::default(),
        ConfigTrustSource::WebApi,
    )
}

/// Validates a `ClaConfig` dry-run without touching disk or BPA, using the provided [`ProcessPolicyConfig`]
/// and [`ConfigTrustSource`].
#[must_use]
pub fn validate_cla_config_dry_run_with_policy(
    cfg: &ClaConfig,
    preview_windows: usize,
    policy: &ProcessPolicyConfig,
    source: ConfigTrustSource,
) -> ClaValidateResponse {
    validate_cla_config_dry_run_with_sources(cfg, preview_windows, policy, source, source)
}

/// Validates a `ClaConfig` dry-run with independent [`ConfigTrustSource`] values for the
/// external modem process (`modem_source`) and CAT `rigctld` process (`cat_source`).
#[must_use]
pub fn validate_cla_config_dry_run_with_sources(
    cfg: &ClaConfig,
    preview_windows: usize,
    policy: &ProcessPolicyConfig,
    modem_source: ConfigTrustSource,
    cat_source: ConfigTrustSource,
) -> ClaValidateResponse {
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
            } else if norm == "cscl-bluetooth" || norm == "bluetooth" {
                validate_bluetooth_cscl_config(config, &mut errors, &mut warnings);
            } else if norm == "aprs-kiss" || norm == "aprs" {
                validate_aprs_kiss_config(config, &mut errors, &mut warnings);
            }
        }
        ClaType::TcpClv4(_) => {}
    }

    if let Some(ref cat) = cfg.cat_control
        && cat.enabled
    {
        if cat.poll_interval.is_zero() {
            errors.push(ClaValidationIssue {
                field: "cat-control.poll-interval".to_string(),
                message: "CAT poll-interval must be greater than 0".to_string(),
            });
        }
        if let Some(ref cat_proc) = cat.process
            && cat_proc.enabled
            && let Err(msg) = validate_managed_process_config(cat_proc, policy, cat_source)
        {
            errors.push(ClaValidationIssue {
                field: "cat-control.process.binary-path".to_string(),
                message: msg,
            });
        }
    }

    if let Some(ref modem) = cfg.modem_process
        && modem.enabled
        && let Err(msg) = validate_managed_process_config(modem, policy, modem_source)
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

fn json_get_alias<'a>(
    obj: &'a serde_json::Value,
    kebab: &str,
    snake: &str,
) -> Option<&'a serde_json::Value> {
    obj.get(kebab).or_else(|| obj.get(snake))
}

fn is_valid_bt_mac(mac: &str) -> bool {
    let norm = mac.trim();
    let mut count = 0usize;
    for part in norm.split(':') {
        count += 1;
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
    }
    count == 6
}

fn is_valid_uuid_str(raw: &str) -> bool {
    let s = raw
        .strip_prefix('{')
        .and_then(|inner| inner.strip_suffix('}'))
        .unwrap_or(raw);
    let bytes = s.as_bytes();
    if bytes.len() == 32 {
        return bytes.iter().all(|b| b.is_ascii_hexdigit());
    }
    if bytes.len() == 36 {
        return bytes.iter().enumerate().all(|(idx, b)| {
            if matches!(idx, 8 | 13 | 18 | 23) {
                *b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    }
    false
}

fn is_valid_ax25_ssid(ssid_str: &str) -> bool {
    !ssid_str.is_empty()
        && ssid_str.len() <= 2
        && ssid_str.bytes().all(|b| b.is_ascii_digit())
        && ssid_str.parse::<u8>().is_ok_and(|n| n <= 15)
}

fn is_valid_ax25_callsign(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((base, ssid_str)) = trimmed.split_once('-') {
        !base.is_empty()
            && base.len() <= 6
            && base.bytes().all(|b| b.is_ascii_alphanumeric())
            && is_valid_ax25_ssid(ssid_str)
    } else {
        trimmed.len() <= 6 && trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
    }
}

fn is_valid_aprs_addressee(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 9 {
        return false;
    }
    if let Some((base, ssid_str)) = trimmed.split_once('-') {
        !base.is_empty()
            && base.len() <= 6
            && base.bytes().all(|b| b.is_ascii_alphanumeric())
            && is_valid_ax25_ssid(ssid_str)
    } else {
        trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
    }
}

fn is_valid_host_port(addr: &str) -> bool {
    if addr.trim().is_empty() || addr.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((host, port_str)) = addr.rsplit_once(':') else {
        return false;
    };
    let host_valid = if host.starts_with('[') || host.ends_with(']') {
        host.starts_with('[') && host.ends_with(']') && host.len() > 2
    } else {
        !host.is_empty()
    };
    host_valid && port_str.parse::<u16>().is_ok_and(|p| p > 0)
}

fn validate_non_null_eid_field(field: &str, target: &str, errors: &mut Vec<ClaValidationIssue>) {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed != target {
        errors.push(ClaValidationIssue {
            field: field.to_string(),
            message: format!("Invalid BPv7 EID '{target}'"),
        });
        return;
    }
    match trimmed.parse::<hardy_bpv7::eid::Eid>() {
        Ok(hardy_bpv7::eid::Eid::Null) => errors.push(ClaValidationIssue {
            field: field.to_string(),
            message: format!("{field} cannot be dtn:none"),
        }),
        Ok(_) => {}
        Err(e) => errors.push(ClaValidationIssue {
            field: field.to_string(),
            message: format!("Invalid BPv7 EID '{target}': {e}"),
        }),
    }
}

fn validate_non_local_node_id_field(field: &str, raw: &str, errors: &mut Vec<ClaValidationIssue>) {
    let normalized = crate::normalize_eid(raw);
    match normalized.parse::<hardy_bpv7::eid::NodeId>() {
        Ok(hardy_bpv7::eid::NodeId::LocalNode) => errors.push(ClaValidationIssue {
            field: field.to_string(),
            message: format!("{field} cannot be LocalNode"),
        }),
        Ok(_) => {}
        Err(e) => errors.push(ClaValidationIssue {
            field: field.to_string(),
            message: format!("Invalid NodeId '{raw}': {e}"),
        }),
    }
}

fn validate_required_duration_str(
    field: &str,
    val: Option<&serde_json::Value>,
    errors: &mut Vec<ClaValidationIssue>,
) {
    let Some(v) = val else {
        return;
    };
    let Some(s) = v.as_str() else {
        errors.push(ClaValidationIssue {
            field: field.to_string(),
            message: format!("{field} must be a duration string (expected e.g. '15s', '2m')"),
        });
        return;
    };
    if s.trim().is_empty() || crate::duration::parse_duration(s).is_err() {
        errors.push(ClaValidationIssue {
            field: field.to_string(),
            message: format!("Invalid duration '{s}' (expected e.g. '15s', '2m')"),
        });
    }
}

fn validate_optional_duration_str(
    field: &str,
    val: Option<&serde_json::Value>,
    errors: &mut Vec<ClaValidationIssue>,
) {
    let Some(v) = val else {
        return;
    };
    if v.is_null() {
        return;
    }
    let Some(s) = v.as_str() else {
        errors.push(ClaValidationIssue {
            field: field.to_string(),
            message: format!(
                "{field} must be a duration string or null (expected e.g. '15s', '2m')"
            ),
        });
        return;
    };
    if s.trim().is_empty() || crate::duration::parse_duration(s).is_err() {
        errors.push(ClaValidationIssue {
            field: field.to_string(),
            message: format!("Invalid duration '{s}' (expected e.g. '15s', '2m')"),
        });
    }
}

fn validate_optional_bool(
    field: &str,
    val: Option<&serde_json::Value>,
    errors: &mut Vec<ClaValidationIssue>,
) -> Option<bool> {
    let v = val?;
    if v.is_null() {
        return None;
    }
    match v.as_bool() {
        Some(b) => Some(b),
        None => {
            errors.push(ClaValidationIssue {
                field: field.to_string(),
                message: format!("{field} must be a boolean"),
            });
            None
        }
    }
}

fn reject_unsupported_snake_case_keys(
    obj: &serde_json::Map<String, serde_json::Value>,
    prefix: &str,
    pairs: &[(&str, &str)],
    errors: &mut Vec<ClaValidationIssue>,
) {
    for &(kebab, snake) in pairs {
        if obj.contains_key(snake) {
            let full_snake = if prefix.is_empty() {
                snake.to_string()
            } else {
                format!("{prefix}.{snake}")
            };
            let full_kebab = if prefix.is_empty() {
                kebab.to_string()
            } else {
                format!("{prefix}.{kebab}")
            };
            errors.push(ClaValidationIssue {
                field: full_snake.clone(),
                message: format!(
                    "Unsupported snake_case key '{full_snake}'; use kebab-case '{full_kebab}'"
                ),
            });
        }
    }
}

fn validate_bluetooth_cscl_config(
    config: &serde_json::Value,
    errors: &mut Vec<ClaValidationIssue>,
    warnings: &mut Vec<ClaValidationIssue>,
) {
    if let Some(map) = config.as_object() {
        reject_unsupported_snake_case_keys(
            map,
            "",
            &[
                ("spp-uuid", "spp_uuid"),
                ("service-name", "service_name"),
                ("require-authentication", "require_authentication"),
                ("local-node-id", "local_node_id"),
                ("connect-timeout", "connect_timeout"),
                ("session-idle-close", "session_idle_close"),
                ("max-sessions", "max_sessions"),
            ],
            errors,
        );
    }

    if let Some(adapter_val) = config.get("adapter")
        && !adapter_val.is_null()
        && adapter_val.as_str().is_none()
    {
        errors.push(ClaValidationIssue {
            field: "adapter".to_string(),
            message: "adapter must be a string".to_string(),
        });
    }

    if let Some(service_val) = config.get("service-name") {
        match service_val.as_str() {
            Some(s) if !s.trim().is_empty() => {}
            Some(_) => errors.push(ClaValidationIssue {
                field: "service-name".to_string(),
                message: "service-name cannot be empty".to_string(),
            }),
            None => errors.push(ClaValidationIssue {
                field: "service-name".to_string(),
                message: "service-name must be a non-empty string".to_string(),
            }),
        }
    }

    if let Some(uuid_val) = config.get("spp-uuid") {
        match uuid_val.as_str() {
            Some(uuid_str) if is_valid_uuid_str(uuid_str) => {}
            Some(uuid_str) => errors.push(ClaValidationIssue {
                field: "spp-uuid".to_string(),
                message: format!("Invalid SPP UUID '{uuid_str}'"),
            }),
            None => errors.push(ClaValidationIssue {
                field: "spp-uuid".to_string(),
                message: "spp-uuid must be a valid UUID string".to_string(),
            }),
        }
    }

    validate_optional_bool("listen", config.get("listen"), errors);
    if validate_optional_bool(
        "require-authentication",
        config.get("require-authentication"),
        errors,
    ) == Some(false)
    {
        warnings.push(ClaValidationIssue {
            field: "require-authentication".to_string(),
            message: "Bluetooth link-layer pairing/authentication is disabled; unpaired devices may connect".to_string(),
        });
    }

    if let Some(node_val) = config.get("local-node-id")
        && !node_val.is_null()
    {
        match node_val.as_str() {
            Some(node_str) if !node_str.trim().is_empty() => {
                validate_non_local_node_id_field("local-node-id", node_str, errors);
            }
            Some(_) => errors.push(ClaValidationIssue {
                field: "local-node-id".to_string(),
                message: "local-node-id cannot be empty".to_string(),
            }),
            None => errors.push(ClaValidationIssue {
                field: "local-node-id".to_string(),
                message: "local-node-id must be a BPv7 NodeId string".to_string(),
            }),
        }
    }

    validate_required_duration_str("connect-timeout", config.get("connect-timeout"), errors);
    validate_optional_duration_str(
        "session-idle-close",
        config.get("session-idle-close"),
        errors,
    );

    if let Some(max_sess_val) = config.get("max-sessions")
        && !max_sess_val.is_null()
        && max_sess_val
            .as_u64()
            .is_none_or(|n| !(1..=u64::from(u16::MAX)).contains(&n))
    {
        errors.push(ClaValidationIssue {
            field: "max-sessions".to_string(),
            message: "max-sessions must be an integer within 1..=65535".to_string(),
        });
    }

    if let Some(cscl) = config.get("cscl") {
        if let Some(cscl_map) = cscl.as_object() {
            reject_unsupported_snake_case_keys(
                cscl_map,
                "cscl",
                &[
                    ("local-mru", "local_mru"),
                    ("max-tx-mru", "max_tx_mru"),
                    ("ack-enabled", "ack_enabled"),
                    ("ack-rto", "ack_rto"),
                    ("ack-max-retries", "ack_max_retries"),
                    ("keepalive-idle", "keepalive_idle"),
                    ("keepalive-max-retries", "keepalive_max_retries"),
                    ("backpressure-pause-ms", "backpressure_pause_ms"),
                ],
                errors,
            );
            validate_optional_bool("cscl.ack-enabled", cscl.get("ack-enabled"), errors);
            for (kebab, max) in [
                ("local-mru", u64::from(u16::MAX)),
                ("max-tx-mru", u64::from(u16::MAX)),
                ("ack-max-retries", u64::from(u8::MAX)),
                ("keepalive-max-retries", u64::from(u8::MAX)),
                ("backpressure-pause-ms", u64::from(u16::MAX)),
            ] {
                if let Some(val) = cscl.get(kebab)
                    && !val.is_null()
                    && val.as_u64().is_none_or(|n| n > max)
                {
                    errors.push(ClaValidationIssue {
                        field: format!("cscl.{kebab}"),
                        message: format!("cscl.{kebab} must be an integer within 0..={max}"),
                    });
                }
            }
            validate_required_duration_str("cscl.ack-rto", cscl.get("ack-rto"), errors);
            validate_optional_duration_str(
                "cscl.keepalive-idle",
                cscl.get("keepalive-idle"),
                errors,
            );
        } else if !cscl.is_null() {
            errors.push(ClaValidationIssue {
                field: "cscl".to_string(),
                message: "cscl must be a configuration object".to_string(),
            });
        }
    }

    if let Some(peers_val) = config.get("peers") {
        if let Some(peers) = peers_val.as_array() {
            let mut seen_macs = std::collections::HashSet::with_capacity(peers.len());
            for (idx, peer) in peers.iter().enumerate() {
                let Some(obj) = peer.as_object() else {
                    errors.push(ClaValidationIssue {
                        field: format!("peers.{idx}"),
                        message: "Bluetooth peer entry must be an object".to_string(),
                    });
                    continue;
                };
                reject_unsupported_snake_case_keys(
                    obj,
                    &format!("peers.{idx}"),
                    &[("node-id", "node_id")],
                    errors,
                );
                match obj.get("mac").and_then(|v| v.as_str()) {
                    Some(mac) if is_valid_bt_mac(mac) => {
                        let norm_mac = mac.trim().to_ascii_uppercase();
                        if !seen_macs.insert(norm_mac.clone()) {
                            errors.push(ClaValidationIssue {
                                field: format!("peers.{idx}.mac"),
                                message: format!(
                                    "Duplicate Bluetooth peer MAC address '{norm_mac}'"
                                ),
                            });
                        }
                    }
                    Some(mac) => errors.push(ClaValidationIssue {
                        field: format!("peers.{idx}.mac"),
                        message: format!(
                            "Invalid Bluetooth MAC address '{mac}' (expected AA:BB:CC:DD:EE:FF)"
                        ),
                    }),
                    None => errors.push(ClaValidationIssue {
                        field: format!("peers.{idx}.mac"),
                        message: "Bluetooth peer MAC address is required".to_string(),
                    }),
                }
                if let Some(nid_val) = obj.get("node-id")
                    && !nid_val.is_null()
                {
                    match nid_val.as_str() {
                        Some(nid_str) if !nid_str.trim().is_empty() => {
                            validate_non_local_node_id_field(
                                &format!("peers.{idx}.node-id"),
                                nid_str,
                                errors,
                            );
                        }
                        Some(_) => errors.push(ClaValidationIssue {
                            field: format!("peers.{idx}.node-id"),
                            message: "Bluetooth peer node-id cannot be empty".to_string(),
                        }),
                        None => errors.push(ClaValidationIssue {
                            field: format!("peers.{idx}.node-id"),
                            message: "Bluetooth peer node-id must be a BPv7 NodeId string"
                                .to_string(),
                        }),
                    }
                }
                validate_optional_bool(&format!("peers.{idx}.enabled"), obj.get("enabled"), errors);
            }
        } else if !peers_val.is_null() {
            errors.push(ClaValidationIssue {
                field: "peers".to_string(),
                message: "Bluetooth peers must be an array".to_string(),
            });
        }
    }
}

fn validate_aprs_u64_range(
    config: &serde_json::Value,
    kebab: &str,
    snake: &str,
    min: u64,
    max: u64,
    errors: &mut Vec<ClaValidationIssue>,
) -> Option<u64> {
    let val = json_get_alias(config, kebab, snake)?;
    if val.is_null() {
        return None;
    }
    match val.as_u64() {
        Some(n) if n >= min && n <= max => Some(n),
        _ => {
            errors.push(ClaValidationIssue {
                field: kebab.to_string(),
                message: format!("{kebab} must be within {min}..={max}"),
            });
            None
        }
    }
}

fn validate_aprs_kiss_config(
    config: &serde_json::Value,
    errors: &mut Vec<ClaValidationIssue>,
    warnings: &mut Vec<ClaValidationIssue>,
) {
    match config.get("callsign") {
        Some(val) => match val.as_str() {
            Some(cs) if cs.trim().is_empty() => warnings.push(ClaValidationIssue {
                field: "callsign".to_string(),
                message: "callsign is empty; station root callsign will be inherited if configured, otherwise startup will fail".to_string(),
            }),
            Some(cs) if !is_valid_ax25_callsign(cs) => errors.push(ClaValidationIssue {
                field: "callsign".to_string(),
                message: format!(
                    "Invalid AX.25 callsign '{cs}' (expected 1..=6 alnum + optional -0..=15)"
                ),
            }),
            Some(_) => {}
            None => errors.push(ClaValidationIssue {
                field: "callsign".to_string(),
                message: "callsign must be an AX.25 callsign string".to_string(),
            }),
        },
        None => warnings.push(ClaValidationIssue {
            field: "callsign".to_string(),
            message: "callsign is omitted; station root callsign will be inherited if configured, otherwise startup will fail".to_string(),
        }),
    }

    if let Some(addr_val) = json_get_alias(config, "kiss-addr", "kiss_addr")
        && addr_val.as_str().is_none_or(|s| !is_valid_host_port(s))
    {
        errors.push(ClaValidationIssue {
            field: "kiss-addr".to_string(),
            message: "Valid 'host:port' endpoint (port 1..=65535) is required for kiss-addr"
                .to_string(),
        });
    }

    validate_aprs_u64_range(config, "kiss-port", "kiss_port", 0, 15, errors);

    if let Some(tocall_val) = config.get("tocall") {
        match tocall_val.as_str() {
            Some(tocall) if !tocall.trim().is_empty() && is_valid_ax25_callsign(tocall) => {}
            Some(tocall) if tocall.trim().is_empty() => errors.push(ClaValidationIssue {
                field: "tocall".to_string(),
                message: "tocall cannot be empty".to_string(),
            }),
            Some(tocall) => errors.push(ClaValidationIssue {
                field: "tocall".to_string(),
                message: format!("Invalid AX.25 tocall '{tocall}'"),
            }),
            None => errors.push(ClaValidationIssue {
                field: "tocall".to_string(),
                message: "tocall must be a valid AX.25 callsign string".to_string(),
            }),
        }
    }

    if let Some(tx_path) = json_get_alias(config, "tx-path", "tx_path")
        && !tx_path.is_null()
    {
        if let Some(arr) = tx_path.as_array() {
            if arr.len() > 8 {
                errors.push(ClaValidationIssue {
                    field: "tx-path".to_string(),
                    message: "tx-path cannot exceed 8 AX.25 digipeater hops".to_string(),
                });
            }
            for (idx, hop) in arr.iter().enumerate() {
                if hop.as_str().is_none_or(|s| !is_valid_ax25_callsign(s)) {
                    errors.push(ClaValidationIssue {
                        field: format!("tx-path.{idx}"),
                        message: "Invalid AX.25 digipeater callsign in tx-path".to_string(),
                    });
                }
            }
        } else {
            errors.push(ClaValidationIssue {
                field: "tx-path".to_string(),
                message: "tx-path must be an array of AX.25 digipeater callsigns".to_string(),
            });
        }
    }

    if let Some(locals) = json_get_alias(config, "local-callsigns", "local_callsigns")
        && !locals.is_null()
    {
        if let Some(arr) = locals.as_array() {
            for (idx, item) in arr.iter().enumerate() {
                if item.as_str().is_none_or(|s| !is_valid_aprs_addressee(s)) {
                    errors.push(ClaValidationIssue {
                        field: format!("local-callsigns.{idx}"),
                        message: "Invalid APRS addressee in local-callsigns".to_string(),
                    });
                }
            }
        } else {
            errors.push(ClaValidationIssue {
                field: "local-callsigns".to_string(),
                message: "local-callsigns must be an array of callsigns".to_string(),
            });
        }
    }

    if let Some(target_val) = json_get_alias(config, "local-target-eid", "local_target_eid")
        && !target_val.is_null()
    {
        match target_val.as_str() {
            Some(target) => validate_non_null_eid_field("local-target-eid", target, errors),
            None => errors.push(ClaValidationIssue {
                field: "local-target-eid".to_string(),
                message: "local-target-eid must be a BPv7 EID string".to_string(),
            }),
        }
    }

    if let Some(target_val) = json_get_alias(config, "senml-target-eid", "senml_target_eid")
        && !target_val.is_null()
    {
        match target_val.as_str() {
            Some(target) => validate_non_null_eid_field("senml-target-eid", target, errors),
            None => errors.push(ClaValidationIssue {
                field: "senml-target-eid".to_string(),
                message: "senml-target-eid must be a BPv7 EID string".to_string(),
            }),
        }
    }

    if let Some(gw_val) = config
        .get("gateway-peer-eid")
        .or_else(|| config.get("gateway_peer_eid"))
        .or_else(|| config.get("gateway-eid"))
        .or_else(|| config.get("gateway_eid"))
    {
        match gw_val.as_str() {
            Some(gw) if !gw.trim().is_empty() => {
                validate_non_local_node_id_field("gateway-peer-eid", gw, errors);
            }
            Some(_) => errors.push(ClaValidationIssue {
                field: "gateway-peer-eid".to_string(),
                message: "gateway-peer-eid cannot be empty".to_string(),
            }),
            None => errors.push(ClaValidationIssue {
                field: "gateway-peer-eid".to_string(),
                message: "gateway-peer-eid must be a BPv7 NodeId string".to_string(),
            }),
        }
    }

    if let Some(node_val) = json_get_alias(config, "local-node-id", "local_node_id")
        && !node_val.is_null()
    {
        match node_val.as_str() {
            Some(node_str) if !node_str.trim().is_empty() => {
                validate_non_local_node_id_field("local-node-id", node_str, errors);
            }
            Some(_) => errors.push(ClaValidationIssue {
                field: "local-node-id".to_string(),
                message: "local-node-id cannot be empty".to_string(),
            }),
            None => errors.push(ClaValidationIssue {
                field: "local-node-id".to_string(),
                message: "local-node-id must be a BPv7 NodeId string".to_string(),
            }),
        }
    }

    if let Some(policy_val) = json_get_alias(config, "ingress-policy-path", "ingress_policy_path")
        && !policy_val.is_null()
    {
        match policy_val.as_str() {
            Some(path_str) => {
                let p = std::path::Path::new(path_str);
                if path_str.trim().is_empty() {
                    errors.push(ClaValidationIssue {
                        field: "ingress-policy-path".to_string(),
                        message: "ingress-policy-path cannot be empty".to_string(),
                    });
                } else if p
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                {
                    errors.push(ClaValidationIssue {
                        field: "ingress-policy-path".to_string(),
                        message: "ingress-policy-path must not contain '..' path traversal"
                            .to_string(),
                    });
                }
            }
            None => errors.push(ClaValidationIssue {
                field: "ingress-policy-path".to_string(),
                message: "ingress-policy-path must be a file path string".to_string(),
            }),
        }
    }

    if let Some(dests) = config
        .get("explicit-destinations")
        .or_else(|| config.get("explicit_destinations"))
        .or_else(|| config.get("routes"))
        && !dests.is_null()
    {
        if let Some(arr) = dests.as_array() {
            for (idx, item) in arr.iter().enumerate() {
                let Some(raw) = item.as_str() else {
                    errors.push(ClaValidationIssue {
                        field: format!("explicit-destinations.{idx}"),
                        message: "explicit-destinations entries must be strings".to_string(),
                    });
                    continue;
                };
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    errors.push(ClaValidationIssue {
                        field: format!("explicit-destinations.{idx}"),
                        message: "explicit-destinations entries cannot be empty".to_string(),
                    });
                } else if trimmed.starts_with("dtn:") || trimmed.starts_with("ipn:") {
                    let norm = match trimmed {
                        "dtn://**" => "dtn:**",
                        "ipn://**" => "ipn:**",
                        other => other,
                    };
                    if norm.parse::<hardy_eid_patterns::EidPattern>().is_err() {
                        errors.push(ClaValidationIssue {
                            field: format!("explicit-destinations.{idx}"),
                            message: format!("Invalid EID pattern '{trimmed}'"),
                        });
                    }
                } else if !is_valid_aprs_addressee(trimmed) {
                    errors.push(ClaValidationIssue {
                        field: format!("explicit-destinations.{idx}"),
                        message: format!(
                            "Invalid APRS destination callsign or EID pattern '{trimmed}'"
                        ),
                    });
                }
            }
        } else {
            errors.push(ClaValidationIssue {
                field: "explicit-destinations".to_string(),
                message: "explicit-destinations must be an array of callsigns or EID patterns"
                    .to_string(),
            });
        }
    }

    validate_aprs_u64_range(config, "max-spray-quota", "max_spray_quota", 1, 16, errors);
    validate_aprs_u64_range(
        config,
        "max-lifetime-secs",
        "max_lifetime_secs",
        1,
        30 * 86_400,
        errors,
    );
    validate_aprs_u64_range(config, "max-hop-limit", "max_hop_limit", 1, 32, errors);
    validate_aprs_u64_range(
        config,
        "dedup-ttl-secs",
        "dedup_ttl_secs",
        1,
        7 * 86_400,
        errors,
    );
    validate_aprs_u64_range(
        config,
        "dedup-max-entries",
        "dedup_max_entries",
        1,
        65_536,
        errors,
    );
    validate_aprs_u64_range(
        config,
        "telemetry-meta-max-stations",
        "telemetry_meta_max_stations",
        1,
        4096,
        errors,
    );
    validate_aprs_u64_range(
        config,
        "telemetry-meta-ttl-secs",
        "telemetry_meta_ttl_secs",
        1,
        7 * 86_400,
        errors,
    );
    validate_aprs_u64_range(config, "max-pending-tx", "max_pending_tx", 1, 1024, errors);

    if let Some(delays) = json_get_alias(config, "tx-retry-delays-secs", "tx_retry_delays_secs")
        && !delays.is_null()
    {
        if let Some(arr) = delays.as_array() {
            if arr.len() > 10 {
                errors.push(ClaValidationIssue {
                    field: "tx-retry-delays-secs".to_string(),
                    message: "tx-retry-delays-secs cannot exceed 10 steps".to_string(),
                });
            }
            for (idx, step) in arr.iter().enumerate() {
                if step.as_u64().is_none_or(|d| d == 0 || d > 86_400) {
                    errors.push(ClaValidationIssue {
                        field: format!("tx-retry-delays-secs.{idx}"),
                        message: "Retry delay must be within 1..=86400 seconds".to_string(),
                    });
                }
            }
        } else {
            errors.push(ClaValidationIssue {
                field: "tx-retry-delays-secs".to_string(),
                message: "tx-retry-delays-secs must be an array of integers".to_string(),
            });
        }
    }

    validate_aprs_u64_range(
        config,
        "rf-rate-limit-per-min",
        "rf_rate_limit_per_min",
        1,
        u64::from(u32::MAX),
        errors,
    );
    validate_aprs_u64_range(
        config,
        "rate-limit-bytes-per-sec",
        "rate_limit_bytes_per_sec",
        1,
        i64::MAX as u64,
        errors,
    );
    validate_aprs_u64_range(
        config,
        "burst-capacity-bytes",
        "burst_capacity_bytes",
        1,
        i64::MAX as u64,
        errors,
    );

    let init_present = json_get_alias(config, "reconnect-initial-ms", "reconnect_initial_ms")
        .is_some_and(|v| !v.is_null());
    let init_ms = validate_aprs_u64_range(
        config,
        "reconnect-initial-ms",
        "reconnect_initial_ms",
        1,
        3_600_000,
        errors,
    );
    let max_present = json_get_alias(config, "reconnect-max-ms", "reconnect_max_ms")
        .is_some_and(|v| !v.is_null());
    let max_ms = validate_aprs_u64_range(
        config,
        "reconnect-max-ms",
        "reconnect_max_ms",
        1,
        3_600_000,
        errors,
    );
    if (!init_present || init_ms.is_some()) && (!max_present || max_ms.is_some()) {
        let eff_init = init_ms.unwrap_or(1_000);
        let eff_max = max_ms.unwrap_or(60_000);
        if eff_max < eff_init {
            let field = if max_present {
                "reconnect-max-ms"
            } else {
                "reconnect-initial-ms"
            };
            errors.push(ClaValidationIssue {
                field: field.to_string(),
                message: format!(
                    "reconnect-initial-ms ({eff_init}) cannot exceed reconnect-max-ms ({eff_max})"
                ),
            });
        }
    }
}

const DEFAULT_ALLOWED_BINARIES: &[&str] = &[
    "direwolf",
    "mercury",
    "rigctld",
    "rigctl",
    "esp-pdu-tnc",
    "kissattach",
    "tncattach",
    "soundmodem",
    "ardopcf",
    "vara",
    "pat",
];

const SYSTEM_BIN_DIRS: &[&str] = &["/usr/bin", "/usr/local/bin", "/bin", "/sbin", "/usr/sbin"];
const FORBIDDEN_VOLATILE_DIRS: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];

/// Returns `true` if `addr` accepts a TCP connection within `timeout`.
pub async fn tcp_addr_reachable(addr: SocketAddr, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

#[cfg(unix)]
fn check_unix_dir_invariants(dir: &std::path::Path, label: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let dir_canon = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let dir_str = dir_canon.to_string_lossy();
    if FORBIDDEN_VOLATILE_DIRS
        .iter()
        .any(|d| dir_str == *d || dir_str.starts_with(&format!("{d}/")))
    {
        return Err(format!(
            "{label} '{dir_str}' is in a forbidden volatile directory"
        ));
    }
    if let Ok(meta) = std::fs::metadata(&dir_canon)
        && (meta.permissions().mode() & 0o002) != 0
    {
        return Err(format!("{label} '{dir_str}' must not be world-writable"));
    }
    Ok(())
}

fn check_unix_exec_invariants(
    path: &std::path::Path,
    parent: Option<&std::path::Path>,
) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(p) = parent {
            check_unix_dir_invariants(p, "Process binary directory")?;
        }
        if let Ok(canon_target) = std::fs::canonicalize(path)
            && let Some(canon_parent) = canon_target.parent()
        {
            check_unix_dir_invariants(canon_parent, "Process binary target directory")?;
        }
        if let Ok(meta) = std::fs::metadata(path) {
            if !meta.is_file() {
                return Err(format!(
                    "Process binary '{}' must be a regular file",
                    path.display()
                ));
            }
            let mode = meta.permissions().mode();
            if (mode & 0o002) != 0 {
                return Err(format!(
                    "Process binary '{}' must not be world-writable",
                    path.display()
                ));
            }
            if (mode & 0o111) == 0 {
                return Err(format!(
                    "Process binary '{}' is not executable",
                    path.display()
                ));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, parent);
    }
    Ok(())
}

/// Validates a managed modem or CAT process configuration against execution invariants
/// and the layered host/WebUI trust boundary [`ProcessPolicyConfig`].
pub fn validate_managed_process_config(
    modem: &ModemProcessConfig,
    policy: &ProcessPolicyConfig,
    source: ConfigTrustSource,
) -> Result<(), String> {
    let trimmed = modem.binary_path.trim();
    if trimmed.is_empty() {
        return Err("Process binary path is required when auto-launch is enabled".to_string());
    }
    if trimmed.contains(['\0', '\r', '\n']) || trimmed.contains("..") {
        return Err("Process binary path contains unsafe characters".to_string());
    }
    for arg in &modem.args {
        if arg.contains(['\0', '\r', '\n']) {
            return Err("Process arguments contain unsafe control characters".to_string());
        }
    }
    if let Some(ref wd) = modem.working_dir {
        let wd_str = wd.to_string_lossy();
        if wd_str.contains(['\0', '\r', '\n']) || wd_str.contains("..") {
            return Err("Process working_dir contains unsafe characters".to_string());
        }
        #[cfg(unix)]
        if wd.exists() {
            check_unix_dir_invariants(wd, "Process working_dir")?;
        }
    }

    let path = std::path::Path::new(trimmed);
    let has_sep = trimmed.contains('/') || trimmed.contains('\\');
    let parent_opt = if has_sep {
        path.parent().filter(|p| !p.as_os_str().is_empty())
    } else {
        None
    };

    check_unix_exec_invariants(path, parent_opt)?;

    if source == ConfigTrustSource::LocalFile && policy.allow_custom_binaries_from_config {
        return Ok(());
    }

    if policy.allowed_binaries.iter().any(|b| b.trim() == trimmed) {
        return Ok(());
    }

    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();

    if let Some(parent) = parent_opt {
        let parent_canon = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
        let in_allowed_dir = policy.allowed_dirs.iter().any(|d| {
            let d_canon = std::fs::canonicalize(d).unwrap_or_else(|_| d.clone());
            parent_canon == d_canon || parent == d.as_path()
        });
        if in_allowed_dir {
            return Ok(());
        }
        let parent_str = parent_canon.to_string_lossy();
        if !SYSTEM_BIN_DIRS.iter().any(|d| parent_str == *d) {
            return Err(format!(
                "Process binary directory '{}' is not in permitted directories (approve it in local process-policy.allowed-dirs)",
                parent_str
            ));
        }
    }

    let in_default_allowlist = DEFAULT_ALLOWED_BINARIES.contains(&file_name.as_str());
    let in_policy_names = policy.allowed_binaries.iter().any(|b| {
        !b.contains('/') && !b.contains('\\') && b.trim().eq_ignore_ascii_case(&file_name)
    });

    if !in_default_allowlist && !in_policy_names {
        return Err(format!(
            "Process binary '{file_name}' is not in the permitted allowlist ({}) or local process-policy.allowed-binaries",
            DEFAULT_ALLOWED_BINARIES.join(", ")
        ));
    }
    Ok(())
}

/// Validates a managed modem process configuration against the default WebUI trust policy.
pub fn validate_modem_process_config(modem: &ModemProcessConfig) -> Result<(), String> {
    validate_managed_process_config(
        modem,
        &ProcessPolicyConfig::default(),
        ConfigTrustSource::WebApi,
    )
}

/// Manages an external modem or CAT daemon (`rigctld`) CLI child process without invoking a shell.
pub struct ModemProcessSupervisor {
    cla_name: String,
    config: ModemProcessConfig,
    console: Arc<ClaConsoleBuffer>,
    policy: ProcessPolicyConfig,
    source: ConfigTrustSource,
    probe_addr: Option<SocketAddr>,
    log_tag: String,
    status: Arc<RwLock<ModemProcessStatus>>,
    skip_logged: std::sync::atomic::AtomicBool,
    start_lock: Mutex<()>,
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
        Self::with_options(
            cla_name,
            config,
            console,
            ProcessPolicyConfig::default(),
            ConfigTrustSource::WebApi,
            None,
            "MODEM",
        )
    }

    #[must_use]
    pub fn with_options(
        cla_name: impl Into<String>,
        config: ModemProcessConfig,
        console: Arc<ClaConsoleBuffer>,
        policy: ProcessPolicyConfig,
        source: ConfigTrustSource,
        probe_addr: Option<SocketAddr>,
        log_tag: impl Into<String>,
    ) -> Self {
        let managed = config.enabled;
        Self {
            cla_name: cla_name.into(),
            config,
            console,
            policy,
            source,
            probe_addr,
            log_tag: log_tag.into(),
            status: Arc::new(RwLock::new(ModemProcessStatus {
                managed,
                running: false,
                pid: None,
                last_exit: None,
            })),
            skip_logged: std::sync::atomic::AtomicBool::new(false),
            start_lock: Mutex::new(()),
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
        policy: &ProcessPolicyConfig,
        source: ConfigTrustSource,
        log_tag: &str,
    ) -> Result<(u32, tokio::process::Child), String> {
        validate_managed_process_config(config, policy, source)?;
        let mut cmd = tokio::process::Command::new(config.binary_path.trim());
        cmd.args(&config.args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        if let Some(ref wd) = config.working_dir {
            let canon = std::fs::canonicalize(wd)
                .map_err(|e| format!("Invalid process working_dir '{}': {e}", wd.display()))?;
            cmd.current_dir(canon);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn '{}' ({log_tag}): {e}", config.binary_path))?;
        let pid = child.id().unwrap_or(0);
        info!(cla = %cla_name, tag = %log_tag, pid = pid, "Started managed CLI process");

        if let Some(stdout) = child.stdout.take() {
            let console = console.clone();
            let name = cla_name.to_string();
            let tag = log_tag.to_string();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    console.push(&name, &tag, line).await;
                }
            });
        }
        if let Some(stderr) = child.stderr.take() {
            let console = console.clone();
            let name = cla_name.to_string();
            let tag = log_tag.to_string();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    console.push(&name, &tag, line).await;
                }
            });
        }
        Ok((pid, child))
    }

    /// Ensures the managed process is running, skipping launch if `probe_addr` is already reachable.
    pub async fn ensure_running(&self) -> Result<Option<u32>, String> {
        let _start_guard = self.start_lock.lock().await;
        self.ensure_running_locked().await
    }

    async fn ensure_running_locked(&self) -> Result<Option<u32>, String> {
        if !self.config.enabled {
            return Ok(None);
        }
        {
            let st = self.status.read().await;
            if st.running {
                return Ok(st.pid);
            }
        }
        if let Some(addr) = self.probe_addr
            && tcp_addr_reachable(addr, Duration::from_millis(500)).await
        {
            if !self
                .skip_logged
                .swap(true, std::sync::atomic::Ordering::AcqRel)
            {
                self.console
                    .push(
                        &self.cla_name,
                        &self.log_tag,
                        format!(
                            "{} already reachable at {addr} — skipping auto-launch",
                            self.log_tag
                        ),
                    )
                    .await;
            }
            return Ok(None);
        }
        self.skip_logged
            .store(false, std::sync::atomic::Ordering::Release);

        // Clean up any stale reaper handle from a previous stopped run.
        if let Some(tx) = self.stop_tx.lock().await.take() {
            let _ = tx.send(true);
        }
        if let Some(mut handle) = self.reaper_handle.lock().await.take()
            && tokio::time::timeout(Duration::from_millis(500), &mut handle)
                .await
                .is_err()
        {
            handle.abort();
        }

        let (pid, child) = Self::spawn_once_for(
            &self.cla_name,
            &self.config,
            &self.console,
            &self.policy,
            self.source,
            &self.log_tag,
        )
        .await?;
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
        let policy = self.policy.clone();
        let source = self.source;
        let probe_addr = self.probe_addr;
        let log_tag = self.log_tag.clone();

        let handle = tokio::spawn(async move {
            let mut current_child = child;
            let mut started_at = std::time::Instant::now();
            let mut backoff = crate::backoff::ExponentialBackoff::new(
                crate::backoff::BackoffConfig::with_bounds(
                    Duration::from_secs(1),
                    Duration::from_secs(30),
                    config.max_retries,
                ),
            );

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
                                &log_tag,
                                format!("Managed process exited ({code_str})"),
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
                    backoff.reset();
                }
                let Some(delay) = backoff.next_delay() else {
                    console
                        .push(
                            &cla_name,
                            &log_tag,
                            format!("{log_tag} reached max_retries; stopping auto-restart"),
                        )
                        .await;
                    break;
                };

                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                }
                if *stop_rx.borrow() {
                    break;
                }

                if let Some(addr) = probe_addr
                    && tcp_addr_reachable(addr, Duration::from_millis(500)).await
                {
                    console
                        .push(
                            &cla_name,
                            &log_tag,
                            format!(
                                "{log_tag} already reachable at {addr} — skipping auto-restart"
                            ),
                        )
                        .await;
                    break;
                }

                match Self::spawn_once_for(&cla_name, &config, &console, &policy, source, &log_tag)
                    .await
                {
                    Ok((new_pid, new_child)) => {
                        current_child = new_child;
                        started_at = std::time::Instant::now();
                        let mut st = status_arc.write().await;
                        st.running = true;
                        st.pid = (new_pid > 0).then_some(new_pid);
                    }
                    Err(e) => {
                        console
                            .push(&cla_name, &log_tag, format!("Auto-restart failed: {e}"))
                            .await;
                    }
                }
            }
        });
        *self.reaper_handle.lock().await = Some(handle);
        Ok((pid > 0).then_some(pid))
    }

    pub async fn start(&self) -> Result<Option<u32>, String> {
        self.ensure_running().await
    }

    pub async fn stop(&self) {
        let _start_guard = self.start_lock.lock().await;
        self.stop_locked().await;
    }

    async fn stop_locked(&self) {
        self.skip_logged
            .store(false, std::sync::atomic::Ordering::Release);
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
        let _start_guard = self.start_lock.lock().await;
        self.stop_locked().await;
        self.ensure_running_locked().await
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
        ClaOperationalState::PausedByUser => "resume",
        ClaOperationalState::Disabled => "enable",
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
                cron: "*/15 * * * *".to_string(),
                duration: Duration::from_secs(60),
                max_retries: None,
            }),
            max_retries: None,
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
            max_retries: None,
        };
        assert!(validate_modem_process_config(&mk("direwolf")).is_ok());
        assert!(validate_modem_process_config(&mk("/usr/bin/direwolf")).is_ok());
        assert!(validate_modem_process_config(&mk("/usr/bin/socat")).is_err());
        assert!(validate_modem_process_config(&mk("socat")).is_err());
        assert!(validate_modem_process_config(&mk("/tmp/direwolf")).is_err());
        assert!(validate_modem_process_config(&mk("/tmp/direwolf.sh")).is_err());
        assert!(validate_modem_process_config(&mk("/usr/bin/direwolf.sh")).is_err());
        assert!(validate_modem_process_config(&mk("rigctl")).is_ok());
    }

    #[test]
    fn test_layered_process_policy_trust_boundary() {
        let mk = |path: &str| ModemProcessConfig {
            enabled: true,
            preset: Default::default(),
            binary_path: path.to_string(),
            args: Vec::new(),
            working_dir: None,
            auto_restart: false,
            max_retries: None,
        };
        let policy = ProcessPolicyConfig {
            allowed_dirs: vec![std::path::PathBuf::from("/opt/hamradio/bin")],
            allowed_binaries: vec!["my-custom-modem".to_string()],
            allow_custom_binaries_from_config: true,
        };

        // Allowed via policy.allowed_dirs from both WebApi and LocalFile
        assert!(
            validate_managed_process_config(
                &mk("/opt/hamradio/bin/experimental-tnc"),
                &policy,
                ConfigTrustSource::WebApi
            )
            .is_ok()
        );
        // Allowed via policy.allowed_binaries in system dir
        assert!(
            validate_managed_process_config(
                &mk("/usr/bin/my-custom-modem"),
                &policy,
                ConfigTrustSource::WebApi
            )
            .is_ok()
        );
        // Arbitrary custom path rejected from WebApi, allowed from LocalFile when allow_custom_binaries_from_config = true
        assert!(
            validate_managed_process_config(
                &mk("/home/op/dev/rigctld-fork"),
                &policy,
                ConfigTrustSource::WebApi
            )
            .is_err()
        );
        assert!(
            validate_managed_process_config(
                &mk("/home/op/dev/rigctld-fork"),
                &policy,
                ConfigTrustSource::LocalFile
            )
            .is_ok()
        );
        // Volatile directories like /tmp are always rejected even for LocalFile
        assert!(
            validate_managed_process_config(
                &mk("/tmp/rigctld-fork"),
                &policy,
                ConfigTrustSource::LocalFile
            )
            .is_err()
        );
    }

    #[test]
    fn test_mercury_defaults_and_custom_grace_period() {
        let def = MercuryArqHamConfig::default();
        assert_eq!(def.connect_timeout, Some(Duration::from_secs(180)));
        assert_eq!(def.idle_timeout, Some(Duration::from_secs(120)));
        assert_eq!(def.grace_period, Some(Duration::from_secs(60)));

        let cfg = ClaConfig {
            name: "mercury-grace".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::MercuryArq(MercuryArqHamConfig {
                grace_period: Some(Duration::from_secs(15)),
                ..Default::default()
            }),
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        let res = validate_cla_config_dry_run(&cfg, 0);
        assert!(res.valid);
        assert!(!res.errors.iter().any(|e| e.field == "grace-period"));
    }

    #[tokio::test]
    async fn test_supervisor_skips_launch_when_probe_addr_is_reachable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let console = Arc::new(ClaConsoleBuffer::new());
        let sup = ModemProcessSupervisor::with_options(
            "test-cla",
            ModemProcessConfig {
                enabled: true,
                preset: Default::default(),
                binary_path: "/nonexistent/should-not-spawn".to_string(),
                args: Vec::new(),
                working_dir: None,
                auto_restart: false,
                max_retries: None,
            },
            console.clone(),
            ProcessPolicyConfig::default(),
            ConfigTrustSource::WebApi,
            Some(addr),
            "CAT",
        );

        let pid = sup.ensure_running().await.expect("should skip cleanly");
        assert_eq!(pid, None);
        assert!(!sup.status().await.running);
        // Repeated ensure_running() while reachable should not spam the console
        let pid2 = sup.ensure_running().await.expect("should skip cleanly");
        assert_eq!(pid2, None);
        let entries = console.snapshot(10).await;
        let skip_logs = entries
            .iter()
            .filter(|e| e.line.contains("skipping auto-launch"))
            .count();
        assert_eq!(skip_logs, 1);
        drop(listener);
    }

    #[cfg(unix)]
    #[test]
    fn test_symlink_to_volatile_dir_is_rejected() {
        use std::os::unix::fs::PermissionsExt;
        let unique = format!(
            "dtnpm-symlink-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        );
        let base = std::env::temp_dir().join(&unique);
        let safe_dir = base.join("safe");
        let target_dir = base.join("volatile");
        std::fs::create_dir_all(&safe_dir).unwrap();
        std::fs::create_dir_all(&target_dir).unwrap();
        // Ensure safe_dir itself is 0o755 (not world-writable) while target_dir is inside /tmp
        std::fs::set_permissions(&safe_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let target_bin = target_dir.join("rigctld");
        std::fs::write(&target_bin, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&target_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let link_path = safe_dir.join("rigctld");
        std::os::unix::fs::symlink(&target_bin, &link_path).unwrap();

        let policy = ProcessPolicyConfig {
            allowed_dirs: vec![safe_dir.clone()],
            allowed_binaries: Vec::new(),
            allow_custom_binaries_from_config: true,
        };
        let cfg = ModemProcessConfig {
            enabled: true,
            preset: Default::default(),
            binary_path: link_path.to_string_lossy().to_string(),
            args: Vec::new(),
            working_dir: None,
            auto_restart: false,
            max_retries: None,
        };

        let res = validate_managed_process_config(&cfg, &policy, ConfigTrustSource::LocalFile);
        assert!(res.is_err(), "symlink pointing into /tmp must be rejected");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_validate_dry_run_bluetooth_cscl_and_aprs_kiss() {
        // 1. Valid cscl-bluetooth config
        let bt_ok = ClaConfig {
            name: "bt0".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::Other {
                cla_type: "cscl-bluetooth".to_string(),
                config: serde_json::json!({
                    "adapter": "hci0",
                    "spp-uuid": "00001101-0000-1000-8000-00805f9b34fb",
                    "require-authentication": false,
                    "connect-timeout": "30s",
                    "session-idle-close": "25s",
                    "cscl": {
                        "local-mru": 16384,
                        "ack-rto": "15s",
                        "keepalive-idle": "15s"
                    },
                    "peers": [
                        { "mac": "04:29:2e:cf:df:b4", "node-id": "dtn://phone/", "enabled": true }
                    ]
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: vec!["MOBILE".to_string()],
            modem_process: None,
            cat_control: None,
        };
        let res = validate_cla_config_dry_run(&bt_ok, 0);
        assert!(res.valid, "errors: {:?}", res.errors);
        assert_eq!(res.effective_aliases, vec!["BLUETOOTH", "MOBILE"]);
        assert!(
            res.warnings
                .iter()
                .any(|w| w.field == "require-authentication")
        );

        // 2. Invalid cscl-bluetooth config (bad UUID + bad MAC)
        let bt_bad = ClaConfig {
            name: "bt-bad".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::Other {
                cla_type: "cscl-bluetooth".to_string(),
                config: serde_json::json!({
                    "spp-uuid": "not-a-uuid",
                    "peers": [
                        { "mac": "ZZ:BB:CC:DD:EE:FF" }
                    ]
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        let res_bad = validate_cla_config_dry_run(&bt_bad, 0);
        assert!(!res_bad.valid);
        assert!(res_bad.errors.iter().any(|e| e.field == "spp-uuid"));
        assert!(res_bad.errors.iter().any(|e| e.field == "peers.0.mac"));

        // 3. Valid aprs-kiss config
        let aprs_ok = ClaConfig {
            name: "aprs0".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::Other {
                cla_type: "aprs-kiss".to_string(),
                config: serde_json::json!({
                    "callsign": "F4JXQ-10",
                    "kiss-addr": "127.0.0.1:8001",
                    "kiss-port": 0,
                    "local-callsigns": ["F4JXQ", "F4JXQ-7"],
                    "local-target-eid": "dtn://f4jxq/chat",
                    "senml-target-eid": "dtn://f4jxq/senml",
                    "tx-path": ["WIDE1-1", "WIDE2-1"],
                    "explicit-destinations": ["F4ABC-7", "dtn://k2stat/**"],
                    "max-spray-quota": 4,
                    "max-hop-limit": 8
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: vec!["2m".to_string()],
            modem_process: None,
            cat_control: None,
        };
        let res_aprs = validate_cla_config_dry_run(&aprs_ok, 0);
        assert!(res_aprs.valid, "errors: {:?}", res_aprs.errors);
        assert_eq!(res_aprs.effective_aliases, vec!["2M", "APRS"]);

        // 4. Invalid aprs-kiss config (bad kiss-addr, bad kiss-port, traversal, over cap)
        let aprs_bad = ClaConfig {
            name: "aprs-bad".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::Other {
                cla_type: "aprs-kiss".to_string(),
                config: serde_json::json!({
                    "callsign": "TOOLONG123",
                    "kiss-addr": "127.0.0.1",
                    "kiss-port": 16,
                    "ingress-policy-path": "/etc/dtnpm/../secret.rego",
                    "max-spray-quota": 17,
                    "senml-target-eid": "dtn:none"
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        let res_aprs_bad = validate_cla_config_dry_run(&aprs_bad, 0);
        assert!(!res_aprs_bad.valid);
        assert!(res_aprs_bad.errors.iter().any(|e| e.field == "callsign"));
        assert!(res_aprs_bad.errors.iter().any(|e| e.field == "kiss-addr"));
        assert!(res_aprs_bad.errors.iter().any(|e| e.field == "kiss-port"));
        assert!(
            res_aprs_bad
                .errors
                .iter()
                .any(|e| e.field == "ingress-policy-path")
        );
        assert!(
            res_aprs_bad
                .errors
                .iter()
                .any(|e| e.field == "max-spray-quota")
        );
        assert!(
            res_aprs_bad
                .errors
                .iter()
                .any(|e| e.field == "senml-target-eid")
        );
    }

    #[test]
    fn test_validate_dry_run_bluetooth_strict_types_snake_case_dups_and_durations() {
        let bt_edge = ClaConfig {
            name: "bt-strict".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::Other {
                cla_type: "cscl-bluetooth".to_string(),
                config: serde_json::json!({
                    "spp-uuid": " 00001101-0000-1000-8000-00805f9b34fb ",
                    "spp_uuid": "00001101-0000-1000-8000-00805f9b34fb",
                    "listen": "yes",
                    "require-authentication": 1,
                    "local-node-id": "",
                    "connect-timeout": null,
                    "session-idle-close": 42,
                    "max-sessions": 0,
                    "cscl": {
                        "local_mru": 8192,
                        "ack-enabled": "true",
                        "ack-rto": null,
                        "keepalive-idle": 15
                    },
                    "peers": [
                        { "mac": "04:29:2e:cf:df:b4", "node_id": "dtn://phone/", "enabled": "yes" },
                        { "mac": "04:29:2E:CF:DF:B4", "node-id": 123 }
                    ]
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        let res = validate_cla_config_dry_run(&bt_edge, 0);
        assert!(!res.valid);
        for expected_field in [
            "spp-uuid",
            "spp_uuid",
            "listen",
            "require-authentication",
            "local-node-id",
            "connect-timeout",
            "session-idle-close",
            "max-sessions",
            "cscl.local_mru",
            "cscl.ack-enabled",
            "cscl.ack-rto",
            "cscl.keepalive-idle",
            "peers.0.node_id",
            "peers.0.enabled",
            "peers.1.mac",
            "peers.1.node-id",
        ] {
            assert!(
                res.errors.iter().any(|e| e.field == expected_field),
                "expected error on '{expected_field}', got: {:?}",
                res.errors
            );
        }

        // Null optional durations are accepted while null required durations fail.
        let bt_null_opt = ClaConfig {
            name: "bt-opt".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::Other {
                cla_type: "cscl-bluetooth".to_string(),
                config: serde_json::json!({
                    "connect-timeout": "30s",
                    "session-idle-close": null,
                    "max-sessions": 16,
                    "cscl": {
                        "ack-rto": "15s",
                        "keepalive-idle": null
                    }
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        let res_opt = validate_cla_config_dry_run(&bt_null_opt, 0);
        assert!(res_opt.valid, "errors: {:?}", res_opt.errors);
    }

    #[test]
    fn test_validate_dry_run_aprs_strict_types_empty_strings_reconnect_and_toml_int_cap() {
        let over_i64_max: u64 = (i64::MAX as u64) + 1;
        let aprs_edge = ClaConfig {
            name: "aprs-strict".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::Other {
                cla_type: "aprs-kiss".to_string(),
                config: serde_json::json!({
                    "callsign": 1234,
                    "tocall": "",
                    "gateway-peer-eid": "",
                    "local-target-eid": "",
                    "senml-target-eid": 42,
                    "local-node-id": 99,
                    "ingress-policy-path": 123,
                    "rate-limit-bytes-per-sec": over_i64_max,
                    "burst-capacity-bytes": over_i64_max,
                    "reconnect-initial-ms": 120_000
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        let res = validate_cla_config_dry_run(&aprs_edge, 0);
        assert!(!res.valid);
        for expected_field in [
            "callsign",
            "tocall",
            "gateway-peer-eid",
            "local-target-eid",
            "senml-target-eid",
            "local-node-id",
            "ingress-policy-path",
            "rate-limit-bytes-per-sec",
            "burst-capacity-bytes",
            "reconnect-initial-ms",
        ] {
            assert!(
                res.errors.iter().any(|e| e.field == expected_field),
                "expected error on '{expected_field}', got: {:?}",
                res.errors
            );
        }

        // Empty callsign warns (since root callsign can be inherited at runtime) without blocking dry-run.
        let aprs_empty_cs = ClaConfig {
            name: "aprs-inherit".to_string(),
            enabled: true,
            advertise: true,
            cla_type: ClaType::Other {
                cla_type: "aprs-kiss".to_string(),
                config: serde_json::json!({
                    "callsign": "",
                    "kiss-addr": "127.0.0.1:8001"
                }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        let res_warn = validate_cla_config_dry_run(&aprs_empty_cs, 0);
        assert!(res_warn.valid, "errors: {:?}", res_warn.errors);
        assert!(res_warn.warnings.iter().any(|w| w.field == "callsign"));
    }
}
