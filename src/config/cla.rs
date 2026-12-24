//! Convergence Layer Adapter configuration for Hamradio BPA.

use core::num::NonZeroU64;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Canonical automatic APRS transport aliases for all built-in CLA families.
pub const BUILTIN_CLA_TRANSPORT_ALIASES: &[&str] = &[
    "TCPCL",
    "LTP",
    "HQFBP",
    "MERCURY",
    "FILE",
    "APRS",
    "BLUETOOTH",
];

/// Returns the automatic canonical APRS transport alias for a CLA protocol type
/// (e.g. `"tcpclv4"` -> `"TCPCL"`, `"ltp"` -> `"LTP"`, `"file-cla"` -> `"FILE"`,
/// `"aprs-kiss"` -> `"APRS"`, `"cscl-bluetooth"` -> `"BLUETOOTH"`).
#[must_use]
pub fn auto_cla_transport_alias(cla_type: &str) -> Option<&'static str> {
    match cla_type.trim().to_ascii_lowercase().as_str() {
        "tcpclv4" | "tcpcl" => Some("TCPCL"),
        "ltp" => Some("LTP"),
        "hqfbp" => Some("HQFBP"),
        "mercury-arq" | "mercury" => Some("MERCURY"),
        "file-cla" | "file" => Some("FILE"),
        "aprs-kiss" | "aprs" => Some("APRS"),
        "cscl-bluetooth" | "bluetooth" => Some("BLUETOOTH"),
        _ => None,
    }
}

/// Computes the canonical, sorted, deduplicated uppercase alias list for a CLA,
/// combining the automatic transport tag for `cla_type` with explicit `configured` aliases.
#[must_use]
pub fn canonical_cla_aliases(cla_type: &str, configured: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    if let Some(auto_alias) = auto_cla_transport_alias(cla_type) {
        set.insert(auto_alias.to_string());
    }
    for raw in configured {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_ascii_uppercase());
        }
    }
    set.into_iter().collect()
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

/// Preset for managed external modem CLI subprocesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModemPreset {
    #[default]
    Custom,
    DirewolfKiss,
    MercuryCli,
}

/// Optional managed external modem or CAT daemon (`rigctld`) CLI subprocess configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ModemProcessConfig {
    pub enabled: bool,
    pub preset: ModemPreset,
    pub binary_path: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub auto_restart: bool,
    /// Optional maximum consecutive restart attempts before backing off permanently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u32>,
}

/// Alias for [`ModemProcessConfig`] when used for managed auxiliary processes such as `rigctld`.
pub type ManagedProcessConfig = ModemProcessConfig;

impl Default for ModemProcessConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            preset: ModemPreset::Custom,
            binary_path: String::new(),
            args: Vec::new(),
            working_dir: None,
            auto_restart: true,
            max_retries: None,
        }
    }
}

fn default_rigctld_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 4532))
}

fn default_cat_poll() -> Duration {
    Duration::from_secs(1)
}

fn default_tot_warning_sec() -> u32 {
    60
}

/// Optional Hamlib `rigctld` CAT control & RF TOT safety configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct CatControlConfig {
    pub enabled: bool,
    #[serde(default = "default_rigctld_addr")]
    pub rigctld_addr: SocketAddr,
    #[serde(with = "crate::duration::serde_duration", default = "default_cat_poll")]
    pub poll_interval: Duration,
    #[serde(default = "default_tot_warning_sec")]
    pub tx_tot_warning_sec: u32,
    /// Optional managed `rigctld` subprocess auto-launched when `rigctld_addr` is unavailable.
    #[serde(
        default,
        rename = "process",
        alias = "rigctld-process",
        skip_serializing_if = "Option::is_none"
    )]
    pub process: Option<ModemProcessConfig>,
}

impl Default for CatControlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rigctld_addr: default_rigctld_addr(),
            poll_interval: default_cat_poll(),
            tx_tot_warning_sec: default_tot_warning_sec(),
            process: None,
        }
    }
}

/// CLA entry in configuration file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaConfig {
    /// Human-readable unique name for this CLA instance.
    pub name: String,
    /// Administrative enable flag (`false` -> `DISABLED` state).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Whether this CLA and its peers/aliases may be advertised in `/atlas` responses (default `true`).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub advertise: bool,
    /// Specific CLA type and configuration.
    #[serde(flatten)]
    pub cla_type: ClaType,
    /// Optional egress policy name.
    #[serde(default)]
    pub policy: Option<String>,
    /// Optional contact schedule for this CLA.
    #[serde(default)]
    pub schedule: Option<ScheduleConfig>,
    /// Optional maximum failed dial/transport retry attempts per window or session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u32>,
    /// Optional APRS-style CLA/band aliases (e.g. `["VHF", "2M"]`, `["QO100"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// Optional managed external modem CLI subprocess.
    #[serde(
        default,
        rename = "modem-process",
        alias = "modem_process",
        skip_serializing_if = "Option::is_none"
    )]
    pub modem_process: Option<ModemProcessConfig>,
    /// Optional Hamlib `rigctld` CAT control and TOT warning threshold.
    #[serde(
        default,
        rename = "cat-control",
        alias = "cat_control",
        skip_serializing_if = "Option::is_none"
    )]
    pub cat_control: Option<CatControlConfig>,
}

impl ClaConfig {
    /// Returns the effective canonical uppercase aliases for this CLA
    /// (automatic transport tag plus configured `aliases`).
    #[must_use]
    pub fn effective_aliases(&self) -> Vec<String> {
        canonical_cla_aliases(self.cla_type.type_name(), &self.aliases)
    }

    /// Returns `true` if this CLA (or any of its configured peers) operates in schedule or one-shot mode.
    #[must_use]
    pub fn is_scheduled_or_oneshot(&self) -> bool {
        if self.schedule.is_some() {
            return true;
        }
        match &self.cla_type {
            ClaType::MercuryArq(m) => m.peers.iter().any(|p| p.schedule.is_some()),
            _ => false,
        }
    }
}

/// Parses a TCP probe socket address (`IP:port` or `localhost:port`), requiring `port > 0`.
///
/// Resolves `localhost:<port>` to `127.0.0.1:<port>` without performing DNS lookup.
#[must_use]
pub fn parse_tcp_probe_addr(raw: &str) -> Option<SocketAddr> {
    let trimmed = raw.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return (addr.port() > 0).then_some(addr);
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
        && let Ok(port) = port_str.parse::<u16>()
        && port > 0
    {
        return Some(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    None
}

/// Returns the TCP control/TNC socket address to probe before auto-launching an external modem
/// for `cfg`, if applicable (`MercuryArq::control_addr`, `aprs-kiss` `kiss-addr`, or `kiss-tcp`
/// `transport.server-addr` for `ltp` / `hqfbp`).
#[must_use]
pub fn cla_control_probe_addr(cfg: &ClaConfig) -> Option<SocketAddr> {
    match &cfg.cla_type {
        ClaType::MercuryArq(m) => (m.control_addr.port() > 0).then_some(m.control_addr),
        ClaType::Other { cla_type, config } => {
            let norm = cla_type.trim().to_ascii_lowercase();
            if norm == "aprs-kiss" || norm == "aprs" {
                return match config
                    .get("kiss-addr")
                    .or_else(|| config.get("kiss_addr"))
                    .and_then(|v| v.as_str())
                {
                    Some(s) => parse_tcp_probe_addr(s),
                    None => Some(SocketAddr::from(([127, 0, 0, 1], 8001))),
                };
            }
            if norm != "ltp" && norm != "hqfbp" {
                return None;
            }
            let transport = config.get("transport")?;
            let ttype = transport.get("type").and_then(|v| v.as_str())?;
            if !ttype.eq_ignore_ascii_case("kiss-tcp") {
                return None;
            }
            transport
                .get("server-addr")
                .and_then(|v| v.as_str())
                .and_then(parse_tcp_probe_addr)
        }
        ClaType::TcpClv4(_) => None,
    }
}

/// Supported CLA protocol engines.
///
/// Built-in node-level/core variants (`tcpclv4`, `mercury-arq`) have typed
/// configurations here, while external/extension CLAs (such as `ltp`, `hqfbp`,
/// `file-cla`, or future hardware adapters) deserialize into [`ClaType::Other`]
/// without creating cyclic dependencies on external CLA crates.
#[derive(Debug, Clone)]
pub enum ClaType {
    /// TCPCL v4 convergence layer (RFC 9174).
    TcpClv4(Tcpclv4HamConfig),

    /// Mercury connected ARQ convergence layer.
    MercuryArq(MercuryArqHamConfig),

    /// Generic plugin CLA configuration keyed by `type` (e.g. `ltp`, `hqfbp`).
    Other {
        cla_type: String,
        config: serde_json::Value,
    },
}

impl ClaType {
    /// Returns the canonical protocol type identifier (e.g. `"tcpclv4"`, `"ltp"`, `"hqfbp"`).
    #[must_use]
    pub fn type_name(&self) -> &str {
        match self {
            Self::TcpClv4(_) => "tcpclv4",
            Self::MercuryArq(_) => "mercury-arq",
            Self::Other { cla_type, .. } => cla_type.as_str(),
        }
    }

    /// Constructs a [`ClaType::Other`] variant from any serializable CLA configuration.
    pub fn custom<T: Serialize>(
        cla_type: impl Into<String>,
        config: &T,
    ) -> Result<Self, serde_json::Error> {
        Ok(Self::Other {
            cla_type: cla_type.into(),
            config: serde_json::to_value(config)?,
        })
    }

    /// Attempts to deserialize a [`ClaType::Other`] payload as a concrete typed CLA config
    /// if its `type` matches `expected_type` (or returns `Ok(None)` otherwise).
    pub fn parse_as<T: serde::de::DeserializeOwned>(
        &self,
        expected_type: &str,
    ) -> Result<Option<T>, serde_json::Error> {
        match self {
            Self::Other { cla_type, config }
                if cla_type.trim().eq_ignore_ascii_case(expected_type.trim()) =>
            {
                serde_json::from_value(config.clone()).map(Some)
            }
            _ => Ok(None),
        }
    }
}

impl Serialize for ClaType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let (tag, value) = match self {
            Self::TcpClv4(cfg) => ("tcpclv4", serde_json::to_value(cfg)),
            Self::MercuryArq(cfg) => ("mercury-arq", serde_json::to_value(cfg)),
            Self::Other { cla_type, config } => (cla_type.as_str(), Ok(config.clone())),
        };
        let value = value.map_err(serde::ser::Error::custom)?;
        let mut map = match value {
            serde_json::Value::Object(m) => m,
            serde_json::Value::Null => serde_json::Map::new(),
            other => {
                let mut m = serde_json::Map::new();
                m.insert("value".to_string(), other);
                m
            }
        };
        map.insert(
            "type".to_string(),
            serde_json::Value::String(tag.to_string()),
        );
        map.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ClaType {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut map = serde_json::Map::<String, serde_json::Value>::deserialize(deserializer)?;
        let raw_type = map
            .remove("type")
            .and_then(|v| v.as_str().map(str::to_string))
            .ok_or_else(|| serde::de::Error::missing_field("type"))?;
        match raw_type.trim().to_ascii_lowercase().as_str() {
            "tcpclv4" | "tcpcl" => serde_json::from_value(serde_json::Value::Object(map))
                .map(Self::TcpClv4)
                .map_err(serde::de::Error::custom),
            "mercury-arq" | "mercury" => serde_json::from_value(serde_json::Value::Object(map))
                .map(Self::MercuryArq)
                .map_err(serde::de::Error::custom),
            _ => Ok(Self::Other {
                cla_type: raw_type,
                config: serde_json::Value::Object(map),
            }),
        }
    }
}

/// Simplified Hamradio-friendly configuration for TCPCLv4.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Tcpclv4HamConfig {
    /// Single listening socket address (e.g. `"[::]:4556"`).
    pub address: Option<SocketAddr>,

    /// Multiple listening addresses.
    pub listeners: Option<Vec<SocketAddr>>,

    /// Whether TLS is mandatory. Disabled by default for amateur radio compliance (Hamnet / 44Net).
    #[serde(alias = "require_tls", alias = "require-tls")]
    pub require_tls: Option<bool>,

    /// Outbound peer socket addresses to connect to (e.g. `["44.27.131.233:4556"]`).
    pub peers: Option<Vec<String>>,

    /// Peer socket addresses from `peers` that are administratively disabled (`enabled = false`).
    #[serde(
        default,
        alias = "disabled_peers",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub disabled_peers: Vec<String>,

    /// Largest acceptable single-segment payload in bytes.
    pub segment_mru: Option<NonZeroU64>,

    /// Largest acceptable total bundle transfer in bytes.
    pub transfer_mru: Option<NonZeroU64>,
}

fn default_mercury_control() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8300))
}

fn default_mercury_data() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8301))
}

fn default_bandwidth() -> u32 {
    2300
}

fn default_mercury_idle_timeout_opt() -> Option<Duration> {
    Some(Duration::from_secs(120))
}

fn default_mercury_grace_period_opt() -> Option<Duration> {
    Some(Duration::from_secs(60))
}

fn default_mercury_connect_timeout_opt() -> Option<Duration> {
    Some(Duration::from_secs(180))
}

/// Configuration for Mercury Connected ARQ CLA.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct MercuryArqHamConfig {
    /// Local amateur radio callsign (inherits from root config if not set).
    pub my_callsign: Option<String>,
    /// Control TCP port address (default: 127.0.0.1:8300).
    pub control_addr: SocketAddr,
    /// Data TCP port address (default: 127.0.0.1:8301).
    pub data_addr: SocketAddr,
    /// ARQ bandwidth in Hz (default: 2300).
    pub bandwidth: u32,
    /// Idle disconnect timeout (default: 2min).
    #[serde(
        with = "crate::duration::serde_duration_opt",
        default = "default_mercury_idle_timeout_opt"
    )]
    pub idle_timeout: Option<Duration>,
    /// Grace period for in-flight bundle drain upon window expiration (default: 60s).
    #[serde(
        with = "crate::duration::serde_duration_opt",
        default = "default_mercury_grace_period_opt"
    )]
    pub grace_period: Option<Duration>,
    /// Connect handshake timeout (default: 3min).
    #[serde(
        with = "crate::duration::serde_duration_opt",
        default = "default_mercury_connect_timeout_opt"
    )]
    pub connect_timeout: Option<Duration>,
    /// Enable Mercury `MONITOR ON` passive RF / beacon listening (default: true).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub monitor_beacons: bool,
    /// Configured peers and contact schedules.
    pub peers: Vec<MercuryPeerHamConfig>,
}

impl Default for MercuryArqHamConfig {
    fn default() -> Self {
        Self {
            my_callsign: None,
            control_addr: default_mercury_control(),
            data_addr: default_mercury_data(),
            bandwidth: default_bandwidth(),
            idle_timeout: default_mercury_idle_timeout_opt(),
            grace_period: default_mercury_grace_period_opt(),
            connect_timeout: default_mercury_connect_timeout_opt(),
            monitor_beacons: true,
            peers: Vec::new(),
        }
    }
}

/// Configuration entry for a peer in Mercury Connected ARQ mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct MercuryPeerHamConfig {
    /// Remote callsign.
    pub callsign: String,
    /// Administrative enable flag (`false` preserves per-peer disabled state across CLA enable/resume).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Remote node EID. If omitted, defaults to `dtn://<callsign>/`.
    #[serde(default)]
    pub node_id: Option<String>,
    /// Optional scheduled contact plan.
    #[serde(default)]
    pub schedule: Option<ScheduleConfig>,
    /// Optional maximum failed dial attempts for this peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_retries: Option<u32>,
}

impl MercuryPeerHamConfig {
    /// Returns the effective Node ID string for this peer.
    #[must_use]
    pub fn effective_node_id(&self) -> String {
        if let Some(ref nid) = self.node_id {
            nid.clone()
        } else {
            format!("dtn://{}/", self.callsign.to_lowercase())
        }
    }
}

/// Contact schedule configuration (recurring cron or one-shot).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "type")]
pub enum ScheduleConfig {
    #[serde(rename = "recurring", alias = "cron")]
    Recurring {
        cron: String,
        #[serde(with = "crate::duration::serde_duration")]
        duration: std::time::Duration,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_retries: Option<u32>,
    },
    #[serde(rename = "one-shot", alias = "oneshot")]
    OneShot {
        #[serde(default)]
        start: Option<String>,
        #[serde(default)]
        end: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_retries: Option<u32>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mercury_arq_default_timeouts_match_expected() {
        let cfg = MercuryArqHamConfig::default();
        assert_eq!(cfg.idle_timeout, Some(Duration::from_secs(120)));
        assert_eq!(cfg.grace_period, Some(Duration::from_secs(60)));
        assert_eq!(cfg.connect_timeout, Some(Duration::from_secs(180)));
    }

    #[test]
    fn mercury_arq_yaml_omitted_timeouts_use_defaults() {
        let cfg: MercuryArqHamConfig =
            yaml_serde::from_str("my-callsign: \"F4TEST\"\n").expect("valid mercury YAML");
        assert_eq!(cfg.my_callsign.as_deref(), Some("F4TEST"));
        assert_eq!(cfg.idle_timeout, Some(Duration::from_secs(120)));
        assert_eq!(cfg.grace_period, Some(Duration::from_secs(60)));
        assert_eq!(cfg.connect_timeout, Some(Duration::from_secs(180)));

        let empty_cfg: MercuryArqHamConfig =
            yaml_serde::from_str("{}\n").expect("valid empty mercury YAML");
        assert_eq!(empty_cfg.idle_timeout, Some(Duration::from_secs(120)));
        assert_eq!(empty_cfg.grace_period, Some(Duration::from_secs(60)));
        assert_eq!(empty_cfg.connect_timeout, Some(Duration::from_secs(180)));

        let cla_yaml = r#"
name: "hf-mercury"
type: "mercury-arq"
my-callsign: "F4TEST"
"#;
        let cla_cfg: ClaConfig = yaml_serde::from_str(cla_yaml).expect("valid mercury ClaConfig");
        let ClaType::MercuryArq(mercury) = cla_cfg.cla_type else {
            panic!("expected ClaType::MercuryArq");
        };
        assert_eq!(mercury.idle_timeout, Some(Duration::from_secs(120)));
        assert_eq!(mercury.grace_period, Some(Duration::from_secs(60)));
        assert_eq!(mercury.connect_timeout, Some(Duration::from_secs(180)));
    }

    #[test]
    fn mercury_arq_toml_omitted_timeouts_use_defaults() {
        let cfg: MercuryArqHamConfig =
            toml::from_str("my-callsign = \"F4TEST\"\n").expect("valid mercury TOML");
        assert_eq!(cfg.my_callsign.as_deref(), Some("F4TEST"));
        assert_eq!(cfg.idle_timeout, Some(Duration::from_secs(120)));
        assert_eq!(cfg.grace_period, Some(Duration::from_secs(60)));
        assert_eq!(cfg.connect_timeout, Some(Duration::from_secs(180)));

        let empty_cfg: MercuryArqHamConfig = toml::from_str("").expect("valid empty mercury TOML");
        assert_eq!(empty_cfg.idle_timeout, Some(Duration::from_secs(120)));
        assert_eq!(empty_cfg.grace_period, Some(Duration::from_secs(60)));
        assert_eq!(empty_cfg.connect_timeout, Some(Duration::from_secs(180)));

        let cla_toml = r#"
name = "hf-mercury"
type = "mercury-arq"
my-callsign = "F4TEST"
"#;
        let cla_cfg: ClaConfig = toml::from_str(cla_toml).expect("valid mercury ClaConfig TOML");
        let ClaType::MercuryArq(mercury) = cla_cfg.cla_type else {
            panic!("expected ClaType::MercuryArq");
        };
        assert_eq!(mercury.idle_timeout, Some(Duration::from_secs(120)));
        assert_eq!(mercury.grace_period, Some(Duration::from_secs(60)));
        assert_eq!(mercury.connect_timeout, Some(Duration::from_secs(180)));
    }

    #[test]
    fn mercury_arq_yaml_null_and_custom_timeouts_override_defaults() {
        let null_yaml = r#"
idle-timeout: null
grace-period: null
connect-timeout: null
"#;
        let null_cfg: MercuryArqHamConfig =
            yaml_serde::from_str(null_yaml).expect("valid null overrides YAML");
        assert_eq!(null_cfg.idle_timeout, None);
        assert_eq!(null_cfg.grace_period, None);
        assert_eq!(null_cfg.connect_timeout, None);

        let cla_null_yaml = r#"
name: "hf-mercury"
type: "mercury-arq"
idle-timeout: null
grace-period: "15s"
"#;
        let cla_cfg: ClaConfig =
            yaml_serde::from_str(cla_null_yaml).expect("valid partial override ClaConfig YAML");
        let ClaType::MercuryArq(mercury) = cla_cfg.cla_type else {
            panic!("expected ClaType::MercuryArq");
        };
        assert_eq!(mercury.idle_timeout, None);
        assert_eq!(mercury.grace_period, Some(Duration::from_secs(15)));
        assert_eq!(mercury.connect_timeout, Some(Duration::from_secs(180)));

        let custom_yaml = r#"
idle-timeout: "45s"
grace-period: "20s"
connect-timeout: "90s"
"#;
        let custom_cfg: MercuryArqHamConfig =
            yaml_serde::from_str(custom_yaml).expect("valid custom timeouts YAML");
        assert_eq!(custom_cfg.idle_timeout, Some(Duration::from_secs(45)));
        assert_eq!(custom_cfg.grace_period, Some(Duration::from_secs(20)));
        assert_eq!(custom_cfg.connect_timeout, Some(Duration::from_secs(90)));
    }

    #[test]
    fn mercury_arq_toml_custom_and_partial_timeouts_override_defaults() {
        let custom_toml = r#"
idle-timeout = "45s"
grace-period = "20s"
connect-timeout = "90s"
"#;
        let custom_cfg: MercuryArqHamConfig =
            toml::from_str(custom_toml).expect("valid custom timeouts TOML");
        assert_eq!(custom_cfg.idle_timeout, Some(Duration::from_secs(45)));
        assert_eq!(custom_cfg.grace_period, Some(Duration::from_secs(20)));
        assert_eq!(custom_cfg.connect_timeout, Some(Duration::from_secs(90)));

        let partial_toml = r#"
grace-period = "15s"
"#;
        let partial_cfg: MercuryArqHamConfig =
            toml::from_str(partial_toml).expect("valid partial timeout TOML");
        assert_eq!(partial_cfg.idle_timeout, Some(Duration::from_secs(120)));
        assert_eq!(partial_cfg.grace_period, Some(Duration::from_secs(15)));
        assert_eq!(partial_cfg.connect_timeout, Some(Duration::from_secs(180)));
    }

    #[test]
    fn parse_tcp_probe_addr_accepts_ip_and_localhost_and_rejects_port_zero() {
        assert_eq!(
            parse_tcp_probe_addr("127.0.0.1:8001"),
            Some("127.0.0.1:8001".parse().unwrap())
        );
        assert_eq!(
            parse_tcp_probe_addr(" [::1]:8001 "),
            Some("[::1]:8001".parse().unwrap())
        );
        assert_eq!(
            parse_tcp_probe_addr("localhost:8001"),
            Some("127.0.0.1:8001".parse().unwrap())
        );
        assert_eq!(
            parse_tcp_probe_addr("LOCALHOST:8300"),
            Some("127.0.0.1:8300".parse().unwrap())
        );
        assert_eq!(parse_tcp_probe_addr("127.0.0.1:0"), None);
        assert_eq!(parse_tcp_probe_addr("[::1]:0"), None);
        assert_eq!(parse_tcp_probe_addr("localhost:0"), None);
        assert_eq!(parse_tcp_probe_addr("example.com:8001"), None);
        assert_eq!(parse_tcp_probe_addr("not-an-addr"), None);
    }
}
