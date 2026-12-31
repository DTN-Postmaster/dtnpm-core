//! Configuration for the Hamradio BPA node.

pub mod cla;

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

fn default_node_id() -> String {
    "dtn://n0call/".to_string()
}

fn default_grpc_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 50051))
}

/// Root configuration structure for `dtnpm`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct HamConfig {
    /// Administrative radio callsign (e.g. `STATA` or `F4JXQ`).
    /// If set and `node_id` is default, `node_id` defaults to `dtn://<callsign>/`.
    #[serde(default)]
    pub callsign: Option<String>,

    /// Administrative Node EID (e.g. `dtn://f4jxq/` or `ipn:1.0`).
    #[serde(default = "default_node_id")]
    pub node_id: String,

    /// Additional administrative EIDs for this node.
    pub admin_endpoints: Vec<String>,

    /// Bundle storage settings (SQLite database).
    pub storage: StorageConfig,

    /// Application service settings (Chat, Files, and storage quota).
    #[serde(default)]
    pub application: ApplicationConfig,

    /// Local gRPC application server settings.
    pub grpc: GrpcConfig,

    /// Web dashboard and REST API server settings (optional).
    pub web: Option<WebConfig>,

    /// Configured Convergence Layer Adapters (TCPCLv4, LTP, HQFBP, Mercury ARQ, File CLA).
    pub clas: Vec<cla::ClaConfig>,

    /// Static routing definitions.
    pub routes: Vec<RouteConfig>,

    /// Optional OPA/Rego routing policy overrides (`dtnpm-mod-rego-routing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rego_routing: Option<RegoRoutingYamlConfig>,

    /// Built-in `/atlas` neighbor, beacon, alias, and contact directory service.
    #[serde(default)]
    pub atlas: AtlasYamlConfig,

    /// SenML telemetry and dashboard configuration.
    #[serde(default)]
    pub senml: Option<SenmlConfig>,

    /// RFC 9171 ingress validation policy toggles.
    #[serde(default)]
    pub rfc9171_validity: Option<Rfc9171ValidityConfig>,

    /// Identity, authentication, and Policy-Based Access Control (PBAC) configuration.
    #[serde(default)]
    pub auth: AuthConfig,

    /// Optional native TLS configuration for the HTTP/REST server.
    #[serde(default)]
    pub tls: TlsConfig,

    /// Host-only security policy for managed external modem and `rigctld` subprocesses.
    /// Never mutable via the WebUI/REST API.
    #[serde(default, skip_serializing_if = "ProcessPolicyConfig::is_default")]
    pub process_policy: ProcessPolicyConfig,

    /// Optional filesystem path this configuration was loaded from.
    #[serde(skip)]
    pub config_path: Option<PathBuf>,
}

impl Default for HamConfig {
    fn default() -> Self {
        Self {
            callsign: None,
            node_id: default_node_id(),
            admin_endpoints: Vec::new(),
            storage: StorageConfig::default(),
            application: ApplicationConfig::default(),
            grpc: GrpcConfig::default(),
            web: None,
            clas: Vec::new(),
            routes: Vec::new(),
            senml: None,
            rego_routing: None,
            atlas: AtlasYamlConfig::default(),
            rfc9171_validity: Some(Rfc9171ValidityConfig::default()),
            auth: AuthConfig::default(),
            tls: TlsConfig::default(),
            process_policy: ProcessPolicyConfig::default(),
            config_path: None,
        }
    }
}

/// Host-only trust-boundary policy for managed external modem and `rigctld` subprocesses.
///
/// Configured exclusively in the local `dtnpm.toml` / `dtnpm.yaml` file (not editable via WebUI/REST API).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ProcessPolicyConfig {
    /// Additional non-world-writable directories from which any executable may be launched
    /// (e.g. `["/opt/hamradio/bin", "/home/op/bin"]`).
    pub allowed_dirs: Vec<PathBuf>,
    /// Additional allowed binary names (in system directories) or exact absolute executable paths.
    pub allowed_binaries: Vec<String>,
    /// When `true`, binaries declared directly in the local config file bypass the WebUI allowlist
    /// (execution invariants such as no-shell, non-world-writable permissions, and no control chars
    /// are still enforced).
    pub allow_custom_binaries_from_config: bool,
}

impl ProcessPolicyConfig {
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.allowed_dirs.is_empty()
            && self.allowed_binaries.is_empty()
            && !self.allow_custom_binaries_from_config
    }
}

/// RFC 9171 ingress validation toggles.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Rfc9171ValidityConfig {
    /// Require CRC or BIB on the primary block.
    /// In amateur radio context, defaults to `Some(false)` for out-of-the-box interoperability
    /// with implementations (e.g. dtn-android-messenger / dtn7-rs) that do not generate a primary block CRC.
    pub primary_block_integrity: Option<bool>,

    /// Require a Bundle Age block when the creation time has no clock.
    pub bundle_age_required: Option<bool>,
}

impl Default for Rfc9171ValidityConfig {
    fn default() -> Self {
        Self {
            primary_block_integrity: Some(false),
            bundle_age_required: Some(false),
        }
    }
}

/// Storage options for bundles and metadata.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct StorageConfig {
    /// Directory for pending bundle payloads and SQLite database. Defaults to `~/.local/share/dtnpm`.
    pub data_dir: Option<PathBuf>,

    /// Path to SQLite database file. Kept for backwards compatibility.
    pub sqlite_path: Option<PathBuf>,

    /// Run with in-memory volatile storage (useful for testing and ephemeral nodes).
    pub in_memory: bool,
}

impl StorageConfig {
    /// Returns the effective base directory for storage.
    pub fn effective_data_dir(&self) -> PathBuf {
        if let Some(ref dir) = self.data_dir {
            dir.clone()
        } else if let Some(ref db) = self.sqlite_path {
            db.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
        } else if let Some(base_dirs) = directories::BaseDirs::new() {
            base_dirs.data_local_dir().join("dtnpm")
        } else {
            PathBuf::from("./data")
        }
    }

    /// Returns the effective SQLite database file path.
    pub fn effective_db_path(&self) -> PathBuf {
        if let Some(ref db) = self.sqlite_path {
            db.clone()
        } else {
            self.effective_data_dir().join("bundles.db")
        }
    }

    /// Returns the effective directory for storing bundle payloads.
    pub fn effective_payload_dir(&self) -> PathBuf {
        self.effective_data_dir().join("payloads")
    }
}

/// Application service settings (e.g. Chat, Files, and storage quota).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ApplicationConfig {
    /// Storage quota policy.
    pub quota: QuotaConfig,
}

/// Application storage quota configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct QuotaConfig {
    /// Maximum disk space allowed for application data (chat DB + files payload dir).
    /// Accepts numbers (e.g. `314572800`) or human-readable strings (e.g. `"300MB"`, `"300MiB"`, `"1GB"`).
    /// Defaults to 300 MB (314,572,800 bytes).
    #[serde(
        deserialize_with = "deserialize_byte_size",
        serialize_with = "serialize_byte_size"
    )]
    pub max_storage: u64,
}

pub const DEFAULT_APP_MAX_STORAGE_BYTES: u64 = 300 * 1024 * 1024; // 300 MB

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            max_storage: DEFAULT_APP_MAX_STORAGE_BYTES,
        }
    }
}

/// Parses human-readable byte sizes (e.g. `"300MB"`, `"300MiB"`, `"1GB"` or numeric `"1024"`).
pub fn parse_byte_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty byte size".to_string());
    }
    if let Ok(n) = s.parse::<u64>() {
        return Ok(n);
    }
    let num_end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_str, unit_str) = s.split_at(num_end);
    let val: f64 = num_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid number '{num_str}': {e}"))?;
    let unit = unit_str.trim().to_uppercase();
    let multiplier: f64 = match unit.as_str() {
        "" | "B" | "BYTES" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        other => return Err(format!("unknown byte unit '{other}'")),
    };
    Ok((val * multiplier) as u64)
}

fn deserialize_byte_size<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct ByteSizeVisitor;

    impl<'de> serde::de::Visitor<'de> for ByteSizeVisitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a byte size string (e.g. '300MB', '500KB') or an integer")
        }

        fn visit_u64<E>(self, value: u64) -> Result<u64, E>
        where
            E: serde::de::Error,
        {
            Ok(value)
        }

        fn visit_i64<E>(self, value: i64) -> Result<u64, E>
        where
            E: serde::de::Error,
        {
            if value < 0 {
                return Err(E::custom("byte size cannot be negative"));
            }
            Ok(value as u64)
        }

        fn visit_str<E>(self, value: &str) -> Result<u64, E>
        where
            E: serde::de::Error,
        {
            parse_byte_size(value).map_err(E::custom)
        }
    }

    deserializer.deserialize_any(ByteSizeVisitor)
}

fn serialize_byte_size<S>(val: &u64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let bytes = *val;
    let s = if bytes > 0 && bytes.is_multiple_of(1024 * 1024 * 1024) {
        format!("{}GB", bytes / (1024 * 1024 * 1024))
    } else if bytes > 0 && bytes.is_multiple_of(1024 * 1024) {
        format!("{}MB", bytes / (1024 * 1024))
    } else if bytes > 0 && bytes.is_multiple_of(1024) {
        format!("{}KB", bytes / 1024)
    } else {
        format!("{bytes}B")
    };
    serializer.serialize_str(&s)
}

/// gRPC application interface settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct GrpcConfig {
    /// Enable the gRPC application service (required for `dtnsend`, `dtnprint`, etc.).
    pub enabled: bool,

    /// Local address to bind the gRPC server.
    pub address: SocketAddr,

    /// Authentication and Unix Domain Socket settings for the gRPC server.
    #[serde(default)]
    pub auth: GrpcAuthConfig,
}

impl Default for GrpcConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            address: default_grpc_addr(),
            auth: GrpcAuthConfig::default(),
        }
    }
}

/// Authentication operating mode for HTTP/Web access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMode {
    /// No authentication (open local station dashboard, default for backward compatibility).
    #[default]
    None,
    /// Delegate authentication to a trusted reverse proxy (SSOwat, Authelia, Authentik, Nginx).
    Proxy,
    /// Built-in local authentication using Argon2id users, HttpOnly sessions, and Bearer API tokens.
    Local,
}

impl AuthMode {
    /// Returns the lowercase canonical string representation (`"none"`, `"proxy"`, `"local"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Proxy => "proxy",
            Self::Local => "local",
        }
    }
}

fn default_proxy_header_user() -> String {
    "Remote-User".to_string()
}

fn default_proxy_header_groups() -> String {
    "Remote-Groups".to_string()
}

fn default_trusted_proxies() -> Vec<String> {
    vec!["127.0.0.1/32".to_string(), "::1/128".to_string()]
}

/// Reverse-proxy SSO header configuration (`[auth.proxy]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct ProxyAuthConfig {
    /// Header carrying the authenticated username (e.g. `Remote-User`).
    #[serde(default = "default_proxy_header_user", alias = "header_user")]
    pub header_user: String,

    /// Header carrying comma-separated user groups (e.g. `Remote-Groups`).
    #[serde(default = "default_proxy_header_groups", alias = "header_groups")]
    pub header_groups: String,

    /// CIDR list of trusted reverse proxies allowed to supply identity headers.
    #[serde(default = "default_trusted_proxies", alias = "trusted_proxies")]
    pub trusted_proxies: Vec<String>,
}

impl Default for ProxyAuthConfig {
    fn default() -> Self {
        Self {
            header_user: default_proxy_header_user(),
            header_groups: default_proxy_header_groups(),
            trusted_proxies: default_trusted_proxies(),
        }
    }
}

fn default_admin_groups() -> Vec<String> {
    vec!["admins".to_string(), "dtn_admins".to_string()]
}

fn default_session_ttl() -> String {
    "24h".to_string()
}

/// Parses a human-readable duration string (e.g. `"24h"`, `"30m"`, `"3600s"`, or raw seconds).
#[must_use]
pub fn parse_duration_secs(s: &str) -> u64 {
    let trimmed = s.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return secs.max(1);
    }
    crate::duration::parse_duration(trimmed)
        .map(|d| d.as_secs().max(1))
        .unwrap_or(86_400)
}

/// Root IAM and PBAC configuration (`[auth]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "RawAuthConfig", rename_all = "kebab-case")]
pub struct AuthConfig {
    /// Authentication mode (`none`, `proxy`, or `local`).
    pub mode: AuthMode,

    /// Explicit opt-in required to expose `mode = "none"` on a non-loopback listen address.
    ///
    /// Defaults to `false` (fail-closed): web servers refuse to bind `AuthMode::None` on
    /// non-loopback interfaces unless this flag is explicitly set to `true`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub allow_unauthenticated_non_loopback: bool,

    /// Explicit usernames mapped to the `Admin` role (primarily for `proxy` mode).
    pub admin_users: Vec<String>,

    /// Explicit groups mapped to the `Admin` role (in `proxy` mode).
    pub admin_groups: Vec<String>,

    /// Optional path to an external OPA Rego policy file overriding the embedded policy.
    pub policy_path: Option<PathBuf>,

    /// Session time-to-live for `local` authentication cookies (e.g. `"24h"`).
    pub session_ttl: String,

    /// Reverse-proxy SSO parameters when `mode = "proxy"`.
    pub proxy: ProxyAuthConfig,

    /// Whether `[auth].mode` was explicitly set in the deserialized configuration source.
    #[serde(skip)]
    pub mode_explicit: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct RawAuthConfig {
    mode: Option<AuthMode>,
    #[serde(default, alias = "allow_unauthenticated_non_loopback")]
    allow_unauthenticated_non_loopback: bool,
    #[serde(default, alias = "admin_users")]
    admin_users: Vec<String>,
    #[serde(default = "default_admin_groups", alias = "admin_groups")]
    admin_groups: Vec<String>,
    #[serde(default, alias = "policy_path")]
    policy_path: Option<PathBuf>,
    #[serde(default = "default_session_ttl", alias = "session_ttl")]
    session_ttl: String,
    #[serde(default)]
    proxy: ProxyAuthConfig,
}

impl Default for RawAuthConfig {
    fn default() -> Self {
        Self {
            mode: None,
            allow_unauthenticated_non_loopback: false,
            admin_users: Vec::new(),
            admin_groups: default_admin_groups(),
            policy_path: None,
            session_ttl: default_session_ttl(),
            proxy: ProxyAuthConfig::default(),
        }
    }
}

impl From<RawAuthConfig> for AuthConfig {
    fn from(raw: RawAuthConfig) -> Self {
        Self {
            mode: raw.mode.unwrap_or(AuthMode::None),
            allow_unauthenticated_non_loopback: raw.allow_unauthenticated_non_loopback,
            admin_users: raw.admin_users,
            admin_groups: raw.admin_groups,
            policy_path: raw.policy_path,
            session_ttl: raw.session_ttl,
            proxy: raw.proxy,
            mode_explicit: raw.mode.is_some(),
        }
    }
}

impl AuthConfig {
    /// Upgrades an unconfigured authentication default (`mode == AuthMode::None` with
    /// `!mode_explicit`) to [`AuthMode::Local`] for remote WebUI profiles (`webui-remote` /
    /// `--remote-bpa`), while preserving an explicit `[auth].mode` setting.
    ///
    /// Returns `true` when `mode` was upgraded to [`AuthMode::Local`].
    pub fn apply_remote_webui_default(&mut self) -> bool {
        if !self.mode_explicit && self.mode == AuthMode::None {
            self.mode = AuthMode::Local;
            true
        } else {
            false
        }
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            mode: AuthMode::None,
            allow_unauthenticated_non_loopback: false,
            admin_users: Vec::new(),
            admin_groups: default_admin_groups(),
            policy_path: None,
            session_ttl: default_session_ttl(),
            proxy: ProxyAuthConfig::default(),
            mode_explicit: false,
        }
    }
}

fn default_operator_role() -> String {
    "Operator".to_string()
}

/// Static pre-shared API/gRPC token entry (`[[grpc.auth.tokens]]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct GrpcTokenEntry {
    /// Human-readable service identifier (e.g. `"ltp-kiss-daemon"`).
    pub name: String,

    /// Secret Bearer token value.
    pub token: String,

    /// Role assigned to this token (`Admin` or `Operator`).
    #[serde(default = "default_operator_role")]
    pub role: String,
}

fn default_socket_mode() -> String {
    "0660".to_string()
}

/// Authentication and Unix Domain Socket settings for gRPC (`[grpc.auth]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct GrpcAuthConfig {
    /// Require Bearer token authentication on TCP gRPC connections (defaults to `true`).
    ///
    /// Set `enabled = false` explicitly to opt out for isolated local development environments.
    pub enabled: bool,

    /// Explicit opt-in required to expose unauthenticated gRPC (`enabled = false`) on a
    /// non-loopback bind address. Defaults to `false` (fail-closed).
    #[serde(
        default,
        alias = "allow_unauthenticated_non_loopback",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub allow_unauthenticated_non_loopback: bool,

    /// Optional Unix Domain Socket path for local daemon-to-daemon gRPC access.
    #[serde(default, alias = "socket_path")]
    pub socket_path: Option<PathBuf>,

    /// Optional system group name for the Unix Domain Socket.
    #[serde(default, alias = "socket_group")]
    pub socket_group: Option<String>,

    /// Octal permissions mode string for the Unix Domain Socket (default `"0660"`).
    #[serde(default = "default_socket_mode", alias = "socket_mode")]
    pub socket_mode: String,

    /// Statically configured Bearer tokens for gRPC services/CLAs.
    #[serde(default)]
    pub tokens: Vec<GrpcTokenEntry>,
}

impl Default for GrpcAuthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_unauthenticated_non_loopback: false,
            socket_path: None,
            socket_group: None,
            socket_mode: default_socket_mode(),
            tokens: Vec::new(),
        }
    }
}

/// Optional native TLS configuration (`[tls]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct TlsConfig {
    /// Enable TLS termination directly in the embedded Axum web server.
    pub enabled: bool,

    /// Path to PEM-encoded certificate chain.
    #[serde(default, alias = "cert_path")]
    pub cert_path: Option<PathBuf>,

    /// Path to PEM-encoded private key.
    #[serde(default, alias = "key_path")]
    pub key_path: Option<PathBuf>,
}

fn default_web_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8088))
}

pub fn default_web_static_dir() -> PathBuf {
    if Path::new("web/dist").exists() {
        PathBuf::from("web/dist")
    } else if Path::new("ui/dist").exists() {
        PathBuf::from("ui/dist")
    } else if Path::new("../dtnpm-web-core/ui/dist").exists() {
        PathBuf::from("../dtnpm-web-core/ui/dist")
    } else if Path::new("dtnpm/web/dist").exists() {
        PathBuf::from("dtnpm/web/dist")
    } else if let Ok(exe) = std::env::current_exe() {
        let exe_dir = exe.parent().unwrap_or_else(|| Path::new("."));
        let candidate = exe_dir.join("web").join("dist");
        if candidate.exists() {
            return candidate;
        }
        if let Some(parent) = exe_dir.parent() {
            let candidate_parent = parent.join("web").join("dist");
            if candidate_parent.exists() {
                return candidate_parent;
            }
        }
        PathBuf::from("web/dist")
    } else {
        PathBuf::from("web/dist")
    }
}

/// Expands leading `~` to the user's home directory.
#[must_use]
pub fn expand_tilde(path: &Path) -> PathBuf {
    if let Ok(stripped) = path.strip_prefix("~")
        && let Some(base) = directories::BaseDirs::new()
    {
        return base.home_dir().join(stripped);
    }
    path.to_path_buf()
}

/// Contracts `$HOME` into `~` for concise display in prompts.
#[must_use]
pub fn contract_tilde(path: &Path) -> String {
    if let Some(base) = directories::BaseDirs::new() {
        let home = base.home_dir();
        if let Ok(stripped) = path.strip_prefix(home) {
            return format!("~/{}", stripped.display());
        }
    }
    path.display().to_string()
}

fn default_max_tls_connections() -> usize {
    256
}

fn default_tls_handshake_timeout_secs() -> u64 {
    10
}

fn default_max_sse_connections() -> usize {
    64
}

fn default_max_concurrent_logins() -> usize {
    4
}

/// Web dashboard and REST API interface settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct WebConfig {
    /// Local address to bind the web server (e.g. `127.0.0.1:8080`).
    #[serde(default = "default_web_addr")]
    pub address: SocketAddr,

    /// Directory containing static web assets (Vite dist).
    #[serde(
        default = "default_web_static_dir",
        alias = "web-dist",
        alias = "static_dir"
    )]
    pub static_dir: PathBuf,

    /// Maximum number of concurrent TLS connections accepted by the HTTPS web server.
    #[serde(default = "default_max_tls_connections", alias = "max_tls_connections")]
    pub max_tls_connections: usize,

    /// Timeout in seconds for completing a TLS handshake before closing the socket.
    #[serde(
        default = "default_tls_handshake_timeout_secs",
        alias = "tls_handshake_timeout_secs"
    )]
    pub tls_handshake_timeout_secs: u64,

    /// Maximum number of concurrent SSE event streams (`GET /api/v1/events`).
    #[serde(default = "default_max_sse_connections", alias = "max_sse_connections")]
    pub max_sse_connections: usize,

    /// Maximum number of concurrent Argon2id login password verifications.
    #[serde(
        default = "default_max_concurrent_logins",
        alias = "max_concurrent_logins"
    )]
    pub max_concurrent_logins: usize,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            address: default_web_addr(),
            static_dir: default_web_static_dir(),
            max_tls_connections: default_max_tls_connections(),
            tls_handshake_timeout_secs: default_tls_handshake_timeout_secs(),
            max_sse_connections: default_max_sse_connections(),
            max_concurrent_logins: default_max_concurrent_logins(),
        }
    }
}

/// Static routing entry mapping an EID pattern to a CLA and next hop.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RouteConfig {
    /// EID pattern to match (e.g. `dtn://*/*` or `ipn:*.*`).
    pub pattern: String,

    /// Target CLA name.
    pub cla: String,

    /// Optional next hop address (e.g. `44.27.131.233:4556` or callsign).
    pub next_hop: Option<String>,

    /// Optional route action (`via` by default, or `forward-replicate` for Spray-and-Wait).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
}

/// Configuration for the built-in ANSRVR group subscription & announcement service (`dtn://<node>/ansrvr`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct AnsrvrYamlConfig {
    /// Enable the built-in `/ansrvr` service (default `true`).
    pub enabled: bool,
    /// Local DTN service name (default `"ansrvr"`).
    pub service_name: String,
    /// Default subscription TTL in seconds (default `86400` = 24h).
    pub default_ttl_secs: u64,
    /// Maximum active groups tracked in SQLite (default `256`).
    pub max_groups: usize,
    /// Maximum active members per group (default `256`).
    pub max_members_per_group: usize,
    /// Maximum accepted incoming command/announcement payload size in bytes (default `4096`).
    pub max_payload_bytes: u64,
    /// Minimum interval in seconds between `CQ` announcements per sender (default `5`).
    pub cq_rate_limit_secs: u64,
}

/// Configuration for the built-in `/atlas` directory and heard-station service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct AtlasYamlConfig {
    /// Enable the DTN `/atlas` service (default `true`). Passive local collection always runs.
    pub enabled: bool,
    /// Local DTN service name (default `"atlas"`).
    #[serde(alias = "service_name")]
    pub service_name: String,
    /// Optional local Maidenhead grid square advertised in Atlas responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grid: Option<String>,
    /// Default retention TTL for heard-station observations in seconds (default `604800` = 7 days).
    #[serde(alias = "heard_ttl_secs")]
    pub heard_ttl_secs: u64,
    /// Maximum heard-station entries retained in SQLite (LRU eviction above cap, default `1024`).
    #[serde(alias = "max_heard_entries")]
    pub max_heard_entries: usize,
    /// Maximum encoded DTN reply payload size in bytes (default `2048`).
    #[serde(alias = "max_reply_bytes")]
    pub max_reply_bytes: usize,
    /// Minimum interval in seconds between `/atlas` replies per remote source EID (default `10`).
    #[serde(alias = "rate_limit_secs")]
    pub rate_limit_secs: u64,
    /// Expose heard stations in remote `/atlas` replies (default `true`).
    #[serde(alias = "expose_heard")]
    pub expose_heard: bool,
    /// Expose node and CLA aliases in remote `/atlas` replies (default `true`).
    #[serde(alias = "expose_aliases")]
    pub expose_aliases: bool,
    /// Expose declared/scheduled contacts in remote `/atlas` replies (default `true`).
    #[serde(alias = "expose_contacts")]
    pub expose_contacts: bool,
    /// Expose active ANSRVR group names/counts in remote `/atlas` replies (default `true`).
    #[serde(alias = "expose_groups")]
    pub expose_groups: bool,
    /// Expose static routes in remote `/atlas` replies (default `true`).
    #[serde(alias = "expose_routes")]
    pub expose_routes: bool,
    /// Callsigns or EIDs excluded from remote `/atlas` contact/route exposure.
    #[serde(
        default,
        alias = "exclude_contacts",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub exclude_contacts: Vec<String>,
    /// Callsigns or EIDs excluded from remote `/atlas` heard-station exposure.
    #[serde(
        default,
        alias = "exclude_heard",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub exclude_heard: Vec<String>,
    /// ANSRVR group names excluded from remote `/atlas` group exposure.
    #[serde(
        default,
        alias = "exclude_groups",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub exclude_groups: Vec<String>,
}

impl Default for AtlasYamlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            service_name: "atlas".to_string(),
            grid: None,
            heard_ttl_secs: 7 * 86_400,
            max_heard_entries: 1024,
            max_reply_bytes: 2048,
            rate_limit_secs: 10,
            expose_heard: true,
            expose_aliases: true,
            expose_contacts: true,
            expose_groups: true,
            expose_routes: true,
            exclude_contacts: Vec::new(),
            exclude_heard: Vec::new(),
            exclude_groups: Vec::new(),
        }
    }
}

impl Default for AnsrvrYamlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            service_name: "ansrvr".to_string(),
            default_ttl_secs: 86_400,
            max_groups: 256,
            max_members_per_group: 256,
            max_payload_bytes: 4096,
            cq_rate_limit_secs: 5,
        }
    }
}

/// Optional OPA/Rego routing policy overrides in `HamConfig`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct RegoRoutingYamlConfig {
    /// Directory containing optional `dtn_constants.rego`, `helpers.rego`, `ingress.rego`, `egress.rego`, `routing.rego`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_dir: Option<PathBuf>,

    /// Inline override for `ingress.rego`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_ingress_rego: Option<String>,

    /// Inline override for `egress.rego`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_egress_rego: Option<String>,

    /// Inline override for `routing.rego` (`package dtn.routing`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_routing_rego: Option<String>,

    /// Enable recording Traceroute Extension Block (TREB) hops on transit bundles (default `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_treb: Option<bool>,

    /// Additional node-level APRS aliases supported by this station.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supported_aliases: Vec<String>,

    /// APRS aliases explicitly trapped/dropped at ingress.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trapped_aliases: Vec<String>,

    /// Built-in ANSRVR group subscription & announcement service settings.
    #[serde(default)]
    pub ansrvr: AnsrvrYamlConfig,
}

/// SenML telemetry configuration block.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct SenmlConfig {
    /// List of ordered dashboard metrics.
    #[serde(default)]
    pub metrics: Vec<DashboardMetricConfig>,
}

/// A configured telemetry metric card for the SenML dashboard.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct DashboardMetricConfig {
    /// Full SenML metric name (e.g. `urn:dtn:node1:power/bus_voltage`).
    pub name: String,

    /// Optional human-readable display alias/label (e.g. `Tension Bus`).
    #[serde(default)]
    pub label: Option<String>,
}

impl HamConfig {
    /// Checks whether a configuration file is empty (0 bytes or only comments/whitespace).
    pub fn is_empty_file(path: &Path) -> bool {
        if let Ok(metadata) = std::fs::metadata(path) {
            if metadata.len() == 0 {
                return true;
            }
            if let Ok(content) = std::fs::read_to_string(path) {
                return content.lines().all(|line| {
                    let trimmed = line.trim();
                    trimmed.is_empty() || trimmed.starts_with('#')
                });
            }
        }
        false
    }

    /// Checks if a configuration file exists at explicit path or in standard locations.
    pub fn find_config(path: Option<&Path>) -> Option<PathBuf> {
        if let Some(p) = path {
            if p.exists() && !Self::is_empty_file(p) {
                Some(p.to_path_buf())
            } else {
                None
            }
        } else {
            Self::find_default_config()
        }
    }

    /// Loads configuration from an explicit file path or searches default standard locations.
    pub fn load(path: Option<&Path>) -> anyhow::Result<Self> {
        let candidate_path = if let Some(p) = path {
            if !p.exists() {
                anyhow::bail!("Configuration file not found: {}", p.display());
            }
            Some(p.to_path_buf())
        } else {
            Self::find_default_config()
        };

        if let Some(config_file) = candidate_path {
            if Self::is_empty_file(&config_file) {
                anyhow::bail!("Configuration file is empty: {}", config_file.display());
            }
            tracing::info!("Loading configuration from {}", config_file.display());
            let s = config::Config::builder()
                .add_source(config::File::from(config_file.clone()))
                .build()
                .map_err(|e| anyhow::anyhow!("Failed to read configuration: {e}"))?;
            let mut cfg = s
                .try_deserialize::<HamConfig>()
                .map_err(|e| anyhow::anyhow!("Failed to parse configuration: {e}"))?;
            cfg.config_path = Some(config_file);
            cfg.normalize();
            Ok(cfg)
        } else {
            tracing::info!("No configuration file found; using default hamradio configuration");
            let mut cfg = Self::default();
            cfg.normalize();
            Ok(cfg)
        }
    }

    /// Normalizes configuration defaults, such as deriving node_id from callsign
    /// and propagating root callsign to CLAs.
    pub fn normalize(&mut self) {
        if let Some(ref mut d) = self.storage.data_dir {
            *d = expand_tilde(d);
        }
        if let Some(ref mut p) = self.storage.sqlite_path {
            *p = expand_tilde(p);
        }
        if let Some(ref cs) = self.callsign {
            if self.node_id == default_node_id() {
                self.node_id = format!("dtn://{}/", cs.to_lowercase());
            }
            // Propagate callsign to CLAs that require it if missing
            for cla in &mut self.clas {
                match cla.cla_type {
                    cla::ClaType::MercuryArq(ref mut m_cfg) if m_cfg.my_callsign.is_none() => {
                        m_cfg.my_callsign = Some(cs.clone());
                    }
                    cla::ClaType::Other {
                        ref cla_type,
                        ref mut config,
                    } if cla_type.trim().eq_ignore_ascii_case("hqfbp") => {
                        if let Some(obj) = config.as_object_mut() {
                            let missing = obj
                                .get("callsign")
                                .and_then(|v| v.as_str())
                                .is_none_or(|s| s.trim().is_empty());
                            if missing {
                                obj.insert(
                                    "callsign".to_string(),
                                    serde_json::Value::String(cs.clone()),
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// Recursively removes `null` values (object fields and array elements) so `serde_json::Value` can be converted to `toml::Value`.
    fn strip_json_nulls(val: &mut serde_json::Value) {
        match val {
            serde_json::Value::Object(map) => {
                map.retain(|_, v| !v.is_null());
                for v in map.values_mut() {
                    Self::strip_json_nulls(v);
                }
            }
            serde_json::Value::Array(arr) => {
                arr.retain(|v| !v.is_null());
                for v in arr.iter_mut() {
                    Self::strip_json_nulls(v);
                }
            }
            _ => {}
        }
    }

    /// Shared async mutex serializing all runtime configuration file writes (`clas`, `routes`, `senml`).
    pub fn config_write_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    /// Shared blocking mutex serializing synchronous/blocking config read-modify-write cycles.
    pub fn config_file_sync_lock() -> &'static std::sync::Mutex<()> {
        static SYNC_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        SYNC_LOCK.get_or_init(|| std::sync::Mutex::new(()))
    }

    /// Atomically writes `content` to `target_path` using a sibling `.tmp` (`0600`) -> `sync_all` -> `rename`.
    pub fn atomic_write_file_0600(target_path: &Path, content: &str) -> anyhow::Result<()> {
        static TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let file_name = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("dtnpm.toml");
        let tmp_name = format!(".{file_name}.{}.{seq}.tmp", std::process::id());
        let tmp_path = target_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from(&tmp_name), |p| p.join(&tmp_name));
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path)?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
        }
        if let Err(e) = std::fs::rename(&tmp_path, target_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        Ok(())
    }

    /// Inserts JSON object entries into a `toml_edit::Table` in valid, idiomatic TOML order:
    /// 1. Scalars and simple arrays (`Item::Value`)
    /// 2. Sub-tables (`Item::Table`)
    /// 3. Arrays of tables (`Item::ArrayOfTables`)
    fn insert_json_object_ordered(
        table: &mut toml_edit::Table,
        map: &serde_json::Map<String, serde_json::Value>,
    ) -> anyhow::Result<()> {
        let mut scalars = Vec::new();
        let mut tables = Vec::new();
        let mut arrays_of_tables = Vec::new();

        for (k, v) in map {
            let item = Self::json_to_toml_edit_item(v)?;
            match item {
                toml_edit::Item::Table(_) => tables.push((k, item)),
                toml_edit::Item::ArrayOfTables(_) => arrays_of_tables.push((k, item)),
                _ => scalars.push((k, item)),
            }
        }

        for (k, item) in scalars.into_iter().chain(tables).chain(arrays_of_tables) {
            table.insert(k, item);
        }
        Ok(())
    }

    /// Converts a `serde_json::Value` (with nulls already stripped) into a `toml_edit::Item`.
    fn json_to_toml_edit_item(val: &serde_json::Value) -> anyhow::Result<toml_edit::Item> {
        match val {
            serde_json::Value::Array(arr) => {
                if !arr.is_empty() && arr.iter().all(|v| v.is_object()) {
                    let mut aot = toml_edit::ArrayOfTables::new();
                    for elem in arr {
                        if let toml_edit::Item::Table(t) = Self::json_to_toml_edit_item(elem)? {
                            aot.push(t);
                        }
                    }
                    Ok(toml_edit::Item::ArrayOfTables(aot))
                } else {
                    let mut out = toml_edit::Array::new();
                    for elem in arr {
                        if let Some(v) = Self::json_to_toml_edit_value(elem)? {
                            out.push(v);
                        }
                    }
                    Ok(toml_edit::Item::Value(toml_edit::Value::Array(out)))
                }
            }
            serde_json::Value::Object(map) => {
                let mut table = toml_edit::Table::new();
                Self::insert_json_object_ordered(&mut table, map)?;
                Ok(toml_edit::Item::Table(table))
            }
            other => {
                let v = Self::json_to_toml_edit_value(other)?
                    .ok_or_else(|| anyhow::anyhow!("Cannot convert null JSON value to TOML"))?;
                Ok(toml_edit::Item::Value(v))
            }
        }
    }

    /// Maximum configuration file size accepted by `convert_yaml_file_to_toml` (10 MiB).
    const MAX_CONFIG_FILE_BYTES: u64 = 10 * 1024 * 1024;

    /// Parses and normalizes a `HamConfig` from a configuration string in the given format.
    fn parse_and_normalize_config(
        content: &str,
        format: config::FileFormat,
        label: &str,
    ) -> anyhow::Result<Self> {
        let builder = config::Config::builder()
            .add_source(config::File::from_str(content, format))
            .build()
            .map_err(|e| anyhow::anyhow!("Failed to read {label}: {e}"))?;
        let mut cfg = builder
            .try_deserialize::<Self>()
            .map_err(|e| anyhow::anyhow!("Failed to validate {label}: {e}"))?;
        cfg.normalize();
        Ok(cfg)
    }

    fn json_value_into_toml_string(mut val: serde_json::Value) -> anyhow::Result<String> {
        Self::strip_json_nulls(&mut val);
        let map = val
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("Configuration root must be an object/mapping"))?;
        let mut doc = toml_edit::DocumentMut::new();
        Self::insert_json_object_ordered(doc.as_table_mut(), map)?;
        Ok(doc.to_string())
    }

    /// Renders a JSON object value as a formatted TOML string, stripping `null` fields
    /// and ordering scalars/simple arrays before tables and arrays of tables.
    pub fn json_value_to_toml_string(val: &serde_json::Value) -> anyhow::Result<String> {
        Self::json_value_into_toml_string(val.clone())
    }

    /// Validates a YAML configuration string against `HamConfig`, converts the user-specified
    /// structure to TOML (stripping `null` fields without dumping defaults), and verifies that
    /// the generated TOML parses back to an identical normalized `HamConfig`.
    pub fn convert_yaml_str_to_toml(yaml_str: &str) -> anyhow::Result<String> {
        if yaml_str.trim().is_empty() {
            anyhow::bail!("Configuration input is empty");
        }

        let raw_json: serde_json::Value = yaml_serde::from_str(yaml_str)
            .map_err(|e| anyhow::anyhow!("Failed to parse YAML: {e}"))?;
        if raw_json.is_null() {
            anyhow::bail!("Configuration input is empty or contains only comments");
        }

        let orig_cfg = Self::parse_and_normalize_config(
            yaml_str,
            config::FileFormat::Yaml,
            "YAML configuration",
        )?;

        let toml_str = Self::json_value_into_toml_string(raw_json)?;

        let roundtrip_cfg = Self::parse_and_normalize_config(
            &toml_str,
            config::FileFormat::Toml,
            "generated TOML",
        )?;

        let orig_val = serde_json::to_value(&orig_cfg)?;
        let rt_val = serde_json::to_value(&roundtrip_cfg)?;
        if orig_val != rt_val {
            anyhow::bail!(
                "Converted TOML does not round-trip to an identical HamConfig (check null or type semantics)"
            );
        }

        Ok(toml_str)
    }

    /// Reads a YAML configuration file (bounded to 10 MiB, regular files only) and converts it
    /// to a validated TOML string.
    pub fn convert_yaml_file_to_toml(input_path: &Path) -> anyhow::Result<String> {
        use std::io::Read;

        if input_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
        {
            anyhow::bail!(
                "Input file '{}' is already a TOML file",
                input_path.display()
            );
        }

        let file = std::fs::File::open(input_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                anyhow::anyhow!("Configuration file not found: {}", input_path.display())
            } else {
                anyhow::anyhow!("Failed to open '{}': {e}", input_path.display())
            }
        })?;

        let meta = file.metadata()?;
        if !meta.is_file() {
            anyhow::bail!(
                "Configuration path is not a regular file: {}",
                input_path.display()
            );
        }

        let mut buf = Vec::new();
        file.take(Self::MAX_CONFIG_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| anyhow::anyhow!("Failed to read '{}': {e}", input_path.display()))?;
        if buf.len() as u64 > Self::MAX_CONFIG_FILE_BYTES {
            anyhow::bail!(
                "Configuration file '{}' exceeds maximum supported size ({} bytes)",
                input_path.display(),
                Self::MAX_CONFIG_FILE_BYTES
            );
        }

        let content = String::from_utf8(buf).map_err(|e| {
            anyhow::anyhow!(
                "Configuration file '{}' is not valid UTF-8: {e}",
                input_path.display()
            )
        })?;
        Self::convert_yaml_str_to_toml(&content)
    }

    fn json_to_toml_edit_value(
        val: &serde_json::Value,
    ) -> anyhow::Result<Option<toml_edit::Value>> {
        match val {
            serde_json::Value::Null => Ok(None),
            serde_json::Value::Bool(b) => Ok(Some(toml_edit::Value::from(*b))),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(Some(toml_edit::Value::from(i)))
                } else if let Some(u) = n.as_u64() {
                    let i = i64::try_from(u)
                        .map_err(|_| anyhow::anyhow!("TOML integer overflow: {u}"))?;
                    Ok(Some(toml_edit::Value::from(i)))
                } else if let Some(f) = n.as_f64() {
                    Ok(Some(toml_edit::Value::from(f)))
                } else {
                    Err(anyhow::anyhow!("Unsupported JSON number: {n}"))
                }
            }
            serde_json::Value::String(s) => Ok(Some(toml_edit::Value::from(s.as_str()))),
            serde_json::Value::Array(arr) => {
                let mut out = toml_edit::Array::new();
                for elem in arr {
                    if let Some(v) = Self::json_to_toml_edit_value(elem)? {
                        out.push(v);
                    }
                }
                Ok(Some(toml_edit::Value::Array(out)))
            }
            serde_json::Value::Object(map) => {
                let mut inline = toml_edit::InlineTable::new();
                for (k, v) in map {
                    if let Some(tv) = Self::json_to_toml_edit_value(v)? {
                        inline.insert(k, tv);
                    }
                }
                Ok(Some(toml_edit::Value::InlineTable(inline)))
            }
        }
    }

    /// Patches a single top-level TOML section in-place using `toml_edit`, preserving all other
    /// sections, comments, whitespace, and key ordering.
    pub fn patch_toml_section_from_json(
        existing: &str,
        key: &str,
        json_val: &serde_json::Value,
    ) -> anyhow::Result<String> {
        let mut doc: toml_edit::DocumentMut = if existing.trim().is_empty() {
            toml_edit::DocumentMut::new()
        } else {
            existing.parse::<toml_edit::DocumentMut>()?
        };
        let mut cleaned = json_val.clone();
        Self::strip_json_nulls(&mut cleaned);
        let item = Self::json_to_toml_edit_item(&cleaned)?;
        doc[key] = item;
        Ok(doc.to_string())
    }

    /// Atomically mutates a `.toml` or legacy `.yaml` config file under `config_file_sync_lock`.
    fn mutate_config_atomic<F, G>(config_path: &Path, toml_fn: F, yaml_fn: G) -> anyhow::Result<()>
    where
        F: FnOnce(&mut toml_edit::DocumentMut) -> anyhow::Result<()>,
        G: FnOnce(&mut yaml_serde::Value) -> anyhow::Result<()>,
    {
        let _sync_guard = Self::config_file_sync_lock()
            .lock()
            .map_err(|_| anyhow::anyhow!("config sync lock poisoned"))?;
        let existing = std::fs::read_to_string(config_path)?;
        let is_toml = config_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));

        let serialized = if is_toml {
            let mut doc = existing.parse::<toml_edit::DocumentMut>()?;
            toml_fn(&mut doc)?;
            doc.to_string()
        } else {
            tracing::warn!(
                "Hot-writing legacy YAML config {}: comments and formatting are not preserved; migrate to config.toml for lossless persistence",
                config_path.display()
            );
            let mut doc: yaml_serde::Value = yaml_serde::from_str(&existing)?;
            yaml_fn(&mut doc)?;
            yaml_serde::to_string(&doc)?
        };

        Self::atomic_write_file_0600(config_path, &serialized)
    }

    /// Sets a boolean key in a `toml_edit::TableLike` while preserving existing decor/inline comments.
    fn set_toml_bool_preserve_decor(table: &mut dyn toml_edit::TableLike, key: &str, val: bool) {
        if let Some(existing_val) = table.get_mut(key).and_then(|item| item.as_value_mut()) {
            let decor = existing_val.decor().clone();
            *existing_val = toml_edit::Value::from(val);
            *existing_val.decor_mut() = decor;
        } else {
            table.insert(key, toml_edit::value(val));
        }
    }

    fn toml_value_semantically_eq(a: &toml_edit::Value, b: &toml_edit::Value) -> bool {
        match (a, b) {
            (toml_edit::Value::String(sa), toml_edit::Value::String(sb)) => {
                sa.value() == sb.value()
            }
            (toml_edit::Value::Integer(ia), toml_edit::Value::Integer(ib)) => {
                ia.value() == ib.value()
            }
            (toml_edit::Value::Float(fa), toml_edit::Value::Float(fb)) => fa.value() == fb.value(),
            (toml_edit::Value::Boolean(ba), toml_edit::Value::Boolean(bb)) => {
                ba.value() == bb.value()
            }
            (toml_edit::Value::Array(aa), toml_edit::Value::Array(ab)) => {
                aa.len() == ab.len()
                    && aa
                        .iter()
                        .zip(ab.iter())
                        .all(|(x, y)| Self::toml_value_semantically_eq(x, y))
            }
            (toml_edit::Value::InlineTable(ta), toml_edit::Value::InlineTable(tb)) => {
                ta.len() == tb.len()
                    && ta.iter().all(|(k, va)| {
                        tb.get(k)
                            .is_some_and(|vb| Self::toml_value_semantically_eq(va, vb))
                    })
            }
            _ => false,
        }
    }

    fn toml_table_identity(table: &toml_edit::Table, keys: &[&str]) -> Option<String> {
        for &k in keys {
            if let Some(item) = table.get(k) {
                if let Some(s) = item.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_ascii_lowercase());
                    }
                } else if let Some(i) = item.as_integer() {
                    return Some(i.to_string());
                }
            }
        }
        None
    }

    fn json_obj_identity(
        map: &serde_json::Map<String, serde_json::Value>,
        keys: &[&str],
    ) -> Option<String> {
        for &k in keys {
            if let Some(v) = map.get(k) {
                if let Some(s) = v.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_ascii_lowercase());
                    }
                } else if let Some(u) = v.as_u64() {
                    return Some(u.to_string());
                } else if let Some(i) = v.as_i64() {
                    return Some(i.to_string());
                }
            }
        }
        None
    }

    fn patch_toml_aot_from_json_array(
        existing_aot: &mut toml_edit::ArrayOfTables,
        arr: &[serde_json::Value],
        identity_keys: &[&str],
        default_true_keys: &[&str],
    ) -> anyhow::Result<()> {
        let mut old_tables: Vec<Option<toml_edit::Table>> =
            existing_aot.iter().cloned().map(Some).collect();
        let mut new_aot = toml_edit::ArrayOfTables::new();

        for elem in arr {
            let Some(obj) = elem.as_object() else {
                continue;
            };
            let target_id = Self::json_obj_identity(obj, identity_keys);
            let matched = target_id.as_deref().and_then(|tid| {
                old_tables.iter_mut().find_map(|slot| {
                    let matches = slot
                        .as_ref()
                        .and_then(|t| Self::toml_table_identity(t, identity_keys))
                        .is_some_and(|oid| oid == tid);
                    if matches { slot.take() } else { None }
                })
            });

            if let Some(mut old_table) = matched {
                Self::patch_toml_table_from_json_object(&mut old_table, obj, default_true_keys)?;
                new_aot.push(old_table);
            } else if let toml_edit::Item::Table(t) = Self::json_to_toml_edit_item(elem)? {
                new_aot.push(t);
            }
        }

        *existing_aot = new_aot;
        Ok(())
    }

    fn patch_toml_inline_table_from_json_object(
        inline: &mut toml_edit::InlineTable,
        map: &serde_json::Map<String, serde_json::Value>,
    ) -> anyhow::Result<()> {
        let existing_keys: Vec<String> = inline.iter().map(|(k, _)| k.to_string()).collect();
        for k in existing_keys {
            if !map.contains_key(&k) {
                inline.remove(&k);
            }
        }
        for (k, v) in map {
            if let Some(existing_val) = inline.get_mut(k) {
                if let (Some(sub_map), Some(sub_inline)) =
                    (v.as_object(), existing_val.as_inline_table_mut())
                {
                    Self::patch_toml_inline_table_from_json_object(sub_inline, sub_map)?;
                    continue;
                }
                if let Some(new_val) = Self::json_to_toml_edit_value(v)?
                    && !Self::toml_value_semantically_eq(existing_val, &new_val)
                {
                    let decor = existing_val.decor().clone();
                    *existing_val = new_val;
                    *existing_val.decor_mut() = decor;
                }
            } else if let Some(new_val) = Self::json_to_toml_edit_value(v)? {
                inline.insert(k, new_val);
            }
        }
        Ok(())
    }

    fn patch_toml_table_from_json_object(
        table: &mut toml_edit::Table,
        map: &serde_json::Map<String, serde_json::Value>,
        default_true_keys: &[&str],
    ) -> anyhow::Result<()> {
        const PEER_IDENTITY_KEYS: &[&str] = &[
            "mac",
            "callsign",
            "address",
            "node-id",
            "node_id",
            "engine-id",
            "engine_id",
        ];

        let existing_keys: Vec<String> = table.iter().map(|(k, _)| k.to_string()).collect();
        for k in existing_keys {
            if !map.contains_key(&k) {
                if default_true_keys.contains(&k.as_str()) {
                    Self::set_toml_bool_preserve_decor(table, &k, true);
                } else {
                    table.remove(&k);
                }
            }
        }

        let mut new_scalars = Vec::new();
        let mut new_tables = Vec::new();
        let mut new_aots = Vec::new();

        for (k, v) in map {
            if let Some(existing_item) = table.get_mut(k) {
                match v {
                    serde_json::Value::Object(sub_map) => {
                        if let Some(sub_table) = existing_item.as_table_mut() {
                            Self::patch_toml_table_from_json_object(sub_table, sub_map, &[])?;
                            continue;
                        }
                        if let Some(sub_inline) = existing_item.as_inline_table_mut() {
                            Self::patch_toml_inline_table_from_json_object(sub_inline, sub_map)?;
                            continue;
                        }
                    }
                    serde_json::Value::Array(arr)
                        if !arr.is_empty() && arr.iter().all(|e| e.is_object()) =>
                    {
                        if let Some(sub_aot) = existing_item.as_array_of_tables_mut() {
                            let child_default_true: &[&str] =
                                if k == "peers" { &["enabled"] } else { &[] };
                            Self::patch_toml_aot_from_json_array(
                                sub_aot,
                                arr,
                                PEER_IDENTITY_KEYS,
                                child_default_true,
                            )?;
                            continue;
                        }
                    }
                    _ => {
                        if let Some(existing_val) = existing_item.as_value_mut()
                            && let Some(new_val) = Self::json_to_toml_edit_value(v)?
                        {
                            if !Self::toml_value_semantically_eq(existing_val, &new_val) {
                                let decor = existing_val.decor().clone();
                                *existing_val = new_val;
                                *existing_val.decor_mut() = decor;
                            }
                            continue;
                        }
                    }
                }
                *existing_item = Self::json_to_toml_edit_item(v)?;
            } else {
                let item = Self::json_to_toml_edit_item(v)?;
                match item {
                    toml_edit::Item::Table(_) => new_tables.push((k, item)),
                    toml_edit::Item::ArrayOfTables(_) => new_aots.push((k, item)),
                    _ => new_scalars.push((k, item)),
                }
            }
        }

        for (k, item) in new_scalars.into_iter().chain(new_tables).chain(new_aots) {
            table.insert(k, item);
        }
        Ok(())
    }

    /// Patches only `enabled = <bool>` for `cla_name` in-place via `toml_edit` (or legacy YAML with `warn!`)
    /// and atomically writes the config file (`0600` `.tmp` + `fsync` + `rename`).
    pub fn patch_cla_enabled_atomic(
        config_path: &Path,
        cla_name: &str,
        enabled: bool,
    ) -> anyhow::Result<()> {
        Self::mutate_config_atomic(
            config_path,
            |doc| {
                let mut found = false;
                if let Some(clas_item) = doc.get_mut("clas") {
                    if let Some(aot) = clas_item.as_array_of_tables_mut() {
                        for table in aot.iter_mut() {
                            if table.get("name").and_then(|n| n.as_str()) == Some(cla_name) {
                                Self::set_toml_bool_preserve_decor(table, "enabled", enabled);
                                found = true;
                                break;
                            }
                        }
                    } else if let Some(arr) = clas_item.as_array_mut() {
                        for elem in arr.iter_mut() {
                            if let Some(inline) = elem.as_inline_table_mut()
                                && inline.get("name").and_then(|n| n.as_str()) == Some(cla_name)
                            {
                                Self::set_toml_bool_preserve_decor(inline, "enabled", enabled);
                                found = true;
                                break;
                            }
                        }
                    }
                }
                if !found {
                    anyhow::bail!("CLA '{cla_name}' not found in {}", config_path.display());
                }
                Ok(())
            },
            |doc| {
                let mut found = false;
                if let yaml_serde::Value::Mapping(ref mut map) = *doc
                    && let Some(yaml_serde::Value::Sequence(seq)) =
                        map.get_mut(yaml_serde::Value::String("clas".to_string()))
                {
                    for item in seq.iter_mut() {
                        if let yaml_serde::Value::Mapping(entry) = item
                            && entry
                                .get(yaml_serde::Value::String("name".to_string()))
                                .and_then(|v| v.as_str())
                                == Some(cla_name)
                        {
                            entry.insert(
                                yaml_serde::Value::String("enabled".to_string()),
                                yaml_serde::Value::Bool(enabled),
                            );
                            found = true;
                            break;
                        }
                    }
                }
                if !found {
                    anyhow::bail!("CLA '{cla_name}' not found in {}", config_path.display());
                }
                Ok(())
            },
        )
    }

    fn peer_fields_match<'a>(
        cla_type: &str,
        peer_id: &str,
        mut get_str: impl FnMut(&str) -> Option<&'a str>,
        mut get_int_str: impl FnMut(&str) -> Option<String>,
    ) -> bool {
        let norm_type = cla_type.trim().to_ascii_lowercase();
        let mut str_matches = |key: &str| {
            get_str(key)
                .map(str::trim)
                .is_some_and(|s| s.eq_ignore_ascii_case(peer_id))
        };
        if matches!(norm_type.as_str(), "cscl-bluetooth" | "bluetooth") {
            return str_matches("mac") || str_matches("node-id") || str_matches("node_id");
        }
        if str_matches("callsign")
            || str_matches("address")
            || str_matches("mac")
            || str_matches("node-id")
            || str_matches("node_id")
        {
            return true;
        }
        for key in ["engine-id", "engine_id"] {
            if str_matches(key) || get_int_str(key).is_some_and(|s| s == peer_id) {
                return true;
            }
        }
        false
    }

    fn toml_peer_matches(peer: &dyn toml_edit::TableLike, cla_type: &str, peer_id: &str) -> bool {
        Self::peer_fields_match(
            cla_type,
            peer_id,
            |key| peer.get(key).and_then(|v| v.as_str()),
            |key| {
                peer.get(key)
                    .and_then(|v| v.as_integer())
                    .map(|i| i.to_string())
            },
        )
    }

    fn yaml_peer_matches(pmap: &yaml_serde::Mapping, cla_type: &str, peer_id: &str) -> bool {
        Self::peer_fields_match(
            cla_type,
            peer_id,
            |key| {
                pmap.get(yaml_serde::Value::String(key.to_string()))
                    .and_then(|v| v.as_str())
            },
            |key| {
                pmap.get(yaml_serde::Value::String(key.to_string()))
                    .and_then(|v| {
                        v.as_u64()
                            .map(|u| u.to_string())
                            .or_else(|| v.as_i64().map(|i| i.to_string()))
                    })
            },
        )
    }

    fn patch_peer_in_toml_table(
        table: &mut dyn toml_edit::TableLike,
        cla_name: &str,
        peer_id: &str,
        enabled: bool,
    ) -> Option<bool> {
        if table.get("name").and_then(|n| n.as_str()) != Some(cla_name) {
            return None;
        }
        let cla_type = table
            .get("type")
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();
        if matches!(
            cla_type.trim().to_ascii_lowercase().as_str(),
            "tcpclv4" | "tcpcl"
        ) {
            let mut disabled: Vec<String> = table
                .get("disabled-peers")
                .or_else(|| table.get("disabled_peers"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if enabled {
                disabled.retain(|p| p != peer_id);
            } else if !disabled.iter().any(|p| p == peer_id) {
                disabled.push(peer_id.to_string());
            }
            if disabled.is_empty() {
                table.remove("disabled-peers");
                table.remove("disabled_peers");
            } else {
                let mut arr = toml_edit::Array::new();
                for d in &disabled {
                    arr.push(d.as_str());
                }
                table.remove("disabled_peers");
                table.insert("disabled-peers", toml_edit::value(arr));
            }
            return Some(true);
        }
        if let Some(peers_item) = table.get_mut("peers") {
            if let Some(peers_aot) = peers_item.as_array_of_tables_mut() {
                for p in peers_aot.iter_mut() {
                    if Self::toml_peer_matches(p, &cla_type, peer_id) {
                        Self::set_toml_bool_preserve_decor(p, "enabled", enabled);
                        return Some(true);
                    }
                }
            } else if let Some(peers_arr) = peers_item.as_array_mut() {
                for elem in peers_arr.iter_mut() {
                    if let Some(inline) = elem.as_inline_table_mut()
                        && Self::toml_peer_matches(inline, &cla_type, peer_id)
                    {
                        Self::set_toml_bool_preserve_decor(inline, "enabled", enabled);
                        return Some(true);
                    }
                }
            }
            return Some(false);
        }
        Some(false)
    }

    /// Patches a single peer's `enabled` state in-place for `cla_name` via `toml_edit` (or legacy YAML with `warn!`)
    /// and atomically writes the config file (`0600` `.tmp` + `fsync` + `rename`).
    pub fn patch_peer_enabled_atomic(
        config_path: &Path,
        cla_name: &str,
        peer_id: &str,
        enabled: bool,
    ) -> anyhow::Result<()> {
        Self::mutate_config_atomic(
            config_path,
            |doc| {
                let mut updated = false;
                if let Some(clas_item) = doc.get_mut("clas") {
                    if let Some(aot) = clas_item.as_array_of_tables_mut() {
                        for table in aot.iter_mut() {
                            if let Some(did_update) =
                                Self::patch_peer_in_toml_table(table, cla_name, peer_id, enabled)
                            {
                                updated = did_update;
                                break;
                            }
                        }
                    } else if let Some(arr) = clas_item.as_array_mut() {
                        for elem in arr.iter_mut() {
                            if let Some(inline) = elem.as_inline_table_mut()
                                && let Some(did_update) = Self::patch_peer_in_toml_table(
                                    inline, cla_name, peer_id, enabled,
                                )
                            {
                                updated = did_update;
                                break;
                            }
                        }
                    }
                }
                if !updated {
                    anyhow::bail!(
                        "Peer '{peer_id}' on CLA '{cla_name}' not found in {}",
                        config_path.display()
                    );
                }
                Ok(())
            },
            |doc| {
                let mut updated = false;
                if let yaml_serde::Value::Mapping(ref mut map) = *doc
                    && let Some(yaml_serde::Value::Sequence(seq)) =
                        map.get_mut(yaml_serde::Value::String("clas".to_string()))
                {
                    for item in seq.iter_mut() {
                        let yaml_serde::Value::Mapping(entry) = item else {
                            continue;
                        };
                        if entry
                            .get(yaml_serde::Value::String("name".to_string()))
                            .and_then(|v| v.as_str())
                            != Some(cla_name)
                        {
                            continue;
                        }
                        let cla_type = entry
                            .get(yaml_serde::Value::String("type".to_string()))
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if matches!(
                            cla_type.trim().to_ascii_lowercase().as_str(),
                            "tcpclv4" | "tcpcl"
                        ) {
                            let key = yaml_serde::Value::String("disabled-peers".to_string());
                            let mut disabled: Vec<String> = entry
                                .get(&key)
                                .and_then(|v| v.as_sequence())
                                .map(|s| {
                                    s.iter()
                                        .filter_map(|x| x.as_str().map(ToString::to_string))
                                        .collect()
                                })
                                .unwrap_or_default();
                            if enabled {
                                disabled.retain(|p| p != peer_id);
                            } else if !disabled.iter().any(|p| p == peer_id) {
                                disabled.push(peer_id.to_string());
                            }
                            if disabled.is_empty() {
                                entry.remove(&key);
                            } else {
                                entry.insert(
                                    key,
                                    yaml_serde::Value::Sequence(
                                        disabled
                                            .into_iter()
                                            .map(yaml_serde::Value::String)
                                            .collect(),
                                    ),
                                );
                            }
                            updated = true;
                            break;
                        } else if let Some(yaml_serde::Value::Sequence(peers_seq)) =
                            entry.get_mut(yaml_serde::Value::String("peers".to_string()))
                        {
                            for p in peers_seq.iter_mut() {
                                if let yaml_serde::Value::Mapping(pmap) = p
                                    && Self::yaml_peer_matches(pmap, &cla_type, peer_id)
                                {
                                    pmap.insert(
                                        yaml_serde::Value::String("enabled".to_string()),
                                        yaml_serde::Value::Bool(enabled),
                                    );
                                    updated = true;
                                    break;
                                }
                            }
                            break;
                        }
                    }
                }
                if !updated {
                    anyhow::bail!(
                        "Peer '{peer_id}' on CLA '{cla_name}' not found in {}",
                        config_path.display()
                    );
                }
                Ok(())
            },
        )
    }

    /// Atomically persists the `clas` section to the given TOML or YAML config file (`0600` `.tmp` + `rename`).
    ///
    /// For `.toml`, patches in-place via `toml_edit` to preserve comments and formatting.
    /// For `.yaml`, emits a `warn!` noting that legacy YAML hot-writes do not preserve comments.
    pub fn persist_clas_atomic(config_path: &Path, clas: &[cla::ClaConfig]) -> anyhow::Result<()> {
        let _sync_guard = Self::config_file_sync_lock()
            .lock()
            .map_err(|_| anyhow::anyhow!("config sync lock poisoned"))?;
        let existing = if config_path.exists() {
            std::fs::read_to_string(config_path)?
        } else {
            String::new()
        };

        let is_toml = config_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));

        let serialized = if is_toml {
            let mut clas_json = serde_json::to_value(clas)?;
            Self::strip_json_nulls(&mut clas_json);
            let mut doc: toml_edit::DocumentMut = if existing.trim().is_empty() {
                toml_edit::DocumentMut::new()
            } else {
                existing.parse::<toml_edit::DocumentMut>()?
            };
            if let Some(arr) = clas_json.as_array()
                && !arr.is_empty()
                && arr.iter().all(|v| v.is_object())
                && let Some(existing_aot) =
                    doc.get_mut("clas").and_then(|i| i.as_array_of_tables_mut())
            {
                Self::patch_toml_aot_from_json_array(
                    existing_aot,
                    arr,
                    &["name"],
                    &["enabled", "advertise", "monitor-beacons"],
                )?;
                doc.to_string()
            } else {
                let item = Self::json_to_toml_edit_item(&clas_json)?;
                doc["clas"] = item;
                doc.to_string()
            }
        } else {
            tracing::warn!(
                "Hot-writing legacy YAML config {}: comments and formatting are not preserved; migrate to config.toml for lossless persistence",
                config_path.display()
            );
            let mut doc: yaml_serde::Value = if existing.trim().is_empty() {
                yaml_serde::Value::Mapping(yaml_serde::Mapping::new())
            } else {
                yaml_serde::from_str(&existing)?
            };
            let clas_val = yaml_serde::to_value(clas)?;
            if let yaml_serde::Value::Mapping(ref mut map) = doc {
                map.insert(yaml_serde::Value::String("clas".to_string()), clas_val);
            }
            yaml_serde::to_string(&doc)?
        };

        Self::atomic_write_file_0600(config_path, &serialized)
    }

    fn find_default_config() -> Option<PathBuf> {
        let local_names = ["dtnpm.toml", "dtnpm.yaml", "config.toml", "config.yaml"];
        for name in local_names {
            let p = PathBuf::from(name);
            if p.exists() && !Self::is_empty_file(&p) {
                return Some(p);
            }
        }

        if let Some(base_dirs) = directories::BaseDirs::new() {
            let user_dir = base_dirs.config_dir().join("dtnpm");
            for name in ["config.toml", "config.yaml"] {
                let user_conf = user_dir.join(name);
                if user_conf.exists() && !Self::is_empty_file(&user_conf) {
                    return Some(user_conf);
                }
            }
        }

        for sys_path in ["/etc/dtnpm/config.toml", "/etc/dtnpm/config.yaml"] {
            let sys_conf = PathBuf::from(sys_path);
            if sys_conf.exists() && !Self::is_empty_file(&sys_conf) {
                return Some(sys_conf);
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_byte_size() {
        assert_eq!(parse_byte_size("1024").unwrap(), 1024);
        assert_eq!(parse_byte_size("1024B").unwrap(), 1024);
        assert_eq!(parse_byte_size("1KB").unwrap(), 1024);
        assert_eq!(parse_byte_size("1KiB").unwrap(), 1024);
        assert_eq!(parse_byte_size("300MB").unwrap(), 300 * 1024 * 1024);
        assert_eq!(parse_byte_size("300MiB").unwrap(), 300 * 1024 * 1024);
        assert_eq!(
            parse_byte_size("1.5GB").unwrap(),
            (1.5 * 1024.0 * 1024.0 * 1024.0) as u64
        );
        assert_eq!(parse_byte_size(" 500 MB ").unwrap(), 500 * 1024 * 1024);
        assert!(parse_byte_size("").is_err());
        assert!(parse_byte_size("invalid").is_err());
        assert!(parse_byte_size("100XYZ").is_err());
    }

    #[test]
    fn test_serde_application_quota_config() {
        // 1. With human-readable string "500MB"
        let yaml_str = r#"
application:
  quota:
    max-storage: "500MB"
"#;
        let cfg: HamConfig = yaml_serde::from_str(yaml_str).unwrap();
        assert_eq!(cfg.application.quota.max_storage, 500 * 1024 * 1024);

        // 2. With numeric value
        let yaml_num = r#"
application:
  quota:
    max-storage: 10485760
"#;
        let cfg_num: HamConfig = yaml_serde::from_str(yaml_num).unwrap();
        assert_eq!(cfg_num.application.quota.max_storage, 10485760);

        // 3. Omitted (default 300MB)
        let yaml_default = "node-id: 'dtn://test/'";
        let cfg_default: HamConfig = yaml_serde::from_str(yaml_default).unwrap();
        assert_eq!(
            cfg_default.application.quota.max_storage,
            DEFAULT_APP_MAX_STORAGE_BYTES
        );
    }

    #[test]
    fn test_cla_type_other_yaml_toml_and_config_crate() {
        let yaml = r#"
node-id: "dtn://f4klo/"
clas:
  - name: "ltp-radio"
    type: ltp
    engine-id: 42
    max-mtu: 220
  - name: "hqfbp-kiss"
    type: hqfbp
    bitrate: 1200
  - name: "tcp-main"
    type: tcpclv4
    require-tls: false
  - name: "vara-hf"
    type: mercury-arq
    my-callsign: "F4KLO"
"#;
        let cfg_yaml: HamConfig = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(cfg_yaml.clas.len(), 4);
        assert_eq!(cfg_yaml.clas[0].cla_type.type_name(), "ltp");
        assert_eq!(cfg_yaml.clas[1].cla_type.type_name(), "hqfbp");
        assert_eq!(cfg_yaml.clas[2].cla_type.type_name(), "tcpclv4");
        assert_eq!(cfg_yaml.clas[3].cla_type.type_name(), "mercury-arq");

        let config_parsed = config::Config::builder()
            .add_source(config::File::from_str(yaml, config::FileFormat::Yaml))
            .build()
            .unwrap()
            .try_deserialize::<HamConfig>()
            .unwrap();
        assert_eq!(config_parsed.clas.len(), 4);
        assert_eq!(config_parsed.clas[0].cla_type.type_name(), "ltp");
        assert_eq!(config_parsed.clas[1].cla_type.type_name(), "hqfbp");

        #[derive(serde::Deserialize)]
        #[serde(rename_all = "kebab-case")]
        struct DummyLtp {
            engine_id: u64,
            max_mtu: u64,
        }
        let parsed_ltp: DummyLtp = config_parsed.clas[0]
            .cla_type
            .parse_as("ltp")
            .unwrap()
            .unwrap();
        assert_eq!(parsed_ltp.engine_id, 42);
        assert_eq!(parsed_ltp.max_mtu, 220);

        let toml_str = r#"
node-id = "dtn://f4klo/"

[[clas]]
name = "hqfbp-toml"
type = "hqfbp"
bitrate = 2400
"#;
        let cfg_toml = config::Config::builder()
            .add_source(config::File::from_str(toml_str, config::FileFormat::Toml))
            .build()
            .unwrap()
            .try_deserialize::<HamConfig>()
            .unwrap();
        assert_eq!(cfg_toml.clas[0].cla_type.type_name(), "hqfbp");
    }

    #[test]
    fn test_expand_and_contract_tilde() {
        let p = Path::new("~/sub/dir");
        let expanded = expand_tilde(p);
        assert!(!expanded.to_string_lossy().starts_with("~/"));
        if let Some(base) = directories::BaseDirs::new() {
            let abs = base.home_dir().join("test.yaml");
            assert_eq!(contract_tilde(&abs), "~/test.yaml");
        }
    }

    #[test]
    fn test_iam_and_tls_toml_config_parsing() {
        let toml_str = r#"
callsign = "F4KLO"

[auth]
mode = "proxy"
admin_users = ["f4klo"]
admin_groups = ["dtn_admins", "admins"]
policy_path = "/etc/dtnpm/policy.rego"
session_ttl = "12h"

[auth.proxy]
header_user = "Remote-User"
header_groups = "Remote-Groups"
trusted_proxies = ["127.0.0.1/32", "10.0.0.0/8"]

[grpc]
enabled = true
address = "127.0.0.1:50051"

[grpc.auth]
enabled = true
socket_path = "/run/dtnpm/dtnpm.sock"
socket_group = "dtnpm"
socket_mode = "0660"

[[grpc.auth.tokens]]
name = "ltp-kiss-daemon"
token = "tok-123"
role = "Admin"

[tls]
enabled = true
cert_path = "/etc/dtnpm/cert.pem"
key_path = "/etc/dtnpm/key.pem"
"#;

        let cfg = config::Config::builder()
            .add_source(config::File::from_str(toml_str, config::FileFormat::Toml))
            .build()
            .unwrap()
            .try_deserialize::<HamConfig>()
            .unwrap();

        assert_eq!(cfg.auth.mode, AuthMode::Proxy);
        assert_eq!(cfg.auth.admin_users, vec!["f4klo"]);
        assert_eq!(cfg.auth.admin_groups, vec!["dtn_admins", "admins"]);
        assert_eq!(
            cfg.auth.policy_path.as_deref(),
            Some(Path::new("/etc/dtnpm/policy.rego"))
        );
        assert_eq!(parse_duration_secs(&cfg.auth.session_ttl), 12 * 3600);
        assert_eq!(cfg.auth.proxy.header_user, "Remote-User");
        assert_eq!(
            cfg.auth.proxy.trusted_proxies,
            vec!["127.0.0.1/32", "10.0.0.0/8"]
        );
        assert!(cfg.grpc.auth.enabled);
        assert_eq!(
            cfg.grpc.auth.socket_path.as_deref(),
            Some(Path::new("/run/dtnpm/dtnpm.sock"))
        );
        assert_eq!(cfg.grpc.auth.tokens.len(), 1);
        assert_eq!(cfg.grpc.auth.tokens[0].role, "Admin");
        assert!(cfg.tls.enabled);
    }

    #[test]
    fn test_cla_aliases_and_rego_routing_config_parsing() {
        let yaml = r#"
node-id: "dtn://f4jxq/"
rego-routing:
  policy-dir: "/etc/dtnpm/policies"
  record-treb: true
  supported-aliases: ["QO100"]
  trapped-aliases: ["WIDE3"]
  ansrvr:
    enabled: true
    default-ttl-secs: 3600
    max-groups: 64
clas:
  - name: "vhf-kiss"
    type: hqfbp
    aliases: ["vhf", "2m", "VHF"]
  - name: "tcp-main"
    type: tcpclv4
"#;
        let cfg: HamConfig = yaml_serde::from_str(yaml).unwrap();
        let rego = cfg.rego_routing.as_ref().unwrap();
        assert_eq!(rego.record_treb, Some(true));
        assert_eq!(rego.supported_aliases, vec!["QO100"]);
        assert_eq!(rego.trapped_aliases, vec!["WIDE3"]);
        assert!(rego.ansrvr.enabled);
        assert_eq!(rego.ansrvr.service_name, "ansrvr");
        assert_eq!(rego.ansrvr.default_ttl_secs, 3600);
        assert_eq!(rego.ansrvr.max_groups, 64);
        assert_eq!(cfg.clas[0].effective_aliases(), vec!["2M", "HQFBP", "VHF"]);
        assert_eq!(cfg.clas[1].effective_aliases(), vec!["TCPCL"]);
    }

    #[test]
    fn test_multiple_file_clas_config_and_aliases() {
        let yaml = r#"
node-id: "dtn://f4jxq/"
clas:
  - name: "usb-club"
    type: file-cla
    aliases: ["usb"]
    outbox: "/tmp/usb/outbox"
    peers:
      "dtn://f4usb/": "/tmp/usb/inbox"
  - name: "ext-bridge"
    type: file
    aliases: ["ext"]
    outbox: "/tmp/ext/outbox"
    peers:
      "dtn://f4ext/": "/tmp/ext/inbox"
"#;
        let cfg_yaml: HamConfig = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(cfg_yaml.clas.len(), 2);
        assert_eq!(cfg_yaml.clas[0].cla_type.type_name(), "file-cla");
        assert_eq!(cfg_yaml.clas[1].cla_type.type_name(), "file");
        assert_eq!(cfg_yaml.clas[0].effective_aliases(), vec!["FILE", "USB"]);
        assert_eq!(cfg_yaml.clas[1].effective_aliases(), vec!["EXT", "FILE"]);

        let toml_str = r#"
node-id = "dtn://f4jxq/"

[[clas]]
name = "usb-club"
type = "file-cla"
aliases = ["usb"]
outbox = "/tmp/usb/outbox"

[clas.peers]
"dtn://f4usb/" = "/tmp/usb/inbox"

[[clas]]
name = "ext-bridge"
type = "file"
aliases = ["ext"]
outbox = "/tmp/ext/outbox"

[clas.peers]
"dtn://f4ext/" = "/tmp/ext/inbox"
"ipn:42.0" = "/tmp/ipn42/inbox"
"#;
        let cfg_toml: HamConfig = toml::from_str(toml_str).unwrap();
        assert_eq!(cfg_toml.clas.len(), 2);
        assert_eq!(cfg_toml.clas[0].effective_aliases(), vec!["FILE", "USB"]);
        assert_eq!(cfg_toml.clas[1].effective_aliases(), vec!["EXT", "FILE"]);

        let cfg_toml_builder: HamConfig = config::Config::builder()
            .add_source(config::File::from_str(toml_str, config::FileFormat::Toml))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(cfg_toml_builder.clas.len(), 2);
        assert_eq!(
            cfg_toml_builder.clas[0].effective_aliases(),
            vec!["FILE", "USB"]
        );
        assert_eq!(
            cfg_toml_builder.clas[1].effective_aliases(),
            vec!["EXT", "FILE"]
        );

        for cla_type in [
            "tcpclv4",
            "ltp",
            "hqfbp",
            "mercury-arq",
            "file-cla",
            "aprs-kiss",
            "aprs",
            "cscl-bluetooth",
            "bluetooth",
        ] {
            let alias = cla::auto_cla_transport_alias(cla_type).unwrap();
            assert!(
                cla::BUILTIN_CLA_TRANSPORT_ALIASES.contains(&alias),
                "alias '{alias}' for '{cla_type}' missing from BUILTIN_CLA_TRANSPORT_ALIASES"
            );
        }
        assert_eq!(cla::auto_cla_transport_alias("aprs-kiss"), Some("APRS"));
        assert_eq!(cla::auto_cla_transport_alias("aprs"), Some("APRS"));
        assert_eq!(
            cla::auto_cla_transport_alias("cscl-bluetooth"),
            Some("BLUETOOTH")
        );
        assert_eq!(
            cla::auto_cla_transport_alias("bluetooth"),
            Some("BLUETOOTH")
        );
    }

    #[test]
    fn test_cla_type_case_insensitive_deserialization_and_parse_as() {
        let yaml = r#"
node-id: "dtn://f4case/"
clas:
  - name: "tcp-upper"
    type: TCPCLV4
    require-tls: false
  - name: "mercury-upper"
    type: MERCURY-ARQ
    my-callsign: "F4CASE"
  - name: "ltp-upper"
    type: LTP
    engine-id: 7
  - name: "file-upper"
    type: FILE-CLA
    outbox: "/tmp/upper/outbox"
"#;
        let cfg: HamConfig = yaml_serde::from_str(yaml).unwrap();
        assert_eq!(cfg.clas.len(), 4);
        assert!(matches!(cfg.clas[0].cla_type, cla::ClaType::TcpClv4(_)));
        assert!(matches!(cfg.clas[1].cla_type, cla::ClaType::MercuryArq(_)));
        assert_eq!(cfg.clas[0].effective_aliases(), vec!["TCPCL"]);
        assert_eq!(cfg.clas[1].effective_aliases(), vec!["MERCURY"]);
        assert_eq!(cfg.clas[2].effective_aliases(), vec!["LTP"]);
        assert_eq!(cfg.clas[3].effective_aliases(), vec!["FILE"]);

        #[derive(serde::Deserialize)]
        #[serde(rename_all = "kebab-case")]
        struct DummyLtp {
            engine_id: u64,
        }
        let parsed: DummyLtp = cfg.clas[2].cla_type.parse_as("ltp").unwrap().unwrap();
        assert_eq!(parsed.engine_id, 7);
    }

    #[test]
    fn test_toml_edit_preserves_comments_and_formatting() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = r#"# Station main configuration
callsign = "STATA" # Operator callsign

[storage]
# Keep SQLite in fast SSD
path = "/var/lib/dtnpm"

[[clas]]
# VHF APRS link
name = "vhf-1"
type = "hqfbp"
enabled = true

[[clas]]
# HF Mercury link
name = "hf-1"
type = "mercury-arq"
enabled = true

[[clas.peers]]
# Keep peer disabled across CLA maintenance
callsign = "STATB"
enabled = false
"#;
        std::fs::write(&path, original).unwrap();

        HamConfig::patch_cla_enabled_atomic(&path, "hf-1", false).unwrap();
        let after_disable = std::fs::read_to_string(&path).unwrap();
        assert!(after_disable.contains("# Station main configuration"));
        assert!(after_disable.contains("# Operator callsign"));
        assert!(after_disable.contains("# Keep SQLite in fast SSD"));
        assert!(after_disable.contains("# VHF APRS link"));
        assert!(after_disable.contains("# HF Mercury link"));
        assert!(after_disable.contains("# Keep peer disabled across CLA maintenance"));

        let parsed = HamConfig::load(Some(&path)).unwrap();
        let hf = parsed.clas.iter().find(|c| c.name == "hf-1").unwrap();
        assert!(!hf.enabled);
        if let cla::ClaType::MercuryArq(m) = &hf.cla_type {
            assert!(!m.peers[0].enabled);
        } else {
            panic!("expected mercury-arq");
        }

        // Also verify persist_clas_atomic preserves non-clas comments and sections.
        let mut clas = parsed.clas.clone();
        clas[0].enabled = false;
        HamConfig::persist_clas_atomic(&path, &clas).unwrap();
        let after_persist = std::fs::read_to_string(&path).unwrap();
        assert!(after_persist.contains("# Station main configuration"));
        assert!(after_persist.contains("# Operator callsign"));
        assert!(after_persist.contains("# Keep SQLite in fast SSD"));
    }

    #[test]
    fn test_patch_peer_enabled_atomic_tcpclv4_roundtrips_kebab_case() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = r#"# TCPCL peer disable test
callsign = "STATA"

[[clas]]
name = "tcp-1"
type = "tcpclv4"
enabled = true
peers = ["10.0.0.2:4556"]
"#;
        std::fs::write(&path, original).unwrap();
        HamConfig::patch_peer_enabled_atomic(&path, "tcp-1", "10.0.0.2:4556", false).unwrap();
        let reloaded = HamConfig::load(Some(&path)).unwrap();
        if let cla::ClaType::TcpClv4(t) = &reloaded.clas[0].cla_type {
            assert_eq!(t.disabled_peers, vec!["10.0.0.2:4556".to_string()]);
        } else {
            panic!("expected tcpclv4");
        }
        HamConfig::patch_peer_enabled_atomic(&path, "tcp-1", "10.0.0.2:4556", true).unwrap();
        let reloaded2 = HamConfig::load(Some(&path)).unwrap();
        if let cla::ClaType::TcpClv4(t) = &reloaded2.clas[0].cla_type {
            assert!(t.disabled_peers.is_empty());
        } else {
            panic!("expected tcpclv4");
        }
    }

    #[test]
    fn test_patch_peer_enabled_atomic_inline_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = r#"callsign = "STATA"
clas = [{ name = "hf-1", type = "mercury-arq", enabled = true, peers = [{ callsign = "STATB", enabled = true }] }]
"#;
        std::fs::write(&path, original).unwrap();
        HamConfig::patch_peer_enabled_atomic(&path, "hf-1", "STATB", false).unwrap();
        let reloaded = HamConfig::load(Some(&path)).unwrap();
        if let cla::ClaType::MercuryArq(m) = &reloaded.clas[0].cla_type {
            assert!(!m.peers[0].enabled);
        } else {
            panic!("expected mercury-arq");
        }
    }

    #[test]
    fn test_fail_closed_grpc_and_auth_defaults() {
        let def = HamConfig::default();
        assert_eq!(def.grpc.address, SocketAddr::from(([127, 0, 0, 1], 50051)));
        assert!(def.grpc.auth.enabled);
        assert!(!def.grpc.auth.allow_unauthenticated_non_loopback);
        assert_eq!(def.auth.mode, AuthMode::None);
        assert!(!def.auth.mode_explicit);
        assert!(!def.auth.allow_unauthenticated_non_loopback);

        // Minimal TOML omitting [grpc], [grpc.auth], and [auth]
        let minimal_toml = r#"callsign = "F4DEF""#;
        let cfg_toml: HamConfig = config::Config::builder()
            .add_source(config::File::from_str(
                minimal_toml,
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(
            cfg_toml.grpc.address,
            SocketAddr::from(([127, 0, 0, 1], 50051))
        );
        assert!(cfg_toml.grpc.auth.enabled);
        assert!(!cfg_toml.grpc.auth.allow_unauthenticated_non_loopback);
        assert_eq!(cfg_toml.auth.mode, AuthMode::None);
        assert!(!cfg_toml.auth.mode_explicit);
        assert!(!cfg_toml.auth.allow_unauthenticated_non_loopback);

        // Partial [grpc.auth] setting only socket-path must keep enabled = true
        let partial_grpc_toml = r#"
[grpc.auth]
socket-path = "/run/dtnpm/dtnpm.sock"
"#;
        let cfg_partial: HamConfig = toml::from_str(partial_grpc_toml).unwrap();
        assert!(cfg_partial.grpc.auth.enabled);
        assert_eq!(
            cfg_partial.grpc.auth.socket_path.as_deref(),
            Some(Path::new("/run/dtnpm/dtnpm.sock"))
        );

        // Explicit opt-outs (kebab-case and snake_case)
        let opt_out_toml = r#"
[auth]
mode = "none"
allow-unauthenticated-non-loopback = true

[grpc]
address = "0.0.0.0:50051"

[grpc.auth]
enabled = false
allow_unauthenticated_non_loopback = true
"#;
        let cfg_opt_out: HamConfig = config::Config::builder()
            .add_source(config::File::from_str(
                opt_out_toml,
                config::FileFormat::Toml,
            ))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(cfg_opt_out.auth.mode, AuthMode::None);
        assert!(cfg_opt_out.auth.mode_explicit);
        assert!(cfg_opt_out.auth.allow_unauthenticated_non_loopback);
        assert!(!cfg_opt_out.grpc.auth.enabled);
        assert!(cfg_opt_out.grpc.auth.allow_unauthenticated_non_loopback);

        // Snake-case alias on [auth] via YAML
        let opt_out_yaml = r#"
auth:
  allow_unauthenticated_non_loopback: true
grpc:
  auth:
    enabled: false
    allow-unauthenticated-non-loopback: true
"#;
        let cfg_yaml: HamConfig = yaml_serde::from_str(opt_out_yaml).unwrap();
        assert_eq!(cfg_yaml.auth.mode, AuthMode::None);
        assert!(!cfg_yaml.auth.mode_explicit);
        assert!(cfg_yaml.auth.allow_unauthenticated_non_loopback);
        assert!(!cfg_yaml.grpc.auth.enabled);
        assert!(cfg_yaml.grpc.auth.allow_unauthenticated_non_loopback);
    }

    #[test]
    fn test_apply_remote_webui_default() {
        // 1. Unconfigured [auth] -> upgrades to AuthMode::Local
        let mut unconfigured: HamConfig = toml::from_str(r#"callsign = "F4REM""#).unwrap();
        assert!(!unconfigured.auth.mode_explicit);
        assert!(unconfigured.auth.apply_remote_webui_default());
        assert_eq!(unconfigured.auth.mode, AuthMode::Local);

        // 2. [auth] present without mode -> still upgrades to AuthMode::Local
        let mut partial_auth: HamConfig = toml::from_str(
            r#"
[auth]
session-ttl = "12h"
"#,
        )
        .unwrap();
        assert!(!partial_auth.auth.mode_explicit);
        assert!(partial_auth.auth.apply_remote_webui_default());
        assert_eq!(partial_auth.auth.mode, AuthMode::Local);
        assert_eq!(partial_auth.auth.session_ttl, "12h");

        // 3. Explicit [auth] mode = "none" -> preserved
        let mut explicit_none: HamConfig = toml::from_str(
            r#"
[auth]
mode = "none"
"#,
        )
        .unwrap();
        assert!(explicit_none.auth.mode_explicit);
        assert!(!explicit_none.auth.apply_remote_webui_default());
        assert_eq!(explicit_none.auth.mode, AuthMode::None);

        // 4. Explicit [auth] mode = "proxy" -> preserved
        let mut explicit_proxy: HamConfig = toml::from_str(
            r#"
[auth]
mode = "proxy"
"#,
        )
        .unwrap();
        assert!(explicit_proxy.auth.mode_explicit);
        assert!(!explicit_proxy.auth.apply_remote_webui_default());
        assert_eq!(explicit_proxy.auth.mode, AuthMode::Proxy);
    }

    #[test]
    fn test_json_value_to_toml_string_orders_scalars_before_tables_and_strips_nulls() {
        let input = serde_json::json!({
            "storage": {
                "in_memory": false,
                "sqlite_path": null
            },
            "callsign": "F4JXQ",
            "clas": [
                {
                    "name": "tcp1",
                    "type": "tcpclv4",
                    "optional_null": null
                }
            ],
            "node_id": "dtn://f4jxq/",
            "empty_null": null
        });

        let toml_out = HamConfig::json_value_to_toml_string(&input).unwrap();
        let parsed: toml::Value = toml::from_str(&toml_out).expect("valid TOML output");
        assert_eq!(parsed["callsign"].as_str(), Some("F4JXQ"));
        assert_eq!(parsed["node_id"].as_str(), Some("dtn://f4jxq/"));
        assert!(parsed.get("empty_null").is_none());
        assert!(parsed["storage"].get("sqlite_path").is_none());
        assert!(parsed["clas"][0].get("optional_null").is_none());

        // Scalars must appear before [storage] table
        let callsign_pos = toml_out.find("callsign =").unwrap();
        let storage_pos = toml_out.find("[storage]").unwrap();
        let clas_pos = toml_out.find("[[clas]]").unwrap();
        assert!(callsign_pos < storage_pos);
        assert!(storage_pos < clas_pos);
    }

    #[test]
    fn test_convert_yaml_str_to_toml_preserves_user_keys_and_roundtrips() {
        let yaml = r#"
callsign: "F4JXQ"
node-id: "dtn://f4jxq/"
storage:
  data-dir: "/tmp/dtnpm-test"
  in-memory: false
  sqlite-path: null
clas:
  - name: "tcp-hamnet"
    type: "tcpclv4"
    address: "0.0.0.0:4556"
    peers:
      - "192.168.1.50:4556"
routes:
  - pattern: "dtn://va3nb/*"
    cla: "tcp-hamnet"
    next-hop: null
"#;
        let toml_out = HamConfig::convert_yaml_str_to_toml(yaml).unwrap();
        assert!(toml_out.contains("callsign = \"F4JXQ\""));
        assert!(!toml_out.contains("sqlite-path"));
        assert!(!toml_out.contains("next-hop"));
        // Default fields not specified in YAML must not be dumped
        assert!(!toml_out.contains("admin-endpoints"));

        let parsed: HamConfig = config::Config::builder()
            .add_source(config::File::from_str(&toml_out, config::FileFormat::Toml))
            .build()
            .unwrap()
            .try_deserialize()
            .unwrap();
        assert_eq!(parsed.callsign.as_deref(), Some("F4JXQ"));
        assert_eq!(parsed.clas.len(), 1);
        assert_eq!(parsed.routes.len(), 1);
    }

    #[test]
    fn test_convert_yaml_str_to_toml_rejects_invalid_schema_and_empty_input() {
        assert!(HamConfig::convert_yaml_str_to_toml("").is_err());
        assert!(HamConfig::convert_yaml_str_to_toml("   \n  ").is_err());
        // Invalid type for storage.in-memory
        let bad_yaml = "storage:\n  in-memory: \"not-a-bool\"\n";
        assert!(HamConfig::convert_yaml_str_to_toml(bad_yaml).is_err());
    }

    #[test]
    fn test_convert_yaml_file_to_toml_rejects_toml_extension() {
        let dir = tempfile::tempdir().unwrap();
        let toml_path = dir.path().join("station.toml");
        std::fs::write(&toml_path, "callsign = \"F4TEST\"\n").unwrap();
        let err = HamConfig::convert_yaml_file_to_toml(&toml_path).unwrap_err();
        assert!(err.to_string().contains("already a TOML file"));
    }

    #[test]
    fn test_convert_yaml_file_to_toml_edge_cases() {
        let dir = tempfile::tempdir().unwrap();

        // Missing file
        let missing = dir.path().join("missing.yaml");
        let err_missing = HamConfig::convert_yaml_file_to_toml(&missing).unwrap_err();
        assert!(err_missing.to_string().contains("not found"));

        // Directory path
        let err_dir = HamConfig::convert_yaml_file_to_toml(dir.path()).unwrap_err();
        assert!(err_dir.to_string().contains("not a regular file"));

        // Comment-only YAML
        let comment_only = dir.path().join("comments.yaml");
        std::fs::write(&comment_only, "# just a comment\n# another comment\n").unwrap();
        let err_comments = HamConfig::convert_yaml_file_to_toml(&comment_only).unwrap_err();
        assert!(err_comments.to_string().contains("only comments"));

        // Oversized file (> 10 MiB)
        let oversized = dir.path().join("huge.yaml");
        {
            let f = std::fs::File::create(&oversized).unwrap();
            f.set_len(10 * 1024 * 1024 + 1024).unwrap();
        }
        let err_size = HamConfig::convert_yaml_file_to_toml(&oversized).unwrap_err();
        assert!(
            err_size
                .to_string()
                .contains("exceeds maximum supported size")
        );
    }

    #[test]
    fn test_cla_control_probe_addr_aprs_kiss() {
        let aprs_default = cla::ClaConfig {
            name: "aprs-def".to_string(),
            enabled: true,
            advertise: true,
            cla_type: cla::ClaType::Other {
                cla_type: "aprs-kiss".to_string(),
                config: serde_json::json!({ "callsign": "F4JXQ-10" }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        assert_eq!(
            cla::cla_control_probe_addr(&aprs_default),
            Some("127.0.0.1:8001".parse().unwrap())
        );

        let aprs_custom = cla::ClaConfig {
            name: "aprs-cust".to_string(),
            enabled: true,
            advertise: true,
            cla_type: cla::ClaType::Other {
                cla_type: "aprs".to_string(),
                config: serde_json::json!({ "kiss-addr": "192.168.1.20:8002" }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        assert_eq!(
            cla::cla_control_probe_addr(&aprs_custom),
            Some("192.168.1.20:8002".parse().unwrap())
        );

        let aprs_localhost = cla::ClaConfig {
            name: "aprs-local".to_string(),
            enabled: true,
            advertise: true,
            cla_type: cla::ClaType::Other {
                cla_type: "aprs-kiss".to_string(),
                config: serde_json::json!({ "kiss-addr": "localhost:8001" }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        assert_eq!(
            cla::cla_control_probe_addr(&aprs_localhost),
            Some("127.0.0.1:8001".parse().unwrap())
        );

        let aprs_port_zero = cla::ClaConfig {
            name: "aprs-zero".to_string(),
            enabled: true,
            advertise: true,
            cla_type: cla::ClaType::Other {
                cla_type: "aprs-kiss".to_string(),
                config: serde_json::json!({ "kiss-addr": "127.0.0.1:0" }),
            },
            policy: None,
            schedule: None,
            max_retries: None,
            aliases: Vec::new(),
            modem_process: None,
            cat_control: None,
        };
        assert_eq!(cla::cla_control_probe_addr(&aprs_port_zero), None);
    }

    #[test]
    fn test_lossless_toml_edit_bluetooth_and_aprs_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = r#"# Station main configuration
callsign = "F4JXQ" # Operator callsign
node-id = "dtn://f4jxq/"

[storage]
# Keep storage in memory for tests
in-memory = true

[[clas]]
# Bluetooth RFCOMM link to handheld
name = "bt0"
type = "cscl-bluetooth"
enabled = true # Admin enable flag
adapter = "hci0" # USB dongle

[clas.cscl]
# Bluetooth CSCL framing parameters
local-mru = 16384
ack-rto = "15s"

[[clas.peers]]
# Primary Android phone
mac = "04:29:2e:cf:df:b4"
node-id = "dtn://phone/"
enabled = true # Phone outbound dial

[[clas]]
# 2m APRS Direwolf gateway
name = "aprs0"
type = "aprs-kiss"
enabled = true
aliases = ["2M", "VHF"]
callsign = "F4JXQ-10"
kiss-addr = "127.0.0.1:8001" # Local Direwolf
kiss-port = 0
local-callsigns = ["F4JXQ", "F4JXQ-7"]
local-target-eid = "dtn://f4jxq/chat"
senml-target-eid = "dtn://f4jxq/senml"
tx-path = ["WIDE1-1", "WIDE2-1"]
explicit-destinations = ["F4ABC-7", "dtn://k2stat/**"]
"#;
        std::fs::write(&path, original).unwrap();

        // 1. Patch Bluetooth peer enabled state via MAC (case-insensitive) preserving all comments.
        HamConfig::patch_peer_enabled_atomic(&path, "bt0", "04:29:2E:CF:DF:B4", false).unwrap();
        let after_peer_disable = std::fs::read_to_string(&path).unwrap();
        for expected_comment in [
            "# Station main configuration",
            "# Operator callsign",
            "# Keep storage in memory for tests",
            "# Bluetooth RFCOMM link to handheld",
            "# Admin enable flag",
            "# USB dongle",
            "# Bluetooth CSCL framing parameters",
            "# Primary Android phone",
            "# Phone outbound dial",
            "# 2m APRS Direwolf gateway",
            "# Local Direwolf",
        ] {
            assert!(
                after_peer_disable.contains(expected_comment),
                "missing comment '{expected_comment}' after peer disable:\n{after_peer_disable}"
            );
        }
        let reloaded = HamConfig::load(Some(&path)).unwrap();
        assert_eq!(reloaded.clas.len(), 2);
        if let cla::ClaType::Other { config, .. } = &reloaded.clas[0].cla_type {
            assert_eq!(config["peers"][0]["enabled"], serde_json::json!(false));
            assert_eq!(config["cscl"]["local-mru"], serde_json::json!(16384));
        } else {
            panic!("expected Other for bt0");
        }

        // 2. Re-enable peer and update both CLAs via persist_clas_atomic (adding a new scalar on bt0
        //    and modifying aprs0 fields) — must preserve comments and valid TOML ordering!
        HamConfig::patch_peer_enabled_atomic(&path, "bt0", "04:29:2E:CF:DF:B4", true).unwrap();
        let mut clas = HamConfig::load(Some(&path)).unwrap().clas;
        if let cla::ClaType::Other { config, .. } = &mut clas[0].cla_type {
            let obj = config.as_object_mut().unwrap();
            obj.insert("max-sessions".to_string(), serde_json::json!(8));
            obj["cscl"]["local-mru"] = serde_json::json!(8192);
            obj["peers"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::json!({
                    "mac": "AA:BB:CC:DD:EE:FF",
                    "node-id": "dtn://tablet/",
                    "enabled": false
                }));
        }
        if let cla::ClaType::Other { config, .. } = &mut clas[1].cla_type {
            let obj = config.as_object_mut().unwrap();
            obj["tx-path"] = serde_json::json!(["WIDE1-1"]);
            obj["local-callsigns"] = serde_json::json!(["F4JXQ", "F4JXQ-9"]);
            obj["explicit-destinations"] =
                serde_json::json!(["F4ABC-7", "F4XYZ-1", "dtn://k2stat/**"]);
            obj["senml-target-eid"] = serde_json::json!("dtn://f4jxq/telemetry");
        }

        HamConfig::persist_clas_atomic(&path, &clas).unwrap();
        let after_persist = std::fs::read_to_string(&path).unwrap();
        for expected_comment in [
            "# Station main configuration",
            "# Operator callsign",
            "# Keep storage in memory for tests",
            "# Bluetooth RFCOMM link to handheld",
            "# Admin enable flag",
            "# USB dongle",
            "# Bluetooth CSCL framing parameters",
            "# Primary Android phone",
            "# 2m APRS Direwolf gateway",
            "# Local Direwolf",
        ] {
            assert!(
                after_persist.contains(expected_comment),
                "missing comment '{expected_comment}' after persist_clas_atomic:\n{after_persist}"
            );
        }

        let final_cfg = HamConfig::load(Some(&path)).expect("persisted TOML must round-trip");
        assert_eq!(final_cfg.clas.len(), 2);
        assert_eq!(final_cfg.clas[0].effective_aliases(), vec!["BLUETOOTH"]);
        assert_eq!(
            final_cfg.clas[1].effective_aliases(),
            vec!["2M", "APRS", "VHF"]
        );
        if let cla::ClaType::Other { config, .. } = &final_cfg.clas[0].cla_type {
            assert_eq!(config["max-sessions"], serde_json::json!(8));
            assert_eq!(config["cscl"]["local-mru"], serde_json::json!(8192));
            assert_eq!(config["cscl"]["ack-rto"], serde_json::json!("15s"));
            assert_eq!(config["peers"].as_array().unwrap().len(), 2);
            assert_eq!(config["peers"][0]["enabled"], serde_json::json!(true));
            assert_eq!(
                config["peers"][1]["mac"],
                serde_json::json!("AA:BB:CC:DD:EE:FF")
            );
            assert_eq!(config["peers"][1]["enabled"], serde_json::json!(false));
        } else {
            panic!("expected Other for bt0");
        }
        if let cla::ClaType::Other { config, .. } = &final_cfg.clas[1].cla_type {
            assert_eq!(config["tx-path"], serde_json::json!(["WIDE1-1"]));
            assert_eq!(
                config["local-callsigns"],
                serde_json::json!(["F4JXQ", "F4JXQ-9"])
            );
            assert_eq!(
                config["explicit-destinations"],
                serde_json::json!(["F4ABC-7", "F4XYZ-1", "dtn://k2stat/**"])
            );
            assert_eq!(
                config["senml-target-eid"],
                serde_json::json!("dtn://f4jxq/telemetry")
            );
        } else {
            panic!("expected Other for aprs0");
        }

        // 3. Clearing all peers on bt0 while [clas.cscl] exists produces valid TOML.
        let mut clas_no_peers = final_cfg.clas;
        if let cla::ClaType::Other { config, .. } = &mut clas_no_peers[0].cla_type {
            config["peers"] = serde_json::json!([]);
        }
        HamConfig::persist_clas_atomic(&path, &clas_no_peers).unwrap();
        let reloaded_empty = HamConfig::load(Some(&path)).expect("empty peers TOML must load");
        if let cla::ClaType::Other { config, .. } = &reloaded_empty.clas[0].cla_type {
            assert_eq!(config["peers"], serde_json::json!([]));
            assert_eq!(config["cscl"]["local-mru"], serde_json::json!(8192));
        } else {
            panic!("expected Other for bt0");
        }
    }

    #[test]
    fn test_persist_clas_preserves_inline_cscl_table_comment_and_monitor_beacons() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = r#"callsign = "F4JXQ"

[[clas]]
name = "bt-inline"
type = "cscl-bluetooth"
cscl = { local-mru = 16384, ack-rto = "15s" } # inline CSCL settings

[[clas]]
name = "hf-mercury"
type = "mercury-arq"
monitor-beacons = false # passive RF monitor toggle
"#;
        std::fs::write(&path, original).unwrap();
        let mut clas = HamConfig::load(Some(&path)).unwrap().clas;
        if let cla::ClaType::Other { config, .. } = &mut clas[0].cla_type {
            config["cscl"]["local-mru"] = serde_json::json!(8192);
            config["cscl"]["ack-max-retries"] = serde_json::json!(5);
        } else {
            panic!("expected Other for bt-inline");
        }
        if let cla::ClaType::MercuryArq(m) = &mut clas[1].cla_type {
            m.monitor_beacons = true;
        } else {
            panic!("expected MercuryArq");
        }

        HamConfig::persist_clas_atomic(&path, &clas).unwrap();
        let persisted = std::fs::read_to_string(&path).unwrap();
        assert!(
            persisted.contains("# inline CSCL settings"),
            "lost inline CSCL comment:\n{persisted}"
        );
        assert!(
            persisted.contains("# passive RF monitor toggle"),
            "lost monitor-beacons comment:\n{persisted}"
        );
        assert!(
            persisted.contains("monitor-beacons = true"),
            "expected monitor-beacons = true:\n{persisted}"
        );

        let reloaded = HamConfig::load(Some(&path)).expect("must reload cleanly");
        if let cla::ClaType::Other { config, .. } = &reloaded.clas[0].cla_type {
            assert_eq!(config["cscl"]["local-mru"], serde_json::json!(8192));
            assert_eq!(config["cscl"]["ack-rto"], serde_json::json!("15s"));
            assert_eq!(config["cscl"]["ack-max-retries"], serde_json::json!(5));
        } else {
            panic!("expected Other for bt-inline");
        }
        if let cla::ClaType::MercuryArq(m) = &reloaded.clas[1].cla_type {
            assert!(m.monitor_beacons);
        } else {
            panic!("expected MercuryArq");
        }
    }

    #[test]
    fn test_web_config_security_limits_serde_yaml_and_toml() {
        let def = WebConfig::default();
        assert_eq!(def.max_tls_connections, 256);
        assert_eq!(def.tls_handshake_timeout_secs, 10);
        assert_eq!(def.max_sse_connections, 64);
        assert_eq!(def.max_concurrent_logins, 4);

        // Minimal TOML omitting new fields uses defaults
        let minimal_toml = r#"
[web]
address = "127.0.0.1:8088"
"#;
        let cfg_min: HamConfig = toml::from_str(minimal_toml).expect("parse minimal TOML");
        let web_min = cfg_min.web.expect("web config");
        assert_eq!(web_min.max_tls_connections, 256);
        assert_eq!(web_min.tls_handshake_timeout_secs, 10);
        assert_eq!(web_min.max_sse_connections, 64);
        assert_eq!(web_min.max_concurrent_logins, 4);

        // Explicit kebab-case TOML overrides
        let custom_toml = r#"
[web]
address = "127.0.0.1:8443"
max-tls-connections = 128
tls-handshake-timeout-secs = 5
max-sse-connections = 32
max-concurrent-logins = 2
"#;
        let cfg_toml: HamConfig = toml::from_str(custom_toml).expect("parse custom TOML");
        let web_toml = cfg_toml.web.expect("web config");
        assert_eq!(web_toml.max_tls_connections, 128);
        assert_eq!(web_toml.tls_handshake_timeout_secs, 5);
        assert_eq!(web_toml.max_sse_connections, 32);
        assert_eq!(web_toml.max_concurrent_logins, 2);

        // Explicit kebab-case YAML overrides + serialization uses kebab-case
        let custom_yaml = r#"
web:
  address: "127.0.0.1:9443"
  max-tls-connections: 512
  tls-handshake-timeout-secs: 15
  max-sse-connections: 16
  max-concurrent-logins: 8
"#;
        let cfg_yaml: HamConfig = yaml_serde::from_str(custom_yaml).expect("parse custom YAML");
        let web_yaml = cfg_yaml.web.expect("web config");
        assert_eq!(web_yaml.max_tls_connections, 512);
        assert_eq!(web_yaml.tls_handshake_timeout_secs, 15);
        assert_eq!(web_yaml.max_sse_connections, 16);
        assert_eq!(web_yaml.max_concurrent_logins, 8);

        let serialized_toml = toml::to_string(&web_yaml).expect("serialize WebConfig TOML");
        assert!(serialized_toml.contains("max-tls-connections = 512"));
        assert!(serialized_toml.contains("tls-handshake-timeout-secs = 15"));
        assert!(serialized_toml.contains("max-sse-connections = 16"));
        assert!(serialized_toml.contains("max-concurrent-logins = 8"));
    }
}
