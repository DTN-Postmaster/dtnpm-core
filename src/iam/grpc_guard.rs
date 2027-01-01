//! Authenticated gRPC and Unix Domain Socket (UDS) gateway & client bridge.
//!
//! Enforces Bearer token authentication, Rego PBAC authorization, and Unix Domain Socket
//! transport in front of [`hardy_proto::server::GrpcServer`] without requiring changes to upstream `hardy-proto`.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::ffi::OsStr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use hardy_async::{CancellationToken, async_trait};
use hardy_bpa::bpa::BpaRegistration;
use hardy_bpa::cla::{self, Cla, ClaInit};
use hardy_bpa::policy::FlowControllerFactory;
use hardy_bpa::routing::{self, RoutingAgent};
use hardy_bpa::services::{self, Application, Service};
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::{Either, Empty};
use hyper::body::{Body as _, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tracing::{debug, info, warn};

use crate::config::{GrpcAuthConfig, GrpcTokenEntry};
use crate::iam::policy::{ContextInput, PolicyEngine, RegoInput, RequestInput, UserInput};
use crate::internal_storage::InternalStorage;

type GuardBody = Either<GuardedIncoming, Empty<Bytes>>;

struct GateTicketGuard {
    gate: Arc<GrpcRegistrationGate>,
    ticket_id: u64,
    armed: bool,
}

impl GateTicketGuard {
    fn new(gate: Arc<GrpcRegistrationGate>, ticket_id: u64) -> Self {
        Self {
            gate,
            ticket_id,
            armed: true,
        }
    }

    fn revoke_now(&mut self) {
        if self.armed {
            self.armed = false;
            self.gate.revoke_ticket(self.ticket_id);
        }
    }
}

impl Drop for GateTicketGuard {
    fn drop(&mut self) {
        self.revoke_now();
    }
}

struct GuardedIncoming {
    inner: Incoming,
    ticket_guard: Option<GateTicketGuard>,
}

impl hyper::body::Body for GuardedIncoming {
    type Data = <Incoming as hyper::body::Body>::Data;
    type Error = <Incoming as hyper::body::Body>::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        let poll = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if poll.is_ready() {
            // Once upstream emits its first frame (RegisterResponse or gRPC error trailers),
            // or terminates the stream, registration has either consumed the ticket or failed.
            // Revoke deterministically right away.
            self.ticket_guard = None;
        }
        poll
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

const GATE_TICKET_TTL: Duration = Duration::from_secs(10);
const MAX_GATE_TICKETS: usize = 256;
/// Maximum number of concurrent connections accepted by the client-side gRPC loopback bridge.
const MAX_CLIENT_BRIDGE_CONNS: usize = 16;
/// Timeout applied to initial client preface and upstream handshake on the loopback bridge.
const CLIENT_BRIDGE_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default TCP port for the `dtnpm` gRPC application interface.
pub const DEFAULT_GRPC_PORT: u16 = 50051;

/// Maximum safe byte length for Unix Domain Socket paths (`sockaddr_un.sun_path`).
///
/// Linux allows 107 bytes (+ NUL) and macOS/BSD allow 103 bytes (+ NUL); capping at
/// 100 bytes guarantees portability across all Unix targets.
pub const MAX_UNIX_SOCKET_PATH_LEN: usize = 100;

/// Canonical systemd runtime socket path (`RuntimeDirectory=dtnpm`).
pub const SYSTEM_GRPC_SOCKET_PATH: &str = "/run/dtnpm/dtnpm.sock";

#[cfg(unix)]
const SYSTEM_GRPC_SOCKET_DIR: &str = "/run/dtnpm";
#[cfg(unix)]
const DEFAULT_SOCKET_SUBDIR: &str = "dtnpm";
#[cfg(unix)]
const DEFAULT_SOCKET_FILENAME: &str = "dtnpm.sock";

/// Classification of BPA registration operations authorized by [`GrpcSecurityGateway`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrpcRegistrationKind {
    Cla,
    Service,
    Application,
    Routing,
}

impl GrpcRegistrationKind {
    #[must_use]
    fn from_grpc_path(path: &str) -> Option<Self> {
        match path {
            "/cla.Cla/Register" => Some(Self::Cla),
            "/service.Service/Register" => Some(Self::Service),
            "/service.Application/Register" => Some(Self::Application),
            "/routing.RoutingAgent/Register" => Some(Self::Routing),
            _ => None,
        }
    }
}

struct GateTicket {
    id: u64,
    kind: GrpcRegistrationKind,
    expires_at: Instant,
}

/// Short-lived authorization gate bridging [`GrpcSecurityGateway`] and the internal
/// loopback [`hardy_proto::server::GrpcServer`].
///
/// Prevents local unprivileged processes from bypassing gateway authentication and PBAC
/// by connecting directly to the internal ephemeral loopback socket.
#[derive(Default)]
pub struct GrpcRegistrationGate {
    next_id: AtomicU64,
    tickets: Mutex<VecDeque<GateTicket>>,
}

impl GrpcRegistrationGate {
    /// Creates an empty registration authorization gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn grant_ticket(&self, kind: GrpcRegistrationKind) -> Option<u64> {
        let now = Instant::now();
        let mut queue = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(front) = queue.front() {
            if front.expires_at <= now {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= MAX_GATE_TICKETS {
            queue.pop_front();
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        queue.push_back(GateTicket {
            id,
            kind,
            expires_at: now + GATE_TICKET_TTL,
        });
        Some(id)
    }

    fn revoke_ticket(&self, id: u64) {
        let mut queue = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pos) = queue.iter().position(|t| t.id == id) {
            queue.remove(pos);
        }
    }

    fn consume_ticket(&self, kind: GrpcRegistrationKind) -> bool {
        let now = Instant::now();
        let mut queue = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        queue.retain(|t| t.expires_at > now);
        if let Some(pos) = queue.iter().position(|t| t.kind == kind) {
            queue.remove(pos);
            true
        } else {
            false
        }
    }
}

/// Wraps a [`BpaRegistration`] target and rejects registrations that were not authorized
/// through [`GrpcSecurityGateway`].
pub struct GuardedBpaRegistration {
    inner: Arc<dyn BpaRegistration>,
    gate: Arc<GrpcRegistrationGate>,
}

impl GuardedBpaRegistration {
    /// Wraps `inner` with an authorization check against `gate`.
    #[must_use]
    pub fn new(inner: Arc<dyn BpaRegistration>, gate: Arc<GrpcRegistrationGate>) -> Self {
        Self { inner, gate }
    }

    fn denied_box_err(op: &str) -> Box<dyn std::error::Error + Send + Sync> {
        warn!(
            operation = op,
            "Rejected direct unauthenticated registration bypassing GrpcSecurityGateway"
        );
        Box::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("Direct unauthenticated gRPC registration '{op}' bypassing gateway denied"),
        ))
    }
}

#[async_trait]
impl BpaRegistration for GuardedBpaRegistration {
    async fn register_cla(
        &self,
        name: String,
        cla: Arc<dyn Cla>,
        policy: Option<Arc<dyn FlowControllerFactory>>,
        init: ClaInit,
    ) -> cla::Result<Vec<hardy_bpv7::eid::NodeId>> {
        if !self.gate.consume_ticket(GrpcRegistrationKind::Cla) {
            return Err(cla::Error::Internal(Self::denied_box_err("register_cla")));
        }
        self.inner.register_cla(name, cla, policy, init).await
    }

    async fn register_service(
        &self,
        service_id: hardy_bpv7::eid::Service,
        service: Arc<dyn Service>,
    ) -> services::Result<hardy_bpv7::eid::Eid> {
        if !self.gate.consume_ticket(GrpcRegistrationKind::Service) {
            return Err(services::Error::Internal(Self::denied_box_err(
                "register_service",
            )));
        }
        self.inner.register_service(service_id, service).await
    }

    async fn register_application(
        &self,
        service_id: hardy_bpv7::eid::Service,
        application: Arc<dyn Application>,
    ) -> services::Result<hardy_bpv7::eid::Eid> {
        if !self.gate.consume_ticket(GrpcRegistrationKind::Application) {
            return Err(services::Error::Internal(Self::denied_box_err(
                "register_application",
            )));
        }
        self.inner
            .register_application(service_id, application)
            .await
    }

    async fn register_dynamic_service(
        &self,
        service: Arc<dyn Service>,
    ) -> services::Result<hardy_bpv7::eid::Eid> {
        if !self.gate.consume_ticket(GrpcRegistrationKind::Service) {
            return Err(services::Error::Internal(Self::denied_box_err(
                "register_dynamic_service",
            )));
        }
        self.inner.register_dynamic_service(service).await
    }

    async fn register_dynamic_application(
        &self,
        application: Arc<dyn Application>,
    ) -> services::Result<hardy_bpv7::eid::Eid> {
        if !self.gate.consume_ticket(GrpcRegistrationKind::Application) {
            return Err(services::Error::Internal(Self::denied_box_err(
                "register_dynamic_application",
            )));
        }
        self.inner.register_dynamic_application(application).await
    }

    async fn register_routing_agent(
        &self,
        name: String,
        agent: Arc<dyn RoutingAgent>,
    ) -> routing::Result<Vec<hardy_bpv7::eid::NodeId>> {
        if !self.gate.consume_ticket(GrpcRegistrationKind::Routing) {
            return Err(routing::Error::Internal(Self::denied_box_err(
                "register_routing_agent",
            )));
        }
        self.inner.register_routing_agent(name, agent).await
    }
}

/// Maps a gRPC HTTP/2 URI path (e.g. `"/cla.Cla/Register"`) to a Rego action identifier.
#[must_use]
pub fn map_grpc_path_to_action(path: &str) -> String {
    match path {
        "/cla.Cla/Register" => "grpc:cla:register".to_string(),
        "/service.Service/Register" => "grpc:service:register".to_string(),
        "/service.Application/Register" => "grpc:application:register".to_string(),
        "/routing.RoutingAgent/Register" => "grpc:routing:register".to_string(),
        other => format!("grpc:{other}"),
    }
}

fn empty_grpc_error(grpc_status: &'static str, message: &'static str) -> Response<GuardBody> {
    let mut resp = Response::new(Either::Right(Empty::new()));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/grpc"),
    );
    resp.headers_mut().insert(
        header::HeaderName::from_static("grpc-status"),
        HeaderValue::from_static(grpc_status),
    );
    resp.headers_mut().insert(
        header::HeaderName::from_static("grpc-message"),
        HeaderValue::from_static(message),
    );
    resp
}

fn extract_bearer_token(req: &Request<Incoming>) -> Option<String> {
    let header_val = req.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let trimmed = header_val.trim();
    if let Some(rest) = trimmed.strip_prefix("Bearer ") {
        let tok = rest.trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    } else if let Some(rest) = trimmed.strip_prefix("bearer ") {
        let tok = rest.trim();
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

fn verify_static_token<'a>(
    tokens: &'a [GrpcTokenEntry],
    candidate: &str,
) -> Option<&'a GrpcTokenEntry> {
    let cand_bytes = candidate.as_bytes();
    let mut matched: Option<&'a GrpcTokenEntry> = None;
    for entry in tokens {
        let entry_bytes = entry.token.as_bytes();
        let is_eq =
            entry_bytes.len() == cand_bytes.len() && bool::from(entry_bytes.ct_eq(cand_bytes));
        if is_eq {
            matched = Some(entry);
        }
    }
    matched
}

fn resolve_grpc_user(
    req: &Request<Incoming>,
    is_uds: bool,
    static_tokens: &[GrpcTokenEntry],
    internal_storage: Option<&InternalStorage>,
) -> UserInput {
    if req.headers().contains_key(header::AUTHORIZATION) {
        if let Some(raw_token) = extract_bearer_token(req) {
            if let Some(entry) = verify_static_token(static_tokens, &raw_token) {
                let role = InternalStorage::normalize_iam_role(&entry.role)
                    .unwrap_or("Operator")
                    .to_string();
                return UserInput {
                    authenticated: true,
                    username: entry.name.clone(),
                    roles: vec![role],
                    auth_method: if is_uds {
                        "uds+token".to_string()
                    } else {
                        "token".to_string()
                    },
                };
            }

            if let Some(storage) = internal_storage
                && let Ok(Some(record)) = storage.verify_iam_api_token(&raw_token)
            {
                return UserInput {
                    authenticated: true,
                    username: record.name,
                    roles: vec![record.role],
                    auth_method: if is_uds {
                        "uds+token".to_string()
                    } else {
                        "token".to_string()
                    },
                };
            }
        }

        // Fail closed when an explicit Authorization header is supplied and fails verification;
        // never fall back to implicit local-UDS Admin privileges.
        return UserInput::default();
    }

    if is_uds {
        return UserInput {
            authenticated: true,
            username: "local-uds".to_string(),
            roles: vec!["Admin".to_string()],
            auth_method: "uds".to_string(),
        };
    }

    UserInput::default()
}

fn parse_octal_mode(mode_str: &str) -> u32 {
    let trimmed = mode_str
        .trim()
        .trim_start_matches("0o")
        .trim_start_matches('0');
    if trimmed.is_empty() {
        return 0o660;
    }
    u32::from_str_radix(trimmed, 8).unwrap_or(0o660) & 0o777
}

#[cfg(unix)]
fn unix_socket_path_fits(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let len = path.as_os_str().as_bytes().len();
    len > 0 && len <= MAX_UNIX_SOCKET_PATH_LEN
}

#[cfg(unix)]
fn valid_absolute_dir(raw: Option<&OsStr>) -> Option<&Path> {
    let raw = raw?;
    if raw.is_empty() {
        return None;
    }
    let path = Path::new(raw);
    path.is_absolute().then_some(path)
}

#[cfg(unix)]
fn is_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    tempfile::Builder::new()
        .prefix(".dtnpm-write-probe-")
        .tempfile_in(dir)
        .is_ok()
}

#[cfg(unix)]
fn xdg_runtime_socket_path(xdg_runtime_dir: Option<&OsStr>) -> Option<PathBuf> {
    let runtime_dir = valid_absolute_dir(xdg_runtime_dir)?;
    let candidate = runtime_dir
        .join(DEFAULT_SOCKET_SUBDIR)
        .join(DEFAULT_SOCKET_FILENAME);
    unix_socket_path_fits(&candidate).then_some(candidate)
}

#[cfg(unix)]
fn default_grpc_socket_path_with(
    xdg_runtime_dir: Option<&OsStr>,
    system_run_dir: &Path,
    data_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(candidate) = xdg_runtime_socket_path(xdg_runtime_dir) {
        return Some(candidate);
    }

    if is_dir_writable(system_run_dir) {
        let candidate = system_run_dir.join(DEFAULT_SOCKET_FILENAME);
        if unix_socket_path_fits(&candidate) {
            return Some(candidate);
        }
    }

    if let Some(dir) = data_dir
        && !dir.as_os_str().is_empty()
    {
        let candidate = dir.join(DEFAULT_SOCKET_FILENAME);
        if unix_socket_path_fits(&candidate) {
            return Some(candidate);
        }
    }

    None
}

/// Resolves the default Unix Domain Socket path for a local `dtnpm` server (ADR 0006).
///
/// Priority order on Unix:
/// 1. `$XDG_RUNTIME_DIR/dtnpm/dtnpm.sock` (when `XDG_RUNTIME_DIR` is non-empty and absolute)
/// 2. `/run/dtnpm/dtnpm.sock` (when `/run/dtnpm` exists and is writable)
/// 3. `<data_dir>/dtnpm.sock` (when total path byte length `<= MAX_UNIX_SOCKET_PATH_LEN`)
///
/// Returns `None` if no safe path fits within `sockaddr_un.sun_path` or on non-Unix platforms.
#[must_use]
pub fn default_grpc_socket_path(data_dir: Option<&Path>) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
        default_grpc_socket_path_with(
            xdg_runtime_dir.as_deref(),
            Path::new(SYSTEM_GRPC_SOCKET_DIR),
            data_dir,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = data_dir;
        None
    }
}

/// Returns ordered candidate Unix Domain Socket paths probed by local gRPC clients
/// when auto-discovering a running `dtnpm` daemon on the default loopback endpoint.
///
/// Order on Unix:
/// 1. `$XDG_RUNTIME_DIR/dtnpm/dtnpm.sock` (when `xdg_runtime_dir` is non-empty and absolute)
/// 2. `/run/dtnpm/dtnpm.sock`
/// 3. `$XDG_DATA_HOME/dtnpm/dtnpm.sock` (when `xdg_data_home` is non-empty and absolute),
///    otherwise `$HOME/.local/share/dtnpm/dtnpm.sock` (when `home` is non-empty and absolute)
///
/// Always returns an empty list on non-Unix platforms.
#[must_use]
pub fn default_grpc_socket_candidates(
    xdg_runtime_dir: Option<&OsStr>,
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
) -> Vec<PathBuf> {
    #[cfg(unix)]
    {
        let mut candidates = Vec::with_capacity(3);

        if let Some(candidate) = xdg_runtime_socket_path(xdg_runtime_dir) {
            candidates.push(candidate);
        }

        let system_candidate = PathBuf::from(SYSTEM_GRPC_SOCKET_PATH);
        if unix_socket_path_fits(&system_candidate) && !candidates.contains(&system_candidate) {
            candidates.push(system_candidate);
        }

        let data_candidate = valid_absolute_dir(xdg_data_home)
            .map(|dir| {
                dir.join(DEFAULT_SOCKET_SUBDIR)
                    .join(DEFAULT_SOCKET_FILENAME)
            })
            .or_else(|| {
                valid_absolute_dir(home).map(|dir| {
                    dir.join(".local")
                        .join("share")
                        .join(DEFAULT_SOCKET_SUBDIR)
                        .join(DEFAULT_SOCKET_FILENAME)
                })
            });

        if let Some(candidate) = data_candidate
            && unix_socket_path_fits(&candidate)
            && !candidates.contains(&candidate)
        {
            candidates.push(candidate);
        }

        candidates
    }
    #[cfg(not(unix))]
    {
        let _ = (xdg_runtime_dir, xdg_data_home, home);
        Vec::new()
    }
}

#[cfg(unix)]
fn is_live_unix_socket(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;

    if !unix_socket_path_fits(path) {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_socket() {
        return false;
    }
    std::os::unix::net::UnixStream::connect(path).is_ok()
}

#[cfg(unix)]
fn discover_live_grpc_socket(candidates: &[PathBuf]) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|candidate| is_live_unix_socket(candidate))
        .cloned()
}

/// Probes default Unix Domain Socket locations in ADR 0006 priority order and returns
/// the first existing non-symlink Unix socket that accepts a live connection.
///
/// Always returns `None` on non-Unix platforms.
#[must_use]
pub fn discover_default_grpc_socket() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        let xdg_runtime_dir = std::env::var_os("XDG_RUNTIME_DIR");
        let xdg_data_home = std::env::var_os("XDG_DATA_HOME");
        let home = std::env::var_os("HOME");
        let candidates = default_grpc_socket_candidates(
            xdg_runtime_dir.as_deref(),
            xdg_data_home.as_deref(),
            home.as_deref(),
        );
        discover_live_grpc_socket(&candidates)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn is_default_grpc_port_str(port_str: &str) -> bool {
    !port_str.is_empty()
        && !port_str.starts_with('0')
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>() == Ok(DEFAULT_GRPC_PORT)
}

/// Returns `true` iff `raw_endpoint` targets the default plaintext loopback gRPC endpoint
/// (`127.0.0.1`, `localhost`, or `[::1]` on port `50051`, with optional `http://` scheme
/// and optional trailing `/`).
///
/// Non-default ports, remote hosts, explicit `https://` / non-HTTP schemes, and malformed
/// endpoints return `false` so client UDS auto-discovery never hijacks isolated multi-node
/// tests or remote connections.
#[must_use]
pub fn is_default_loopback_grpc_endpoint(raw_endpoint: &str) -> bool {
    let trimmed = raw_endpoint.trim();
    if trimmed.is_empty() {
        return false;
    }

    let rest = if let Some(prefix) = trimmed.get(..7)
        && prefix.eq_ignore_ascii_case("http://")
    {
        trimmed.get(7..).unwrap_or("")
    } else if trimmed.contains("://") {
        return false;
    } else {
        trimmed
    };

    let authority = rest.strip_suffix('/').unwrap_or(rest);

    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((host, port_str)) = after_open.split_once("]:") else {
            return false;
        };
        if !is_default_grpc_port_str(port_str) {
            return false;
        }
        return host.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_loopback());
    }

    let Some((host, port_str)) = authority.split_once(':') else {
        return false;
    };
    if !is_default_grpc_port_str(port_str) {
        return false;
    }
    host.eq_ignore_ascii_case("localhost") || host.parse::<Ipv4Addr>() == Ok(Ipv4Addr::LOCALHOST)
}

#[cfg(unix)]
fn prepare_unix_socket_for_bind(sock_path: &Path) -> anyhow::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt};

    let path_len = sock_path.as_os_str().as_bytes().len();
    if path_len > MAX_UNIX_SOCKET_PATH_LEN {
        anyhow::bail!(
            "gRPC Unix Domain Socket path '{}' is {} bytes, exceeding the {}-byte maximum for sockaddr_un.sun_path",
            sock_path.display(),
            path_len,
            MAX_UNIX_SOCKET_PATH_LEN
        );
    }

    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| {
                anyhow::anyhow!(
                    "Failed to create parent directory '{}' for gRPC Unix Domain Socket: {e}",
                    parent.display()
                )
            })?;
    }

    match std::fs::symlink_metadata(sock_path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                anyhow::bail!(
                    "Refusing to remove non-socket path '{}' when binding gRPC Unix Domain Socket",
                    sock_path.display()
                );
            }
            match std::os::unix::net::UnixStream::connect(sock_path) {
                Ok(_) => {
                    anyhow::bail!(
                        "gRPC Unix Domain Socket '{}' is already in use by a live daemon",
                        sock_path.display()
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    warn!(
                        socket = %sock_path.display(),
                        "Removing stale gRPC Unix Domain Socket before rebinding"
                    );
                    match std::fs::remove_file(sock_path) {
                        Ok(()) => {}
                        Err(rem_err) if rem_err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(rem_err) => {
                            return Err(anyhow::anyhow!(
                                "Failed to remove stale gRPC Unix Domain Socket '{}': {rem_err}",
                                sock_path.display()
                            ));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    anyhow::bail!(
                        "Unable to verify whether existing gRPC Unix Domain Socket '{}' is stale: {e}",
                        sock_path.display()
                    );
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(anyhow::anyhow!(
                "Failed to inspect gRPC Unix Domain Socket path '{}': {e}",
                sock_path.display()
            ));
        }
    }

    Ok(())
}

#[cfg(unix)]
fn apply_unix_socket_permissions(path: &Path, auth_cfg: &GrpcAuthConfig) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = parse_octal_mode(&auth_cfg.socket_mode);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;

    if let Some(ref group_name) = auth_cfg.socket_group
        && let Ok(groups_content) = std::fs::read_to_string("/etc/group")
    {
        for line in groups_content.lines() {
            let mut parts = line.split(':');
            let Some(name) = parts.next() else { continue };
            let _pw = parts.next();
            let Some(gid_str) = parts.next() else {
                continue;
            };
            if name == group_name
                && let Ok(gid) = gid_str.parse::<u32>()
                && let Err(e) = std::os::unix::fs::chown(path, None, Some(gid))
            {
                warn!(
                    socket = %path.display(),
                    group = %group_name,
                    "Failed to chgrp Unix socket: {e}"
                );
            }
        }
    }
    Ok(())
}

/// Server-side HTTP/2 authentication & PBAC gateway for [`hardy_proto::server::GrpcServer`].
pub struct GrpcSecurityGateway;

impl GrpcSecurityGateway {
    /// Spawns the configured gRPC TCP auth proxy and/or Unix Domain Socket listener
    /// forwarding authorized requests to `internal_grpc_addr`.
    pub async fn start(
        public_tcp_addr: SocketAddr,
        internal_grpc_addr: SocketAddr,
        auth_cfg: GrpcAuthConfig,
        station_callsign: Option<String>,
        policy_engine: Arc<PolicyEngine>,
        internal_storage: Option<InternalStorage>,
        cancel: CancellationToken,
    ) -> anyhow::Result<Option<PathBuf>> {
        Self::start_with_gate(
            public_tcp_addr,
            internal_grpc_addr,
            auth_cfg,
            station_callsign,
            policy_engine,
            internal_storage,
            None,
            cancel,
        )
        .await
    }

    /// Spawns the configured gRPC TCP auth proxy and/or Unix Domain Socket listener
    /// with an optional [`GrpcRegistrationGate`] guarding the internal loopback server.
    #[allow(clippy::too_many_arguments)]
    pub async fn start_with_gate(
        public_tcp_addr: SocketAddr,
        internal_grpc_addr: SocketAddr,
        auth_cfg: GrpcAuthConfig,
        station_callsign: Option<String>,
        policy_engine: Arc<PolicyEngine>,
        internal_storage: Option<InternalStorage>,
        registration_gate: Option<Arc<GrpcRegistrationGate>>,
        cancel: CancellationToken,
    ) -> anyhow::Result<Option<PathBuf>> {
        let tcp_listener = if auth_cfg.enabled {
            Some(TcpListener::bind(public_tcp_addr).await?)
        } else {
            None
        };

        #[cfg(unix)]
        let bound_uds = if let Some(sock_path) = auth_cfg
            .socket_path
            .as_deref()
            .filter(|p| !p.as_os_str().is_empty())
        {
            use std::os::unix::fs::MetadataExt;

            prepare_unix_socket_for_bind(sock_path)?;
            let uds_listener = UnixListener::bind(sock_path).map_err(|e| {
                anyhow::anyhow!(
                    "Failed to bind gRPC Unix Domain Socket '{}': {e}",
                    sock_path.display()
                )
            })?;
            if let Err(e) = apply_unix_socket_permissions(sock_path, &auth_cfg) {
                let _ = std::fs::remove_file(sock_path);
                return Err(e);
            }
            let bound_inode = std::fs::symlink_metadata(sock_path)
                .ok()
                .map(|m| (m.dev(), m.ino()));
            Some((uds_listener, sock_path.to_path_buf(), bound_inode))
        } else {
            None
        };

        #[cfg(unix)]
        let active_socket_path = bound_uds.as_ref().map(|(_, path, _)| path.clone());
        #[cfg(not(unix))]
        let active_socket_path: Option<PathBuf> = None;

        #[cfg(not(unix))]
        if auth_cfg
            .socket_path
            .as_deref()
            .is_some_and(|p| !p.as_os_str().is_empty())
        {
            warn!(
                "gRPC Unix Domain Socket listener is only supported on Unix platforms; ignoring socket_path"
            );
        }

        if let Some(tcp_listener) = tcp_listener {
            info!(
                "gRPC authenticated TCP gateway listening on {} -> {}",
                public_tcp_addr, internal_grpc_addr
            );

            let cfg_clone = auth_cfg.clone();
            let callsign_clone = station_callsign.clone();
            let policy_clone = policy_engine.clone();
            let storage_clone = internal_storage.clone();
            let gate_clone = registration_gate.clone();
            let cancel_clone = cancel.clone();

            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_clone.cancelled() => break,
                        accept_res = tcp_listener.accept() => {
                            match accept_res {
                                Ok((stream, peer_addr)) => {
                                    let _ = stream.set_nodelay(true);
                                    let cfg = cfg_clone.clone();
                                    let callsign = callsign_clone.clone();
                                    let policy = policy_clone.clone();
                                    let storage = storage_clone.clone();
                                    let gate = gate_clone.clone();
                                    let peer_ip = peer_addr.ip().to_string();

                                    tokio::spawn(async move {
                                        if let Err(e) = handle_h2_gateway_conn(
                                            TokioIo::new(stream),
                                            internal_grpc_addr,
                                            peer_ip,
                                            false,
                                            cfg,
                                            callsign,
                                            policy,
                                            storage,
                                            gate,
                                        ).await {
                                            debug!("gRPC TCP gateway connection closed: {e}");
                                        }
                                    });
                                }
                                Err(e) => {
                                    warn!("gRPC TCP gateway accept error: {e}");
                                }
                            }
                        }
                    }
                }
            });
        }

        #[cfg(unix)]
        if let Some((uds_listener, sock_path, bound_inode)) = bound_uds {
            info!(
                "gRPC Unix Domain Socket listening on {} -> {}",
                sock_path.display(),
                internal_grpc_addr
            );

            let cfg_clone = auth_cfg.clone();
            let callsign_clone = station_callsign;
            let policy_clone = policy_engine;
            let storage_clone = internal_storage;
            let gate_clone = registration_gate;
            let cancel_clone = cancel;
            let sock_cleanup = sock_path;

            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel_clone.cancelled() => {
                            use std::os::unix::fs::{FileTypeExt, MetadataExt};
                            if std::fs::symlink_metadata(&sock_cleanup).is_ok_and(|meta| {
                                meta.file_type().is_socket()
                                    && bound_inode.is_none_or(|(dev, ino)| {
                                        meta.dev() == dev && meta.ino() == ino
                                    })
                            }) {
                                let _ = std::fs::remove_file(&sock_cleanup);
                            }
                            break;
                        }
                        accept_res = uds_listener.accept() => {
                            match accept_res {
                                Ok((stream, _addr)) => {
                                    let cfg = cfg_clone.clone();
                                    let callsign = callsign_clone.clone();
                                    let policy = policy_clone.clone();
                                    let storage = storage_clone.clone();
                                    let gate = gate_clone.clone();

                                    tokio::spawn(async move {
                                        if let Err(e) = handle_h2_gateway_conn(
                                            TokioIo::new(stream),
                                            internal_grpc_addr,
                                            "unix-socket".to_string(),
                                            true,
                                            cfg,
                                            callsign,
                                            policy,
                                            storage,
                                            gate,
                                        ).await {
                                            debug!("gRPC UDS gateway connection closed: {e}");
                                        }
                                    });
                                }
                                Err(e) => {
                                    warn!("gRPC UDS accept error: {e}");
                                }
                            }
                        }
                    }
                }
            });
        }

        Ok(active_socket_path)
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_h2_gateway_conn<IO>(
    client_io: TokioIo<IO>,
    upstream_addr: SocketAddr,
    client_ip: String,
    is_uds: bool,
    auth_cfg: GrpcAuthConfig,
    station_callsign: Option<String>,
    policy_engine: Arc<PolicyEngine>,
    internal_storage: Option<InternalStorage>,
    registration_gate: Option<Arc<GrpcRegistrationGate>>,
) -> anyhow::Result<()>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let upstream_stream = TcpStream::connect(upstream_addr).await?;
    let _ = upstream_stream.set_nodelay(true);
    let (upstream_sender, upstream_conn) =
        hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake::<_, Incoming>(TokioIo::new(upstream_stream))
            .await?;

    tokio::spawn(async move {
        if let Err(e) = upstream_conn.await {
            debug!("gRPC gateway upstream connection ended: {e}");
        }
    });

    let sender_cell = Arc::new(tokio::sync::Mutex::new(upstream_sender));

    let svc = service_fn(move |req: Request<Incoming>| {
        let sender_cell = sender_cell.clone();
        let auth_cfg = auth_cfg.clone();
        let callsign = station_callsign.clone();
        let policy = policy_engine.clone();
        let storage = internal_storage.clone();
        let gate = registration_gate.clone();
        let client_ip = client_ip.clone();

        async move {
            let path = req.uri().path().to_string();
            let action = map_grpc_path_to_action(&path);
            let reg_kind = GrpcRegistrationKind::from_grpc_path(&path);
            let user = resolve_grpc_user(&req, is_uds, &auth_cfg.tokens, storage.as_ref());

            let auth_mode = if is_uds {
                "uds".to_string()
            } else if auth_cfg.enabled {
                "local".to_string()
            } else {
                "none".to_string()
            };

            let rego_input = RegoInput {
                user: user.clone(),
                request: RequestInput {
                    interface: "grpc".to_string(),
                    method: "GRPC".to_string(),
                    path,
                    action,
                    client_ip,
                },
                context: ContextInput {
                    auth_mode,
                    station_callsign: callsign,
                },
            };

            if !policy.allow(&rego_input) {
                if !user.authenticated {
                    return Ok::<_, Infallible>(empty_grpc_error(
                        "16",
                        "Missing or invalid gRPC bearer token",
                    ));
                }
                return Ok::<_, Infallible>(empty_grpc_error(
                    "7",
                    "gRPC action denied by security policy",
                ));
            }

            let mut ticket_guard = gate.as_ref().zip(reg_kind).and_then(|(g, kind)| {
                g.grant_ticket(kind)
                    .map(|id| GateTicketGuard::new(g.clone(), id))
            });

            let mut guard = sender_cell.lock().await;
            if let Err(e) = guard.ready().await {
                warn!("gRPC upstream not ready: {e}");
                return Ok::<_, Infallible>(empty_grpc_error("14", "Upstream BPA unavailable"));
            }
            let fut = guard.send_request(req);
            drop(guard);

            match fut.await {
                Ok(resp) => {
                    if resp.body().is_end_stream() {
                        ticket_guard = None;
                    }
                    Ok::<_, Infallible>(resp.map(|inner| {
                        Either::Left(GuardedIncoming {
                            inner,
                            ticket_guard,
                        })
                    }))
                }
                Err(e) => {
                    warn!("gRPC upstream request failed: {e}");
                    Ok::<_, Infallible>(empty_grpc_error("14", "Upstream BPA request failed"))
                }
            }
        }
    });

    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(client_io, svc)
        .await
        .map_err(|e| anyhow::anyhow!("gRPC gateway HTTP/2 server error: {e}"))
}

/// Drop handle that stops the client-side gRPC Bearer/UDS local bridge when dropped.
pub struct GrpcBridgeGuard {
    cancel: CancellationToken,
}

impl Drop for GrpcBridgeGuard {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

fn parse_tcp_host_port(endpoint: &str) -> String {
    let stripped = endpoint
        .trim()
        .strip_prefix("http://")
        .or_else(|| endpoint.trim().strip_prefix("https://"))
        .unwrap_or_else(|| endpoint.trim());
    stripped.split('/').next().unwrap_or(stripped).to_string()
}

#[cfg(target_os = "linux")]
fn format_proc_net_tcp_addr(addr: std::net::SocketAddrV4) -> String {
    let ip_word = u32::from_ne_bytes(addr.ip().octets());
    format!("{ip_word:08X}:{:04X}", addr.port())
}

#[cfg(target_os = "linux")]
fn lookup_proc_net_tcp_peer_uid(
    proc_net_tcp: &str,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
) -> Option<u32> {
    let (SocketAddr::V4(peer_v4), SocketAddr::V4(local_v4)) = (peer_addr, local_addr) else {
        return None;
    };
    let expected_local = format_proc_net_tcp_addr(peer_v4);
    let expected_rem = format_proc_net_tcp_addr(local_v4);

    for line in proc_net_tcp.lines().skip(1) {
        let mut parts = line.split_whitespace();
        let Some(_sl) = parts.next() else { continue };
        let Some(local) = parts.next() else { continue };
        let Some(rem) = parts.next() else { continue };
        let Some(state) = parts.next() else { continue };
        let Some(_queues) = parts.next() else {
            continue;
        };
        let Some(_tr) = parts.next() else { continue };
        let Some(_retrnsmt) = parts.next() else {
            continue;
        };
        let Some(uid_str) = parts.next() else {
            continue;
        };

        // Ignore LISTEN ("0A") and TIME_WAIT ("06", which always reports uid 0).
        if state == "0A" || state == "06" {
            continue;
        }
        if local.eq_ignore_ascii_case(&expected_local) && rem.eq_ignore_ascii_case(&expected_rem) {
            return uid_str.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn parse_proc_self_effective_uid(status_content: &str) -> Option<u32> {
    for line in status_content.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real = fields.next()?;
            let effective = fields.next()?;
            return effective.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn current_effective_uid() -> Option<u32> {
    use std::os::unix::fs::MetadataExt;

    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| parse_proc_self_effective_uid(&s))
        .or_else(|| std::fs::metadata("/proc/self").ok().map(|m| m.uid()))
}

#[cfg(target_os = "linux")]
fn is_same_uid_loopback_peer(
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    expected_uid: u32,
) -> bool {
    let Ok(proc_tcp) = std::fs::read_to_string("/proc/net/tcp") else {
        return false;
    };
    lookup_proc_net_tcp_peer_uid(&proc_tcp, peer_addr, local_addr) == Some(expected_uid)
}

fn spawn_client_bridge(
    target_tcp: String,
    resolved_socket: Option<PathBuf>,
    resolved_token: Option<String>,
    max_conns: usize,
    handshake_timeout: Duration,
    #[cfg(target_os = "linux")] expected_uid: u32,
) -> anyhow::Result<(String, GrpcBridgeGuard)> {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    std_listener.set_nonblocking(true)?;
    let local_addr = std_listener.local_addr()?;

    let handle = tokio::runtime::Handle::try_current().map_err(|_| {
        anyhow::anyhow!("prepare_grpc_endpoint with auth/socket requires an active Tokio runtime")
    })?;
    let listener = {
        let _guard = handle.enter();
        TcpListener::from_std(std_listener)?
    };

    let cancel = CancellationToken::new();
    let cancel_task = cancel.clone();
    let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(max_conns.max(1)));

    handle.spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_task.cancelled() => break,
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            if !peer_addr.ip().is_loopback() {
                                warn!(
                                    peer = %peer_addr,
                                    "Rejected non-loopback connection to gRPC client bridge"
                                );
                                drop(stream);
                                continue;
                            }

                            #[cfg(target_os = "linux")]
                            {
                                let allowed = tokio::task::spawn_blocking(move || {
                                    is_same_uid_loopback_peer(peer_addr, local_addr, expected_uid)
                                })
                                .await
                                .unwrap_or(false);
                                if !allowed {
                                    warn!(
                                        peer = %peer_addr,
                                        local = %local_addr,
                                        expected_uid,
                                        "Rejected gRPC client bridge connection from unauthorized UID"
                                    );
                                    drop(stream);
                                    continue;
                                }
                            }

                            let Ok(permit) = conn_semaphore.clone().try_acquire_owned() else {
                                warn!(
                                    peer = %peer_addr,
                                    limit = max_conns.max(1),
                                    "Rejected gRPC client bridge connection: concurrent connection limit reached"
                                );
                                drop(stream);
                                continue;
                            };

                            let _ = stream.set_nodelay(true);
                            let token_clone = resolved_token.clone();
                            let sock_clone = resolved_socket.clone();
                            let tcp_clone = target_tcp.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                let mut preface_peek = [0u8; 1];
                                match tokio::time::timeout(
                                    handshake_timeout,
                                    stream.peek(&mut preface_peek),
                                )
                                .await
                                {
                                    Ok(Ok(0)) => {
                                        debug!("gRPC client bridge peer closed before sending preface");
                                        return;
                                    }
                                    Ok(Ok(_)) => {}
                                    Ok(Err(e)) => {
                                        debug!("gRPC client bridge peer read error before preface: {e}");
                                        return;
                                    }
                                    Err(_) => {
                                        warn!(
                                            peer = %peer_addr,
                                            "Closed idle gRPC client bridge connection before HTTP/2 preface"
                                        );
                                        return;
                                    }
                                }
                                if let Err(e) = handle_client_bridge_conn(
                                    TokioIo::new(stream),
                                    tcp_clone,
                                    sock_clone,
                                    token_clone,
                                    handshake_timeout,
                                ).await {
                                    debug!("gRPC client bridge connection ended: {e}");
                                }
                            });
                        }
                        Err(e) => {
                            warn!("gRPC client bridge accept error: {e}");
                        }
                    }
                }
            }
        }
    });

    Ok((format!("http://{local_addr}"), GrpcBridgeGuard { cancel }))
}

/// Resolves optional `token` / `socket_path` (falling back to `DTN_HDY_TOKEN`, `DTN_HDY_SOCKET`,
/// and automatic loopback UDS discovery on Unix per ADR 0006).
///
/// Precedence:
/// 1. Explicit `socket_path` (`--socket`)
/// 2. `DTN_HDY_SOCKET` environment variable
/// 3. Explicit Bearer token (`token` / `DTN_HDY_TOKEN`) over TCP
/// 4. Automatic UDS discovery when targeting loopback (`127.0.0.1`, `localhost`, `[::1]`)
///    on default port `50051`
///
/// When either a Bearer token or a Unix Domain Socket path is resolved, this spawns a local
/// ephemeral HTTP/2 bridge on `127.0.0.1:0` so [`hardy_proto::client::RemoteBpa`] can transmit
/// `Authorization: Bearer <token>` and/or connect over UDS transparently.
pub fn prepare_grpc_endpoint(
    raw_endpoint: &str,
    token: Option<&str>,
    socket_path: Option<&str>,
) -> anyhow::Result<(String, Option<GrpcBridgeGuard>)> {
    let env_token = std::env::var("DTN_HDY_TOKEN").ok();
    let env_socket = std::env::var("DTN_HDY_SOCKET").ok();
    prepare_grpc_endpoint_with(
        raw_endpoint,
        token,
        socket_path,
        env_token,
        env_socket,
        discover_default_grpc_socket,
    )
}

fn prepare_grpc_endpoint_with<F>(
    raw_endpoint: &str,
    token: Option<&str>,
    socket_path: Option<&str>,
    env_token: Option<String>,
    env_socket: Option<String>,
    discover_socket: F,
) -> anyhow::Result<(String, Option<GrpcBridgeGuard>)>
where
    F: FnOnce() -> Option<PathBuf>,
{
    let resolved_token = token
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            env_token
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });

    let explicit_socket = socket_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            env_socket
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });

    let resolved_socket = if explicit_socket.is_some() {
        explicit_socket
    } else if resolved_token.is_none() && is_default_loopback_grpc_endpoint(raw_endpoint) {
        let discovered = discover_socket();
        if let Some(ref sock) = discovered {
            debug!(
                socket = %sock.display(),
                endpoint = %raw_endpoint,
                "Auto-discovered local gRPC Unix Domain Socket"
            );
        }
        discovered
    } else {
        None
    };

    if resolved_token.is_none() && resolved_socket.is_none() {
        return Ok((raw_endpoint.to_string(), None));
    }

    let target_tcp = parse_tcp_host_port(raw_endpoint);
    #[cfg(target_os = "linux")]
    let expected_uid = current_effective_uid().ok_or_else(|| {
        anyhow::anyhow!("Failed to determine current process UID for gRPC loopback bridge")
    })?;

    let (bridge_url, guard) = spawn_client_bridge(
        target_tcp,
        resolved_socket,
        resolved_token,
        MAX_CLIENT_BRIDGE_CONNS,
        CLIENT_BRIDGE_HANDSHAKE_TIMEOUT,
        #[cfg(target_os = "linux")]
        expected_uid,
    )?;

    Ok((bridge_url, Some(guard)))
}

async fn handle_client_bridge_conn(
    client_io: TokioIo<TcpStream>,
    target_tcp: String,
    target_socket: Option<PathBuf>,
    token: Option<String>,
    handshake_timeout: Duration,
) -> anyhow::Result<()> {
    let mut upstream_sender = tokio::time::timeout(handshake_timeout, async {
        if let Some(ref sock_path) = target_socket {
            #[cfg(unix)]
            {
                let uds = UnixStream::connect(sock_path).await?;
                let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                    .handshake::<_, Incoming>(TokioIo::new(uds))
                    .await?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                Ok::<_, anyhow::Error>(sender)
            }
            #[cfg(not(unix))]
            {
                let _ = sock_path;
                anyhow::bail!("gRPC Unix Domain Socket client is not supported on this platform");
            }
        } else {
            let tcp = TcpStream::connect(&target_tcp).await?;
            let _ = tcp.set_nodelay(true);
            let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake::<_, Incoming>(TokioIo::new(tcp))
                .await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Ok::<_, anyhow::Error>(sender)
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("gRPC client bridge upstream handshake timed out"))??;

    // Wait for first ready state before serving requests over this stream
    let _ = upstream_sender.ready().await;
    let sender_cell = Arc::new(tokio::sync::Mutex::new(upstream_sender));

    let svc = service_fn(move |mut req: Request<Incoming>| {
        let sender_cell = sender_cell.clone();
        let token = token.clone();
        async move {
            if let Some(ref tok) = token
                && let Ok(val) = HeaderValue::from_str(&format!("Bearer {tok}"))
            {
                req.headers_mut().insert(header::AUTHORIZATION, val);
            }
            let mut guard = sender_cell.lock().await;
            if let Err(e) = guard.ready().await {
                warn!("gRPC bridge upstream not ready: {e}");
                return Ok::<_, Infallible>(empty_grpc_error("14", "BPA unavailable"));
            }
            let fut = guard.send_request(req);
            drop(guard);
            match fut.await {
                Ok(resp) => Ok::<_, Infallible>(resp.map(|inner| {
                    Either::Left(GuardedIncoming {
                        inner,
                        ticket_guard: None,
                    })
                })),
                Err(e) => {
                    warn!("gRPC bridge forward failed: {e}");
                    Ok::<_, Infallible>(empty_grpc_error("14", "BPA bridge request failed"))
                }
            }
        }
    });

    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .serve_connection(client_io, svc)
        .await
        .map_err(|e| anyhow::anyhow!("gRPC client bridge server error: {e}"))
}

/// Convenience helper for standalone binaries using [`hardy_proto::client::RemoteBpa`].
pub fn create_remote_bpa(
    raw_endpoint: &str,
    token: Option<&str>,
    socket_path: Option<&str>,
) -> anyhow::Result<(hardy_proto::client::RemoteBpa, Option<GrpcBridgeGuard>)> {
    let (effective_endpoint, guard) = prepare_grpc_endpoint(raw_endpoint, token, socket_path)?;
    Ok((
        hardy_proto::client::RemoteBpa::new(effective_endpoint),
        guard,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hardy_bpa::bpa::BpaRegistration;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn test_grpc_security_gateway_token_and_pbac() {
        let internal_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mock_bpa = Arc::new(crate::mock_bpa::MockBpa::new("dtn://test-node/"));
        let gate = Arc::new(GrpcRegistrationGate::new());
        let guarded_bpa = Arc::new(GuardedBpaRegistration::new(mock_bpa.clone(), gate.clone()));
        let grpc_cfg = hardy_proto::server::Config {
            address: internal_addr,
            services: vec!["cla".to_string(), "service".to_string()],
        };
        let grpc_server = hardy_proto::server::GrpcServer::new(&grpc_cfg, guarded_bpa).unwrap();
        let bound_internal = grpc_server.local_addr();
        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();
        let _server_handle = tokio::spawn(async move {
            let _ = grpc_server.serve(cancel_srv).await;
        });

        // Allocate ephemeral public port for gateway
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let public_addr = probe.local_addr().unwrap();
        drop(probe);

        let policy = Arc::new(PolicyEngine::load(None).unwrap());
        let auth_cfg = GrpcAuthConfig {
            enabled: true,
            allow_unauthenticated_non_loopback: false,
            socket_path: None,
            socket_group: None,
            socket_mode: "0660".to_string(),
            tokens: vec![
                GrpcTokenEntry {
                    name: "op-svc".to_string(),
                    token: "secret-operator-tok".to_string(),
                    role: "Operator".to_string(),
                },
                GrpcTokenEntry {
                    name: "adm-cla".to_string(),
                    token: "secret-admin-tok".to_string(),
                    role: "Admin".to_string(),
                },
            ],
        };

        GrpcSecurityGateway::start_with_gate(
            public_addr,
            bound_internal,
            auth_cfg,
            Some("TEST".to_string()),
            policy,
            None,
            Some(gate),
            cancel.clone(),
        )
        .await
        .unwrap();

        // 0. Direct loopback bypass against bound_internal -> REJECTED by GrpcRegistrationGate!
        let (bypass_bpa, _g0) =
            create_remote_bpa(&format!("http://{bound_internal}"), None, None).unwrap();
        let cla0 = Arc::new(crate::NoopSenderCla::default());
        let res0 = bypass_bpa
            .register_cla(
                "bypass-cla".to_string(),
                cla0,
                None,
                hardy_bpa::cla::ClaInit::default(),
            )
            .await;
        assert!(
            res0.is_err(),
            "Direct connection bypassing GrpcSecurityGateway MUST be rejected"
        );

        let public_url = format!("http://{public_addr}");

        // 1. Unauthenticated CLA registration -> rejected
        let (unauth_bpa, _g1) = create_remote_bpa(&public_url, None, None).unwrap();
        let cla1 = Arc::new(crate::NoopSenderCla::default());
        let res1 = unauth_bpa
            .register_cla(
                "unauth-cla".to_string(),
                cla1,
                None,
                hardy_bpa::cla::ClaInit::default(),
            )
            .await;
        assert!(res1.is_err(), "Unauthenticated gRPC call must be rejected");

        // 2. Operator token attempting CLA registration -> rejected (PERMISSION_DENIED)
        let (op_bpa, _g2) =
            create_remote_bpa(&public_url, Some("secret-operator-tok"), None).unwrap();
        let cla2 = Arc::new(crate::NoopSenderCla::default());
        let res2 = op_bpa
            .register_cla(
                "op-cla".to_string(),
                cla2,
                None,
                hardy_bpa::cla::ClaInit::default(),
            )
            .await;
        assert!(
            res2.is_err(),
            "Operator token must be denied for grpc:cla:register"
        );

        // 3. Operator token registering a Service -> ALLOWED!
        struct DummySvc(AtomicBool);
        #[hardy_async::async_trait]
        impl hardy_bpa::services::Service for DummySvc {
            async fn on_register(
                &self,
                _eid: &hardy_bpv7::eid::Eid,
                _sink: Box<dyn hardy_bpa::services::ServiceSink>,
            ) {
                self.0.store(true, Ordering::Relaxed);
            }
            async fn on_unregister(&self) {}
            async fn on_deliver(
                &self,
                _bundle_id: &hardy_bpv7::bundle::Id,
                _expiry: time::OffsetDateTime,
                _total_len: u64,
                _stream: &mut dyn hardy_bpa::stream::Receiver<hardy_bpa::cla::Segment>,
            ) -> hardy_bpa::services::Result<()> {
                Ok(())
            }
            async fn on_status_notify(
                &self,
                _bundle_id: &hardy_bpv7::bundle::Id,
                _from: &hardy_bpv7::eid::Eid,
                _kind: hardy_bpa::services::StatusNotify,
                _reason: hardy_bpv7::status_report::ReasonCode,
                _timestamp: Option<time::OffsetDateTime>,
            ) {
            }
        }
        let dummy_svc = Arc::new(DummySvc(AtomicBool::new(false)));
        let res3 = op_bpa
            .register_service(hardy_bpv7::eid::Service::Dtn("echo".into()), dummy_svc)
            .await;
        assert!(
            res3.is_ok(),
            "Operator token must be allowed for grpc:service:register, got: {:?}",
            res3
        );

        // 4. Admin token registering a CLA -> ALLOWED!
        let (adm_bpa, _g3) =
            create_remote_bpa(&public_url, Some("secret-admin-tok"), None).unwrap();
        let cla4 = Arc::new(crate::NoopSenderCla::default());
        let res4 = adm_bpa
            .register_cla(
                "adm-cla".to_string(),
                cla4,
                None,
                hardy_bpa::cla::ClaInit::default(),
            )
            .await;
        assert!(
            res4.is_ok(),
            "Admin token must be allowed for grpc:cla:register, got: {:?}",
            res4
        );

        cancel.cancel();
    }

    #[tokio::test]
    async fn test_grpc_unix_domain_socket_transport() {
        let temp_dir = tempfile::tempdir().unwrap();
        let sock_path = temp_dir.path().join("dtnpm.sock");

        let internal_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let mock_bpa = Arc::new(crate::mock_bpa::MockBpa::new("dtn://uds-node/"));
        let grpc_cfg = hardy_proto::server::Config {
            address: internal_addr,
            services: vec!["cla".to_string()],
        };
        let grpc_server = hardy_proto::server::GrpcServer::new(&grpc_cfg, mock_bpa).unwrap();
        let bound_internal = grpc_server.local_addr();
        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();
        let _server_handle = tokio::spawn(async move {
            let _ = grpc_server.serve(cancel_srv).await;
        });

        let policy = Arc::new(PolicyEngine::load(None).unwrap());
        let auth_cfg = GrpcAuthConfig {
            enabled: false,
            allow_unauthenticated_non_loopback: false,
            socket_path: Some(sock_path.clone()),
            socket_group: None,
            socket_mode: "0660".to_string(),
            tokens: Vec::new(),
        };

        GrpcSecurityGateway::start(
            "127.0.0.1:0".parse().unwrap(),
            bound_internal,
            auth_cfg,
            Some("UDS".to_string()),
            policy,
            None,
            cancel.clone(),
        )
        .await
        .unwrap();

        let (uds_bpa, _guard) = create_remote_bpa(
            "http://127.0.0.1:50051",
            None,
            Some(&sock_path.to_string_lossy()),
        )
        .unwrap();
        let cla = Arc::new(crate::NoopSenderCla::default());
        let res = uds_bpa
            .register_cla(
                "uds-cla".to_string(),
                cla,
                None,
                hardy_bpa::cla::ClaInit::default(),
            )
            .await;
        assert!(res.is_ok(), "UDS CLA registration must succeed: {:?}", res);

        cancel.cancel();
    }

    #[test]
    fn test_is_default_loopback_grpc_endpoint() {
        let valid_cases = [
            "http://127.0.0.1:50051",
            "HTTP://127.0.0.1:50051",
            "http://127.0.0.1:50051/",
            "  http://127.0.0.1:50051/  ",
            "127.0.0.1:50051",
            "127.0.0.1:50051/",
            "http://[::1]:50051",
            "http://[::1]:50051/",
            "[::1]:50051",
            "[::1]:50051/",
            "http://[0:0:0:0:0:0:0:1]:50051",
            "http://localhost:50051",
            "http://LOCALHOST:50051",
            "http://LocalHost:50051/",
            "localhost:50051",
            "LOCALHOST:50051/",
        ];
        for endpoint in valid_cases {
            assert!(
                is_default_loopback_grpc_endpoint(endpoint),
                "expected loopback default endpoint to match: {endpoint}"
            );
        }

        let rejected_cases = [
            "",
            "   ",
            "http://127.0.0.1:41234",
            "http://127.0.0.1:50052",
            "http://localhost:50052",
            "http://[::1]:50052",
            "127.0.0.1:80",
            "http://127.0.0.1",
            "http://localhost",
            "http://[::1]",
            "http://192.168.1.50:50051",
            "http://example.com:50051",
            "http://0.0.0.0:50051",
            "http://[::]:50051",
            "http://[::2]:50051",
            "http://127.0.0.2:50051",
            "https://127.0.0.1:50051",
            "HTTPS://localhost:50051",
            "unix:///run/dtnpm/dtnpm.sock",
            "grpc://127.0.0.1:50051",
            "http://127.0.0.1:50051/extra",
            "http://127.0.0.1:50051//",
            "http://user@127.0.0.1:50051",
            "http://user:pass@127.0.0.1:50051",
            "http://127.0.0.1:+50051",
            "http://127.0.0.1:050051",
            "::1:50051",
            "[127.0.0.1]:50051",
            "http://[::1]:50051:80",
            "http://ééééééé",
            "éééé",
        ];
        for endpoint in rejected_cases {
            assert!(
                !is_default_loopback_grpc_endpoint(endpoint),
                "expected non-default/invalid endpoint to be rejected: {endpoint}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_default_grpc_socket_path_priority() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::Builder::new().prefix("dtn-").tempdir()?;
        let runtime_dir = temp.path().join("rt");
        let sys_run_dir = temp.path().join("sys");
        let missing_sys_dir = temp.path().join("missing-sys");
        let data_dir = temp.path().join("data");
        std::fs::create_dir_all(&sys_run_dir)?;

        // Priority 1: valid absolute XDG_RUNTIME_DIR wins over writable system dir and data_dir.
        let p1 = default_grpc_socket_path_with(
            Some(runtime_dir.as_os_str()),
            &sys_run_dir,
            Some(&data_dir),
        );
        assert_eq!(p1, Some(runtime_dir.join("dtnpm").join("dtnpm.sock")));

        // Relative or empty XDG_RUNTIME_DIR is ignored -> falls back to Priority 2 (writable sys dir).
        let p2_empty =
            default_grpc_socket_path_with(Some(OsStr::new("")), &sys_run_dir, Some(&data_dir));
        assert_eq!(p2_empty, Some(sys_run_dir.join("dtnpm.sock")));

        let p2_rel = default_grpc_socket_path_with(
            Some(OsStr::new("relative/runtime")),
            &sys_run_dir,
            Some(&data_dir),
        );
        assert_eq!(p2_rel, Some(sys_run_dir.join("dtnpm.sock")));

        // Overlong XDG_RUNTIME_DIR is skipped -> falls back to Priority 2.
        let overlong_rt = format!("/{}", "a".repeat(MAX_UNIX_SOCKET_PATH_LEN));
        let p2_long = default_grpc_socket_path_with(
            Some(OsStr::new(&overlong_rt)),
            &sys_run_dir,
            Some(&data_dir),
        );
        assert_eq!(p2_long, Some(sys_run_dir.join("dtnpm.sock")));

        // Missing system dir -> falls back to Priority 3 (<data_dir>/dtnpm.sock).
        let p3 = default_grpc_socket_path_with(None, &missing_sys_dir, Some(&data_dir));
        assert_eq!(p3, Some(data_dir.join("dtnpm.sock")));

        // Regular file at system dir path is not a writable directory -> falls back to Priority 3.
        let file_not_dir = temp.path().join("not-a-dir");
        std::fs::write(&file_not_dir, b"x")?;
        let p3_file = default_grpc_socket_path_with(None, &file_not_dir, Some(&data_dir));
        assert_eq!(p3_file, Some(data_dir.join("dtnpm.sock")));

        // Read-only system dir (0500) falls back to Priority 3 for non-root processes.
        let ro_sys_dir = temp.path().join("ro-sys");
        std::fs::create_dir_all(&ro_sys_dir)?;
        std::fs::set_permissions(&ro_sys_dir, std::fs::Permissions::from_mode(0o500))?;
        let is_writable_ro = is_dir_writable(&ro_sys_dir);
        if !is_writable_ro {
            let p3_ro = default_grpc_socket_path_with(None, &ro_sys_dir, Some(&data_dir));
            assert_eq!(p3_ro, Some(data_dir.join("dtnpm.sock")));
        }
        std::fs::set_permissions(&ro_sys_dir, std::fs::Permissions::from_mode(0o700))?;

        // Priority 3 sun_path length boundary: exact 100 bytes allowed, 101 bytes skipped (None).
        let suffix_len = "/dtnpm.sock".len();
        let exact_dir_str = format!("/{}", "d".repeat(MAX_UNIX_SOCKET_PATH_LEN - suffix_len - 1));
        let exact_dir = PathBuf::from(&exact_dir_str);
        let p3_exact = default_grpc_socket_path_with(None, &missing_sys_dir, Some(&exact_dir));
        assert_eq!(p3_exact, Some(exact_dir.join("dtnpm.sock")));
        assert_eq!(
            p3_exact.as_ref().map(|p| p.as_os_str().len()),
            Some(MAX_UNIX_SOCKET_PATH_LEN)
        );

        let too_long_dir = PathBuf::from(format!(
            "/{}",
            "d".repeat(MAX_UNIX_SOCKET_PATH_LEN - suffix_len)
        ));
        let p3_too_long =
            default_grpc_socket_path_with(None, &missing_sys_dir, Some(&too_long_dir));
        assert_eq!(p3_too_long, None);

        // No Priority 1/2 and empty/None data_dir -> None.
        assert_eq!(
            default_grpc_socket_path_with(None, &missing_sys_dir, None),
            None
        );
        assert_eq!(
            default_grpc_socket_path_with(None, &missing_sys_dir, Some(Path::new(""))),
            None
        );

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_default_grpc_socket_candidates_order() {
        // All set -> XDG_RUNTIME_DIR, /run/dtnpm, XDG_DATA_HOME (ignoring HOME).
        let all = default_grpc_socket_candidates(
            Some(OsStr::new("/run/user/1000")),
            Some(OsStr::new("/srv/data")),
            Some(OsStr::new("/home/op")),
        );
        assert_eq!(
            all,
            vec![
                PathBuf::from("/run/user/1000/dtnpm/dtnpm.sock"),
                PathBuf::from(SYSTEM_GRPC_SOCKET_PATH),
                PathBuf::from("/srv/data/dtnpm/dtnpm.sock"),
            ]
        );

        // Unset or relative XDG_DATA_HOME falls back to $HOME/.local/share/dtnpm/dtnpm.sock.
        let home_fallback = default_grpc_socket_candidates(
            None,
            Some(OsStr::new("relative/data")),
            Some(OsStr::new("/home/op")),
        );
        assert_eq!(
            home_fallback,
            vec![
                PathBuf::from(SYSTEM_GRPC_SOCKET_PATH),
                PathBuf::from("/home/op/.local/share/dtnpm/dtnpm.sock"),
            ]
        );

        // Deduplicates when XDG_RUNTIME_DIR == /run.
        let dedup = default_grpc_socket_candidates(Some(OsStr::new("/run")), None, None);
        assert_eq!(dedup, vec![PathBuf::from(SYSTEM_GRPC_SOCKET_PATH)]);

        // Overlong paths are omitted.
        let overlong = format!("/{}", "x".repeat(MAX_UNIX_SOCKET_PATH_LEN));
        let filtered = default_grpc_socket_candidates(
            Some(OsStr::new(&overlong)),
            Some(OsStr::new(&overlong)),
            Some(OsStr::new("/home/op")),
        );
        assert_eq!(filtered, vec![PathBuf::from(SYSTEM_GRPC_SOCKET_PATH)]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_uds_hygiene_stale_live_non_socket_symlink_and_length() -> anyhow::Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let temp = tempfile::Builder::new().prefix("dtn-").tempdir()?;
        let policy = Arc::new(PolicyEngine::load(None)?);
        let dummy_internal: SocketAddr = "127.0.0.1:0".parse()?;

        // 1. Empty socket_path ("") disables UDS binding cleanly.
        let empty_cancel = CancellationToken::new();
        let empty_cfg = GrpcAuthConfig {
            enabled: false,
            allow_unauthenticated_non_loopback: false,
            socket_path: Some(PathBuf::from("")),
            socket_group: None,
            socket_mode: "0600".to_string(),
            tokens: Vec::new(),
        };
        let bound_empty = GrpcSecurityGateway::start(
            dummy_internal,
            dummy_internal,
            empty_cfg,
            None,
            policy.clone(),
            None,
            empty_cancel.clone(),
        )
        .await?;
        assert_eq!(bound_empty, None);
        empty_cancel.cancel();

        // 2. Overlong socket_path (> 100 bytes) is rejected cleanly.
        let overlong_path = temp.path().join(format!("{}.sock", "s".repeat(100)));
        let long_err = prepare_unix_socket_for_bind(&overlong_path);
        assert!(
            long_err.is_err(),
            "socket path exceeding MAX_UNIX_SOCKET_PATH_LEN must be rejected"
        );

        // 3. Regular file is NEVER unlinked and returns error.
        let regular_path = temp.path().join("regular.sock");
        std::fs::write(&regular_path, b"do-not-delete")?;
        let reg_res = prepare_unix_socket_for_bind(&regular_path);
        assert!(reg_res.is_err(), "regular file must not be overwritten");
        assert_eq!(std::fs::read(&regular_path)?, b"do-not-delete");

        // 4. Directory at socket path is NEVER unlinked and returns error.
        let dir_as_sock = temp.path().join("dir.sock");
        std::fs::create_dir(&dir_as_sock)?;
        let dir_res = prepare_unix_socket_for_bind(&dir_as_sock);
        assert!(dir_res.is_err(), "directory must not be overwritten");
        assert!(dir_as_sock.is_dir());

        // 5. Symlink (even pointing to a stale socket) is NEVER unlinked and returns error.
        let stale_target = temp.path().join("target.sock");
        {
            let _stale_listener = std::os::unix::net::UnixListener::bind(&stale_target)?;
        }
        let symlink_path = temp.path().join("link.sock");
        symlink(&stale_target, &symlink_path)?;
        let link_res = prepare_unix_socket_for_bind(&symlink_path);
        assert!(link_res.is_err(), "symlink must not be unlinked");
        assert!(
            std::fs::symlink_metadata(&symlink_path)?
                .file_type()
                .is_symlink()
        );

        // 6. Missing parent directory is created with 0700; existing parent directory mode is preserved.
        let new_parent = temp.path().join("private-rt");
        let new_sock = new_parent.join("dtnpm.sock");
        let cancel_priv = CancellationToken::new();
        let priv_cfg = GrpcAuthConfig {
            enabled: false,
            allow_unauthenticated_non_loopback: false,
            socket_path: Some(new_sock.clone()),
            socket_group: None,
            socket_mode: "0600".to_string(),
            tokens: Vec::new(),
        };
        let bound_priv = GrpcSecurityGateway::start(
            dummy_internal,
            dummy_internal,
            priv_cfg,
            None,
            policy.clone(),
            None,
            cancel_priv.clone(),
        )
        .await?;
        assert_eq!(bound_priv, Some(new_sock.clone()));
        assert_eq!(
            std::fs::metadata(&new_parent)?.permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&new_sock)?.permissions().mode() & 0o777,
            0o600
        );

        // 7. Active live daemon socket is REFUSED (not hijacked) and stays connectable.
        let hijack_cancel = CancellationToken::new();
        let hijack_cfg = GrpcAuthConfig {
            enabled: false,
            allow_unauthenticated_non_loopback: false,
            socket_path: Some(new_sock.clone()),
            socket_group: None,
            socket_mode: "0600".to_string(),
            tokens: Vec::new(),
        };
        let hijack_res = GrpcSecurityGateway::start(
            dummy_internal,
            dummy_internal,
            hijack_cfg,
            None,
            policy.clone(),
            None,
            hijack_cancel.clone(),
        )
        .await;
        assert!(
            hijack_res.is_err(),
            "binding over an active live daemon socket must fail"
        );
        assert!(
            std::os::unix::net::UnixStream::connect(&new_sock).is_ok(),
            "live daemon socket must remain intact after refused bind"
        );
        hijack_cancel.cancel();
        cancel_priv.cancel();

        // 8. Existing parent directory permissions (0750) are preserved untouched,
        //    and a stale dead socket inside it is cleaned up and rebound.
        let existing_parent = temp.path().join("sys-rt");
        std::fs::create_dir(&existing_parent)?;
        std::fs::set_permissions(&existing_parent, std::fs::Permissions::from_mode(0o750))?;
        let stale_sock = existing_parent.join("dtnpm.sock");
        {
            let _dead_listener = std::os::unix::net::UnixListener::bind(&stale_sock)?;
        }
        assert!(std::os::unix::net::UnixStream::connect(&stale_sock).is_err());

        let cancel_rebind = CancellationToken::new();
        let rebind_cfg = GrpcAuthConfig {
            enabled: false,
            allow_unauthenticated_non_loopback: false,
            socket_path: Some(stale_sock.clone()),
            socket_group: None,
            socket_mode: "0660".to_string(),
            tokens: Vec::new(),
        };
        let rebound = GrpcSecurityGateway::start(
            dummy_internal,
            dummy_internal,
            rebind_cfg,
            None,
            policy,
            None,
            cancel_rebind.clone(),
        )
        .await?;
        assert_eq!(rebound, Some(stale_sock.clone()));
        assert_eq!(
            std::fs::metadata(&existing_parent)?.permissions().mode() & 0o777,
            0o750
        );
        assert!(std::os::unix::net::UnixStream::connect(&stale_sock).is_ok());

        cancel_rebind.cancel();
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_discover_live_grpc_socket_skips_bad_and_picks_first_live() -> anyhow::Result<()> {
        use std::os::unix::fs::symlink;

        let temp = tempfile::Builder::new().prefix("dtn-").tempdir()?;
        let missing_path = temp.path().join("missing.sock");
        let regular_path = temp.path().join("regular.sock");
        std::fs::write(&regular_path, b"not-a-socket")?;

        let stale_path = temp.path().join("stale.sock");
        {
            let _dead = std::os::unix::net::UnixListener::bind(&stale_path)?;
        }

        let live_first = temp.path().join("live1.sock");
        let _listener_first = std::os::unix::net::UnixListener::bind(&live_first)?;

        let symlink_to_live = temp.path().join("symlink.sock");
        symlink(&live_first, &symlink_to_live)?;

        let live_second = temp.path().join("live2.sock");
        let _listener_second = std::os::unix::net::UnixListener::bind(&live_second)?;

        // Only bad candidates -> None.
        let none_found = discover_live_grpc_socket(&[
            missing_path.clone(),
            regular_path.clone(),
            symlink_to_live.clone(),
            stale_path.clone(),
        ]);
        assert_eq!(none_found, None);

        // Mixed candidates -> skips missing, regular, symlink, stale and picks live_first.
        let found = discover_live_grpc_socket(&[
            missing_path,
            regular_path,
            symlink_to_live,
            stale_path,
            live_first.clone(),
            live_second,
        ]);
        assert_eq!(found, Some(live_first));

        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_prepare_grpc_endpoint_auto_discovery_and_precedence() -> anyhow::Result<()> {
        let temp = tempfile::Builder::new().prefix("dtn-").tempdir()?;
        let stale_sock = temp.path().join("stale.sock");
        {
            let _dead = std::os::unix::net::UnixListener::bind(&stale_sock)?;
        }
        let live_sock = temp.path().join("live.sock");

        // 1. Explicit token suppresses auto-discovery.
        let probed = AtomicBool::new(false);
        let (ep_tok, guard_tok) = prepare_grpc_endpoint_with(
            "http://127.0.0.1:50051",
            Some("secret-token"),
            None,
            None,
            None,
            || {
                probed.store(true, Ordering::Relaxed);
                Some(live_sock.clone())
            },
        )?;
        assert!(
            !probed.load(Ordering::Relaxed),
            "token must suppress UDS auto-discovery"
        );
        assert!(guard_tok.is_some());
        assert_ne!(ep_tok, "http://127.0.0.1:50051");
        drop(guard_tok);

        // 2. Environment token suppresses auto-discovery.
        let probed = AtomicBool::new(false);
        let (_ep_env_tok, guard_env_tok) = prepare_grpc_endpoint_with(
            "http://127.0.0.1:50051",
            None,
            None,
            Some("env-secret-token".to_string()),
            None,
            || {
                probed.store(true, Ordering::Relaxed);
                Some(live_sock.clone())
            },
        )?;
        assert!(
            !probed.load(Ordering::Relaxed),
            "DTN_HDY_TOKEN must suppress UDS auto-discovery"
        );
        assert!(guard_env_tok.is_some());
        drop(guard_env_tok);

        // 3. Explicit socket_path and env_socket suppress auto-discovery.
        let probed = AtomicBool::new(false);
        let (_ep_sock, guard_sock) = prepare_grpc_endpoint_with(
            "http://127.0.0.1:50051",
            None,
            Some(&live_sock.to_string_lossy()),
            None,
            None,
            || {
                probed.store(true, Ordering::Relaxed);
                Some(stale_sock.clone())
            },
        )?;
        assert!(
            !probed.load(Ordering::Relaxed),
            "explicit --socket must suppress UDS auto-discovery"
        );
        assert!(guard_sock.is_some());
        drop(guard_sock);

        let probed = AtomicBool::new(false);
        let (_ep_env_sock, guard_env_sock) = prepare_grpc_endpoint_with(
            "http://127.0.0.1:50051",
            None,
            None,
            None,
            Some(live_sock.to_string_lossy().into_owned()),
            || {
                probed.store(true, Ordering::Relaxed);
                Some(stale_sock.clone())
            },
        )?;
        assert!(
            !probed.load(Ordering::Relaxed),
            "DTN_HDY_SOCKET must suppress UDS auto-discovery"
        );
        assert!(guard_env_sock.is_some());
        drop(guard_env_sock);

        // 4. Non-default port suppresses auto-discovery and returns raw TCP endpoint directly.
        let probed = AtomicBool::new(false);
        let (ep_port, guard_port) =
            prepare_grpc_endpoint_with("http://127.0.0.1:41234", None, None, None, None, || {
                probed.store(true, Ordering::Relaxed);
                Some(live_sock.clone())
            })?;
        assert!(
            !probed.load(Ordering::Relaxed),
            "non-default port must suppress UDS auto-discovery"
        );
        assert_eq!(ep_port, "http://127.0.0.1:41234");
        assert!(guard_port.is_none());

        // 5. Non-loopback host and https:// suppress auto-discovery and return raw endpoint directly.
        for non_target in ["http://192.168.1.50:50051", "https://127.0.0.1:50051"] {
            let probed = AtomicBool::new(false);
            let (ep, guard) =
                prepare_grpc_endpoint_with(non_target, None, None, None, None, || {
                    probed.store(true, Ordering::Relaxed);
                    Some(live_sock.clone())
                })?;
            assert!(
                !probed.load(Ordering::Relaxed),
                "endpoint {non_target} must suppress UDS auto-discovery"
            );
            assert_eq!(ep, non_target);
            assert!(guard.is_none());
        }

        // 6. No live socket discovered -> falls back cleanly to raw TCP endpoint.
        let probed = AtomicBool::new(false);
        let (ep_fallback, guard_fallback) =
            prepare_grpc_endpoint_with("http://127.0.0.1:50051", None, None, None, None, || {
                probed.store(true, Ordering::Relaxed);
                None
            })?;
        assert!(
            probed.load(Ordering::Relaxed),
            "default loopback endpoint without token/socket must probe UDS"
        );
        assert_eq!(ep_fallback, "http://127.0.0.1:50051");
        assert!(guard_fallback.is_none());

        // 7. Public prepare_grpc_endpoint also skips discovery for non-default port / remote / token
        //    (verified without mutating process environment).
        if std::env::var_os("DTN_HDY_SOCKET").is_none()
            && std::env::var_os("DTN_HDY_TOKEN").is_none()
        {
            let (pub_port, pub_port_g) =
                prepare_grpc_endpoint("http://127.0.0.1:41234", None, None)?;
            assert_eq!(pub_port, "http://127.0.0.1:41234");
            assert!(pub_port_g.is_none());

            let (pub_remote, pub_remote_g) =
                prepare_grpc_endpoint("http://192.168.1.50:50051", None, None)?;
            assert_eq!(pub_remote, "http://192.168.1.50:50051");
            assert!(pub_remote_g.is_none());
        }

        // 8. End-to-end auto-discovery over a live GrpcSecurityGateway UDS.
        let internal_addr: SocketAddr = "127.0.0.1:0".parse()?;
        let mock_bpa = Arc::new(crate::mock_bpa::MockBpa::new("dtn://autodiscover/"));
        let grpc_cfg = hardy_proto::server::Config {
            address: internal_addr,
            services: vec!["cla".to_string()],
        };
        let grpc_server = hardy_proto::server::GrpcServer::new(&grpc_cfg, mock_bpa)
            .map_err(|e| anyhow::anyhow!("GrpcServer::new failed: {e}"))?;
        let bound_internal = grpc_server.local_addr();
        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();
        let _server_handle = tokio::spawn(async move {
            let _ = grpc_server.serve(cancel_srv).await;
        });

        let policy = Arc::new(PolicyEngine::load(None)?);
        let auth_cfg = GrpcAuthConfig {
            enabled: false,
            allow_unauthenticated_non_loopback: false,
            socket_path: Some(live_sock.clone()),
            socket_group: None,
            socket_mode: "0600".to_string(),
            tokens: Vec::new(),
        };
        GrpcSecurityGateway::start(
            "127.0.0.1:0".parse()?,
            bound_internal,
            auth_cfg,
            Some("AUTO".to_string()),
            policy,
            None,
            cancel.clone(),
        )
        .await?;

        let candidates = vec![stale_sock, live_sock];
        let (discovered_ep, _bridge_guard) =
            prepare_grpc_endpoint_with("http://localhost:50051", None, None, None, None, || {
                discover_live_grpc_socket(&candidates)
            })?;
        assert_ne!(discovered_ep, "http://localhost:50051");
        let remote_bpa = hardy_proto::client::RemoteBpa::new(discovered_ep);
        let cla = Arc::new(crate::NoopSenderCla::default());
        let reg_res = remote_bpa
            .register_cla(
                "auto-uds-cla".to_string(),
                cla,
                None,
                hardy_bpa::cla::ClaInit::default(),
            )
            .await;
        assert!(
            reg_res.is_ok(),
            "auto-discovered UDS CLA registration must succeed: {:?}",
            reg_res
        );

        cancel.cancel();
        Ok(())
    }

    #[tokio::test]
    async fn test_client_bridge_rejects_connections_above_cap() -> anyhow::Result<()> {
        use tokio::io::AsyncReadExt;

        // Live upstream HTTP/2 server so bridge connections complete their upstream handshake
        // and remain open while held by clients.
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        let cancel_up = CancellationToken::new();
        let cancel_up_task = cancel_up.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_up_task.cancelled() => break,
                    Ok((sock, _)) = upstream.accept() => {
                        tokio::spawn(async move {
                            let svc = service_fn(|_req: Request<Incoming>| async {
                                Ok::<_, Infallible>(empty_grpc_error("0", "ok"))
                            });
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(sock), svc)
                                .await;
                        });
                    }
                }
            }
        });

        let (bridge_url, _guard) = prepare_grpc_endpoint_with(
            &format!("http://{upstream_addr}"),
            Some("admin-tok"),
            None,
            None,
            None,
            || None,
        )?;
        let bridge_addr: SocketAddr = bridge_url
            .strip_prefix("http://")
            .ok_or_else(|| anyhow::anyhow!("Expected http:// bridge url, got {bridge_url}"))?
            .parse()?;

        // Hold 16 concurrent HTTP/2 connections open against the loopback bridge.
        let mut held = Vec::with_capacity(16);
        for _ in 0..16 {
            let sock = TcpStream::connect(bridge_addr).await?;
            let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake::<_, Empty<Bytes>>(TokioIo::new(sock))
                .await?;
            let conn_task = tokio::spawn(async move {
                let _ = conn.await;
            });
            held.push((sender, conn_task));
        }

        // The 17th concurrent connection must be rejected immediately by the bridge.
        let mut overflow = TcpStream::connect(bridge_addr).await?;
        let mut buf = [0u8; 16];
        let read_res = tokio::time::timeout(Duration::from_millis(500), overflow.read(&mut buf))
            .await
            .map_err(|_| {
                anyhow::anyhow!("Bridge failed to reject 17th concurrent connection (timed out)")
            })?;
        match read_res {
            Ok(0) | Err(_) => {}
            Ok(n) => anyhow::bail!("Expected rejected connection to close, read {n} bytes"),
        }

        drop(held);
        cancel_up.cancel();
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn test_client_bridge_enforces_same_uid_via_proc_net_tcp() -> anyhow::Result<()> {
        use std::sync::atomic::AtomicUsize;

        // 1. Unit tests for /proc/self/status and /proc/net/tcp parsers.
        assert_eq!(
            parse_proc_self_effective_uid("Name:\ttest\nUid:\t1000\t1001\t1000\t1000\n"),
            Some(1001)
        );
        assert_eq!(parse_proc_self_effective_uid("Name:\ttest\n"), None);

        let local_addr: SocketAddr = "127.0.0.1:50051".parse()?;
        let peer_addr: SocketAddr = "127.0.0.1:45152".parse()?;
        let SocketAddr::V4(local_v4) = local_addr else {
            anyhow::bail!("expected v4");
        };
        let SocketAddr::V4(peer_v4) = peer_addr else {
            anyhow::bail!("expected v4");
        };
        let local_hex = format_proc_net_tcp_addr(local_v4);
        let peer_hex = format_proc_net_tcp_addr(peer_v4);
        let sample_proc = format!(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
               0: {local_hex} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 100\n\
               1: {peer_hex} {local_hex} 06 00000000:00000000 00:00000000 00000000     0        0 0\n\
               2: {peer_hex} {local_hex} 01 00000000:00000000 00:00000000 00000000  2000        0 200\n"
        );
        assert_eq!(
            lookup_proc_net_tcp_peer_uid(&sample_proc, peer_addr, local_addr),
            Some(2000),
            "must match ESTABLISHED row and skip LISTEN/TIME_WAIT"
        );
        assert_eq!(
            lookup_proc_net_tcp_peer_uid("  sl local rem\n", peer_addr, local_addr),
            None,
            "missing socket entry must fail closed"
        );

        // 2. Live bridge with mismatched expected_uid must reject our connection immediately
        //    and NEVER forward requests (or the admin bearer token) to upstream.
        let my_uid = current_effective_uid()
            .ok_or_else(|| anyhow::anyhow!("Failed to read current effective UID"))?;
        let foreign_uid = my_uid.wrapping_add(1);

        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;
        let cancel_up = CancellationToken::new();
        let cancel_up_task = cancel_up.clone();
        let hits_clone = upstream_hits.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel_up_task.cancelled() => break,
                    Ok((sock, _)) = upstream.accept() => {
                        let hits = hits_clone.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |_req: Request<Incoming>| {
                                hits.fetch_add(1, Ordering::SeqCst);
                                async { Ok::<_, Infallible>(empty_grpc_error("0", "ok")) }
                            });
                            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(sock), svc)
                                .await;
                        });
                    }
                }
            }
        });

        let (bridge_url, _guard) = spawn_client_bridge(
            upstream_addr.to_string(),
            None,
            Some("admin-tok".to_string()),
            MAX_CLIENT_BRIDGE_CONNS,
            Duration::from_secs(2),
            foreign_uid,
        )?;
        let bridge_addr: SocketAddr = bridge_url
            .strip_prefix("http://")
            .ok_or_else(|| anyhow::anyhow!("Expected http:// bridge url"))?
            .parse()?;

        let sock = TcpStream::connect(bridge_addr).await?;
        let handshake_res = tokio::time::timeout(
            Duration::from_secs(2),
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake::<_, Empty<Bytes>>(TokioIo::new(sock)),
        )
        .await;
        if let Ok(Ok((mut sender, conn))) = handshake_res {
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let req = Request::builder()
                .method("POST")
                .uri("/cla.Cla/Register")
                .header(header::CONTENT_TYPE, "application/grpc")
                .body(Empty::<Bytes>::new())?;
            let resp_res =
                tokio::time::timeout(Duration::from_secs(1), sender.send_request(req)).await;
            assert!(
                !matches!(resp_res, Ok(Ok(_))),
                "Unauthorized UID peer must not succeed in forwarding a request through the bridge"
            );
        }
        assert_eq!(
            upstream_hits.load(Ordering::SeqCst),
            0,
            "Upstream must never receive a request from a rejected UID peer"
        );

        cancel_up.cancel();
        Ok(())
    }

    #[tokio::test]
    async fn test_client_bridge_closes_silent_idle_peer_after_timeout() -> anyhow::Result<()> {
        use tokio::io::AsyncReadExt;

        let upstream = TcpListener::bind("127.0.0.1:0").await?;
        let upstream_addr = upstream.local_addr()?;

        #[cfg(target_os = "linux")]
        let expected_uid = current_effective_uid()
            .ok_or_else(|| anyhow::anyhow!("Failed to read current effective UID"))?;

        let (bridge_url, _guard) = spawn_client_bridge(
            upstream_addr.to_string(),
            None,
            Some("admin-tok".to_string()),
            MAX_CLIENT_BRIDGE_CONNS,
            Duration::from_millis(120),
            #[cfg(target_os = "linux")]
            expected_uid,
        )?;
        let bridge_addr: SocketAddr = bridge_url
            .strip_prefix("http://")
            .ok_or_else(|| anyhow::anyhow!("Expected http:// bridge url"))?
            .parse()?;

        // Connect and stay completely silent (no HTTP/2 preface): bridge must close it.
        let mut silent = TcpStream::connect(bridge_addr).await?;
        let mut buf = [0u8; 16];
        let res = tokio::time::timeout(Duration::from_secs(1), silent.read(&mut buf))
            .await
            .map_err(|_| anyhow::anyhow!("Silent peer was not closed after handshake timeout"))?;
        match res {
            Ok(0) | Err(_) => {}
            Ok(n) => anyhow::bail!("Expected silent peer to receive EOF/close, got {n} bytes"),
        }

        drop(upstream);
        Ok(())
    }

    #[tokio::test]
    async fn test_failed_register_request_revokes_gate_ticket_immediately() -> anyhow::Result<()> {
        use http_body_util::{BodyExt, Full};

        let mock_bpa = Arc::new(crate::mock_bpa::MockBpa::new("dtn://ticket-leak-test/"));
        let gate = Arc::new(GrpcRegistrationGate::new());
        let guarded_bpa = Arc::new(GuardedBpaRegistration::new(mock_bpa, gate.clone()));
        let grpc_cfg = hardy_proto::server::Config {
            address: "127.0.0.1:0".parse()?,
            services: vec!["cla".to_string()],
        };
        let grpc_server = hardy_proto::server::GrpcServer::new(&grpc_cfg, guarded_bpa)
            .map_err(|e| anyhow::anyhow!("GrpcServer::new failed: {e}"))?;
        let bound_internal = grpc_server.local_addr();
        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();
        let _server_handle = tokio::spawn(async move {
            let _ = grpc_server.serve(cancel_srv).await;
        });

        let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
        let public_addr = probe.local_addr()?;
        drop(probe);

        let policy = Arc::new(PolicyEngine::load(None)?);
        let auth_cfg = GrpcAuthConfig {
            enabled: true,
            allow_unauthenticated_non_loopback: false,
            socket_path: None,
            socket_group: None,
            socket_mode: "0660".to_string(),
            tokens: vec![GrpcTokenEntry {
                name: "adm-cla".to_string(),
                token: "secret-admin-tok".to_string(),
                role: "Admin".to_string(),
            }],
        };

        GrpcSecurityGateway::start_with_gate(
            public_addr,
            bound_internal,
            auth_cfg,
            Some("TEST".to_string()),
            policy,
            None,
            Some(gate),
            cancel.clone(),
        )
        .await?;

        // Send an authenticated /cla.Cla/Register request with a truncated/corrupt protobuf body.
        let tcp = TcpStream::connect(public_addr).await?;
        let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake::<_, Full<Bytes>>(TokioIo::new(tcp))
            .await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // gRPC frame claiming 8 bytes of payload followed by only 3 invalid protobuf bytes.
        let truncated_grpc_body =
            Bytes::from_static(&[0x00, 0x00, 0x00, 0x00, 0x08, 0xFF, 0xFF, 0xFF]);
        let req = Request::builder()
            .method("POST")
            .uri(format!("http://{public_addr}/cla.Cla/Register"))
            .header(header::CONTENT_TYPE, "application/grpc")
            .header(header::TE, "trailers")
            .header(header::AUTHORIZATION, "Bearer secret-admin-tok")
            .body(Full::new(truncated_grpc_body))?;

        let resp = sender.send_request(req).await?;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers().get("grpc-status").is_none(),
            "Expected gateway to authenticate and forward /cla.Cla/Register to upstream, got headers: {:?}",
            resp.headers()
        );
        // Drain response body/trailers so the failed registration stream finishes completely.
        let _ = resp.into_body().collect().await;

        // Immediately attempt a direct unauthenticated CLA registration against bound_internal:
        // the ticket from the failed request MUST already be revoked, NOT consumable for 10s.
        let (bypass_bpa, _guard) =
            create_remote_bpa(&format!("http://{bound_internal}"), None, None)?;
        let cla = Arc::new(crate::NoopSenderCla::default());
        let bypass_res = bypass_bpa
            .register_cla(
                "stolen-ticket-cla".to_string(),
                cla,
                None,
                hardy_bpa::cla::ClaInit::default(),
            )
            .await;
        assert!(
            bypass_res.is_err(),
            "Direct unauthenticated registration on bound_internal must be rejected after failed gateway /cla.Cla/Register, got: {bypass_res:?}"
        );

        cancel.cancel();
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_uds_rejects_invalid_or_revoked_bearer_token_with_unauthenticated()
    -> anyhow::Result<()> {
        let temp_dir = tempfile::tempdir()?;
        let sock_path = temp_dir.path().join("dtnpm-uds-auth.sock");

        let mock_bpa = Arc::new(crate::mock_bpa::MockBpa::new("dtn://uds-failclosed/"));
        let grpc_cfg = hardy_proto::server::Config {
            address: "127.0.0.1:0".parse()?,
            services: vec!["cla".to_string()],
        };
        let grpc_server = hardy_proto::server::GrpcServer::new(&grpc_cfg, mock_bpa)
            .map_err(|e| anyhow::anyhow!("GrpcServer::new failed: {e}"))?;
        let bound_internal = grpc_server.local_addr();
        let cancel = CancellationToken::new();
        let cancel_srv = cancel.clone();
        let _server_handle = tokio::spawn(async move {
            let _ = grpc_server.serve(cancel_srv).await;
        });

        let storage = InternalStorage::new_in_memory()?;
        let (revoked_tok, tok_rec) = storage.create_iam_api_token("revoked-op", "Operator")?;
        assert!(storage.revoke_iam_api_token(&tok_rec.id)?);

        let policy = Arc::new(PolicyEngine::load(None)?);
        let auth_cfg = GrpcAuthConfig {
            enabled: false,
            allow_unauthenticated_non_loopback: false,
            socket_path: Some(sock_path.clone()),
            socket_group: None,
            socket_mode: "0600".to_string(),
            tokens: vec![GrpcTokenEntry {
                name: "valid-op".to_string(),
                token: "valid-op-tok".to_string(),
                role: "Operator".to_string(),
            }],
        };

        GrpcSecurityGateway::start(
            "127.0.0.1:0".parse()?,
            bound_internal,
            auth_cfg,
            Some("UDS".to_string()),
            policy,
            Some(storage),
            cancel.clone(),
        )
        .await?;

        let uds = UnixStream::connect(&sock_path).await?;
        let (mut sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .handshake::<_, Empty<Bytes>>(TokioIo::new(uds))
            .await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let invalid_auth_headers = [
            "Bearer invalid-or-revoked-token".to_string(),
            format!("Bearer {revoked_tok}"),
            "Bearer ".to_string(),
            "Basic dXNlcjpwYXNz".to_string(),
        ];

        for auth_val in invalid_auth_headers {
            let req = Request::builder()
                .method("POST")
                .uri("http://localhost/cla.Cla/Register")
                .header(header::CONTENT_TYPE, "application/grpc")
                .header(header::AUTHORIZATION, &auth_val)
                .body(Empty::<Bytes>::new())?;
            let resp = sender.send_request(req).await?;
            let grpc_status = resp
                .headers()
                .get("grpc-status")
                .and_then(|v| v.to_str().ok());
            assert_eq!(
                grpc_status,
                Some("16"),
                "UDS request with invalid Authorization '{auth_val}' must fail closed with grpc-status 16, got headers: {:?}",
                resp.headers()
            );
        }

        // Control check: UDS request without Authorization header still authenticates as local UDS Admin.
        let req_no_auth = Request::builder()
            .method("POST")
            .uri("http://localhost/cla.Cla/Register")
            .header(header::CONTENT_TYPE, "application/grpc")
            .body(Empty::<Bytes>::new())?;
        let resp_no_auth = sender.send_request(req_no_auth).await?;
        assert_eq!(resp_no_auth.status(), StatusCode::OK);
        assert!(
            resp_no_auth.headers().get("grpc-status").is_none(),
            "UDS request without Authorization header should be forwarded as local UDS Admin"
        );

        cancel.cancel();
        Ok(())
    }
}
