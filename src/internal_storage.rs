//! Persistent storage manager for internal DTN services (`chat`, `files`).
//!
//! Backed by an embedded SQLite database (`services.db`) and raw payload files directory
//! stored in `<data_dir>/internal_services/`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng as ArgonOsRng;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use hardy_async::CancellationToken;
use hardy_bpa::services::StatusNotify;
use hardy_bpv7::status_report::ReasonCode;
use rand::RngCore;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use time::OffsetDateTime;
use tracing::{debug, error, info, warn};

/// Chat message record stored in SQLite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMessage {
    /// Bundle ID / unique key
    pub id: String,
    /// Normalized conversation peer node EID (e.g. "dtn://f4jxq/")
    pub conversation_peer: String,
    /// Transmitting endpoint ID (e.g. "dtn://f4jxq/chat")
    pub sender_eid: String,
    /// Destination endpoint ID (e.g. "dtn://stata/chat")
    pub recipient_eid: String,
    /// Message body (UTF-8 Markdown)
    pub content: String,
    /// Direction: "inbound" | "outbound"
    pub direction: String,
    /// Status: "queued" | "sent" | "received"
    pub status: String,
    /// Whether the message has been read by the operator
    pub is_read: bool,
    /// Whether the message is pinned/protected against lifetime expiration
    #[serde(default)]
    pub is_sticky: bool,
    /// Creation timestamp in milliseconds since epoch
    pub timestamp: i64,
    /// Expiration deadline timestamp in milliseconds (0 if none)
    #[serde(default)]
    pub expiry_timestamp: i64,
    /// RFC 3339 formatted creation date string
    pub created_at: String,
    /// Cryptographic authentication status: "valid" | "invalid" | "missing_key" | "unsigned"
    #[serde(default = "default_auth_status")]
    pub auth_status: String,
    /// Last RFC 9171 status report kind ("received" | "forwarded" | "delivered" | "deleted")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_status: Option<String>,
    /// Last RFC 9171 status report reason code (numeric)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_reason: Option<u64>,
    /// Timestamp (Unix ms) of the last RFC 9171 status report update
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_updated_at: Option<i64>,
}

fn default_auth_status() -> String {
    "unsigned".to_string()
}

/// Conversation summary item for conversations list.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConversationSummary {
    /// Normalized peer EID (e.g. "dtn://f4jxq/")
    pub peer: String,
    /// Callsign extracted from peer if available (e.g. "F4JXQ")
    pub callsign: Option<String>,
    /// Last message content snippet
    pub last_message: String,
    /// Last message direction
    pub last_direction: String,
    /// Last message status
    pub last_status: String,
    /// Last message timestamp in milliseconds
    pub last_timestamp: i64,
    /// Last message RFC 3339 formatted date
    pub last_created_at: String,
    /// Number of unread inbound messages in this conversation
    pub unread_count: u32,
    /// Total number of messages in this conversation
    pub total_messages: u32,
}

/// Metadata record for a bundle received by the `files` service.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileBundleRecord {
    /// Bundle ID / unique key
    pub id: String,
    /// Source endpoint ID (e.g. "dtn://f4jxq/files")
    pub source_eid: String,
    /// Destination endpoint ID (e.g. "dtn://stata/files")
    pub destination_eid: String,
    /// Creation timestamp in milliseconds since epoch
    pub creation_timestamp: i64,
    /// Bundle lifetime in seconds
    pub lifetime_secs: u64,
    /// Expiration timestamp in milliseconds since epoch
    pub expiry_timestamp: i64,
    /// Payload size in bytes
    pub size: u64,
    /// Absolute path to the raw payload file on disk
    #[serde(skip_serializing, default)]
    pub payload_path: String,
    /// Detected MIME type (e.g. "text/markdown", "image/png", "application/octet-stream")
    pub mime_type: String,
    /// Whether the file bundle is pinned/sticky against expiration
    #[serde(default)]
    pub is_sticky: bool,
    /// Whether the bundle has been viewed by the operator
    #[serde(default)]
    pub is_read: bool,
    /// RFC 3339 formatted creation date
    pub created_at: String,
    /// Cryptographic authentication status: "valid" | "invalid" | "missing_key" | "unsigned"
    #[serde(default = "default_auth_status")]
    pub auth_status: String,
    /// Last RFC 9171 status report kind ("received" | "forwarded" | "delivered" | "deleted")
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_status: Option<String>,
    /// Last RFC 9171 status report reason code (numeric)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_reason: Option<u64>,
    /// Timestamp (Unix ms) of the last RFC 9171 status report update
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_updated_at: Option<i64>,
}

/// Registered local operator/administrator account stored in `iam_users`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IamUserRecord {
    pub username: String,
    pub role: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Active web authentication session stored in `iam_sessions`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IamSessionRecord {
    /// Raw opaque session token when returned from [`InternalStorage::create_iam_session`]
    /// (for setting the HTTP cookie once); stored domain-separated SHA-256 hex digest
    /// when loaded from SQLite via [`InternalStorage::get_valid_iam_session`].
    pub session_id: String,
    pub username: String,
    pub role: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_seen_at: i64,
    pub user_agent: Option<String>,
    pub client_ip: Option<String>,
}

/// API / gRPC Bearer token metadata stored in `iam_api_tokens` (without raw secret).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IamApiTokenRecord {
    pub id: String,
    pub name: String,
    pub role: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// Normalizes any peer string into canonical node EID.
/// E.g. "f4jxq" -> "dtn://f4jxq/"
pub fn normalize_peer_node(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return "dtn:none".to_string();
    }

    if let Some(stripped) = trimmed.strip_prefix("ipn:") {
        let parts: Vec<&str> = stripped.split('.').collect();
        if let Some(node) = parts.first() {
            return format!("ipn:{node}.0");
        }
        return trimmed.to_string();
    }

    let without_prefix = if let Some(stripped) = trimmed.strip_prefix("dtn://") {
        stripped
    } else if let Some(stripped) = trimmed.strip_prefix("dtn:") {
        stripped
    } else {
        trimmed
    };

    let node_part = without_prefix.split('/').next().unwrap_or(without_prefix);
    let node_clean = node_part.trim().to_lowercase();
    format!("dtn://{node_clean}/")
}

/// Returns `true` if `source` is the local station's `/chat` endpoint
/// (i.e. `dtn://<local_node>/chat`).
pub fn is_local_chat_source(source: &hardy_bpv7::eid::Eid, local_node_id: &str) -> bool {
    let norm_local = normalize_peer_node(local_node_id);
    let Ok(local_eid) = norm_local.parse::<hardy_bpv7::eid::Eid>() else {
        return false;
    };
    matches!(
        (source, &local_eid),
        (
            hardy_bpv7::eid::Eid::Dtn {
                node_name: src_node,
                service_name: src_service,
            },
            hardy_bpv7::eid::Eid::Dtn {
                node_name: local_node,
                ..
            },
        ) if src_service.as_ref() == "chat" && src_node == local_node
    )
}

impl ChatMessage {
    /// Builds an outbound [`ChatMessage`] from a BPv7 bundle, its decoded text
    /// content, and its authentication status.
    pub fn outbound_from_bundle(
        bundle: &hardy_bpv7::bundle::Bundle,
        content: String,
        auth_status: String,
    ) -> Self {
        let dest_str = bundle.primary.destination.to_string();
        let conversation_peer = normalize_chat_target(&dest_str);

        let dt = bundle
            .primary
            .id
            .timestamp
            .as_datetime()
            .unwrap_or_else(OffsetDateTime::now_utc);
        let created_at = dt
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| dt.to_string());
        let timestamp = i64::try_from(dt.unix_timestamp_nanos() / 1_000_000).unwrap_or(0);
        let clamped_secs = bundle.primary.lifetime.as_secs().min(365 * 86_400);
        let expiry_timestamp = timestamp.saturating_add(
            i64::try_from(clamped_secs)
                .unwrap_or(i64::MAX)
                .saturating_mul(1000),
        );

        Self {
            id: bundle.primary.id.to_key(),
            conversation_peer,
            sender_eid: bundle.primary.id.source.to_string(),
            recipient_eid: dest_str,
            content,
            direction: "outbound".to_string(),
            status: "sent".to_string(),
            is_read: true,
            is_sticky: false,
            timestamp,
            expiry_timestamp,
            created_at,
            auth_status,
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        }
    }
}

/// Parses a raw serialized BPv7 bundle and builds an outbound [`ChatMessage`]
/// if its source EID is the local station's `/chat` endpoint.
pub fn chat_message_from_raw_bundle(raw: &[u8], local_node_id: &str) -> Option<ChatMessage> {
    let parsed = hardy_bpv7::parse::parse(bytes::Bytes::copy_from_slice(raw)).ok()?;
    let source = &parsed.bundle.primary.id.source;
    if !is_local_chat_source(source, local_node_id) {
        return None;
    }

    let payload_bytes = parsed
        .bundle
        .blocks
        .get(&1)
        .and_then(|b| b.payload(&parsed.data))
        .unwrap_or(&[]);
    let content = String::from_utf8_lossy(payload_bytes).into_owned();

    // Only mark as valid when a BIB block explicitly covers payload block #1.
    let has_payload_bib = parsed
        .bibs
        .values()
        .any(|ops| ops.operations().contains_key(&1));
    let auth_status = if has_payload_bib {
        "valid".to_string()
    } else {
        "unsigned".to_string()
    };

    Some(ChatMessage::outbound_from_bundle(
        &parsed.bundle,
        content,
        auth_status,
    ))
}

/// Normalizes a target into a chat service endpoint according to chat rules:
/// - If starting with "dtn://", checks if there is a service component.
///   If no service, appends "/chat".
///   If service is present, preserves it as-is without modification.
/// - If not starting with "dtn://", prepends "dtn://" and appends "/chat".
/// - IPN scheme (e.g. "ipn:1.1") is preserved as-is.
pub fn normalize_chat_target(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return "dtn:none".to_string();
    }

    if trimmed.starts_with("ipn:") {
        return trimmed.to_string();
    }

    if let Some(stripped) = trimmed.strip_prefix("dtn://") {
        let parts: Vec<&str> = stripped
            .split('/')
            .filter(|p| !p.trim().is_empty())
            .collect();
        if parts.is_empty() {
            "dtn://none/chat".to_string()
        } else if parts.len() == 1 {
            // Node name only, no service component: append "/chat"
            format!("dtn://{}/chat", parts[0].to_lowercase())
        } else {
            // Has node name and service component: preserve both, do not modify!
            let node = parts[0].to_lowercase();
            let service = parts[1..].join("/");
            format!("dtn://{node}/{service}")
        }
    } else {
        // Does not start with "dtn://": prepend "dtn://" and append "/chat"
        let clean = trimmed.trim_matches('/').to_lowercase();
        format!("dtn://{clean}/chat")
    }
}

/// Normalizes a target into a chat service endpoint.
/// Alias to [`normalize_chat_target`].
pub fn normalize_chat_endpoint(input: &str) -> String {
    normalize_chat_target(input)
}

/// Normalizes a target into a files service endpoint.
/// E.g. "dtn://f4jxq/" -> "dtn://f4jxq/files"
pub fn normalize_files_endpoint(input: &str) -> String {
    let peer = normalize_peer_node(input);
    if peer.starts_with("ipn:") {
        if let Some(stripped) = peer.strip_suffix(".0") {
            return format!("{stripped}.2");
        }
        return peer;
    }
    format!("{peer}files")
}

/// Extracts a readable callsign from a node EID if possible.
pub fn extract_callsign(peer_eid: &str) -> Option<String> {
    if let Some(stripped) = peer_eid.strip_prefix("dtn://") {
        let node = stripped
            .trim_end_matches('/')
            .split('/')
            .next()
            .unwrap_or("");
        let callsign = node.split('-').next().unwrap_or(node).to_uppercase();
        if !callsign.is_empty() && callsign.chars().all(|c| c.is_alphanumeric()) {
            return Some(callsign);
        }
    }
    None
}

/// Persistent storage manager for station internal services.
#[derive(Clone)]
pub struct InternalStorage {
    conn: Arc<Mutex<Connection>>,
    files_dir: PathBuf,
    db_path: Option<PathBuf>,
    max_storage_bytes: Arc<AtomicU64>,
    _ephemeral_dir: Option<Arc<tempfile::TempDir>>,
}

impl InternalStorage {
    /// Constructs a persistent storage in `<base_dir>/internal_services/` with default 300MB quota.
    pub fn new_disk(base_dir: impl AsRef<Path>) -> anyhow::Result<Self> {
        Self::new_disk_with_quota(base_dir, crate::config::DEFAULT_APP_MAX_STORAGE_BYTES)
    }

    /// Constructs a persistent storage in `<base_dir>/internal_services/` with explicit quota.
    pub fn new_disk_with_quota(
        base_dir: impl AsRef<Path>,
        max_storage_bytes: u64,
    ) -> anyhow::Result<Self> {
        let internal_dir = base_dir.as_ref().join("internal_services");
        let files_dir = internal_dir.join("files");

        std::fs::create_dir_all(&internal_dir)?;
        std::fs::create_dir_all(&files_dir)?;

        let db_path = internal_dir.join("services.db");
        let conn = Connection::open(&db_path)?;
        Self::init_tables(&conn)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            files_dir,
            db_path: Some(db_path),
            max_storage_bytes: Arc::new(AtomicU64::new(max_storage_bytes)),
            _ephemeral_dir: None,
        })
    }

    /// Constructs an in-memory storage with temporary files directory and default 300MB quota.
    pub fn new_in_memory() -> anyhow::Result<Self> {
        Self::new_in_memory_with_quota(crate::config::DEFAULT_APP_MAX_STORAGE_BYTES)
    }

    /// Constructs an in-memory storage with temporary files directory and explicit quota.
    pub fn new_in_memory_with_quota(max_storage_bytes: u64) -> anyhow::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_tables(&conn)?;

        let temp_dir = tempfile::Builder::new()
            .prefix("dtn-ham-internal-")
            .tempdir()?;
        let files_dir = temp_dir.path().join("files");
        std::fs::create_dir_all(&files_dir)?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            files_dir,
            db_path: None,
            max_storage_bytes: Arc::new(AtomicU64::new(max_storage_bytes)),
            _ephemeral_dir: Some(Arc::new(temp_dir)),
        })
    }

    /// Accessor for the files storage payload directory.
    #[must_use]
    pub fn files_dir(&self) -> &Path {
        &self.files_dir
    }

    /// Returns a shared handle to the underlying SQLite connection so WebModules
    /// can execute schema migrations and queries against the same station database.
    #[must_use]
    pub fn connection(&self) -> Arc<Mutex<Connection>> {
        self.conn.clone()
    }

    /// Returns the maximum allowed storage quota in bytes.
    #[must_use]
    pub fn max_storage_bytes(&self) -> u64 {
        self.max_storage_bytes.load(Ordering::Relaxed)
    }

    /// Updates the maximum allowed storage quota in bytes.
    pub fn set_max_storage_bytes(&self, bytes: u64) {
        self.max_storage_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Calculates total storage usage across file payloads in `files_dir` and the SQLite database.
    pub fn current_storage_usage(&self) -> u64 {
        match self.conn.lock() {
            Ok(conn) => self.calculate_storage_usage_with_conn(&conn),
            Err(_) => self.calculate_files_usage(),
        }
    }

    fn calculate_files_usage(&self) -> u64 {
        let mut total: u64 = 0;
        if let Ok(entries) = std::fs::read_dir(&self.files_dir) {
            for entry in entries.flatten() {
                if let Some(meta) = entry.metadata().ok().filter(|m| m.is_file()) {
                    total = total.saturating_add(meta.len());
                }
            }
        }
        total
    }

    fn calculate_storage_usage_with_conn(&self, conn: &Connection) -> u64 {
        let mut total = self.calculate_files_usage();

        if let Some(ref db_path) = self.db_path {
            if let Ok(meta) = std::fs::metadata(db_path) {
                total = total.saturating_add(meta.len());
            }
            let wal = db_path.with_extension("db-wal");
            if let Ok(meta) = std::fs::metadata(&wal) {
                total = total.saturating_add(meta.len());
            }
            let shm = db_path.with_extension("db-shm");
            if let Ok(meta) = std::fs::metadata(&shm) {
                total = total.saturating_add(meta.len());
            }
        } else {
            let page_count: i64 = conn
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .unwrap_or(0);
            let page_size: i64 = conn
                .query_row("PRAGMA page_size", [], |r| r.get(0))
                .unwrap_or(4096);
            total = total.saturating_add((page_count.max(0) as u64) * (page_size.max(0) as u64));
        }

        total
    }

    /// Synchronously ensures storage capacity for `incoming_bytes` under `max_storage_bytes`.
    /// Evicts non-sticky items according to the strict 4-tier LRU cascade:
    ///   Tier 1: Expired chats (non-sticky, oldest first)
    ///   Tier 2: Expired files (non-sticky, oldest first)
    ///   Tier 3: Active chats (non-sticky, oldest first)
    ///   Tier 4: Active files (non-sticky, oldest first)
    ///
    /// Items marked `is_sticky = 1` are never evicted.
    /// If capacity cannot be freed, returns an error rejecting the incoming item.
    pub fn ensure_capacity(&self, incoming_bytes: u64) -> anyhow::Result<()> {
        let max_storage = self.max_storage_bytes();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;

        let mut current = self.calculate_storage_usage_with_conn(&conn);
        if current.saturating_add(incoming_bytes) <= max_storage {
            return Ok(());
        }

        let now_ms = (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;
        let mut evicted_chats: usize = 0;
        let mut evicted_files: usize = 0;

        let tier_queries = [
            // Tier 1: Expired chats
            (
                true,
                "SELECT id, content, '' as payload_path, 0 as size FROM chat_messages WHERE is_sticky = 0 AND expiry_timestamp > 0 AND expiry_timestamp <= ?1 ORDER BY timestamp ASC",
            ),
            // Tier 2: Expired files
            (
                false,
                "SELECT id, '', payload_path, size FROM files_bundles WHERE is_sticky = 0 AND expiry_timestamp > 0 AND expiry_timestamp <= ?1 ORDER BY creation_timestamp ASC",
            ),
            // Tier 3: Valid/active chats
            (
                true,
                "SELECT id, content, '' as payload_path, 0 as size FROM chat_messages WHERE is_sticky = 0 AND (expiry_timestamp = 0 OR expiry_timestamp > ?1) ORDER BY timestamp ASC",
            ),
            // Tier 4: Valid/active files
            (
                false,
                "SELECT id, '', payload_path, size FROM files_bundles WHERE is_sticky = 0 AND (expiry_timestamp = 0 OR expiry_timestamp > ?1) ORDER BY creation_timestamp ASC",
            ),
        ];

        for (is_chat, query_sql) in tier_queries {
            if current.saturating_add(incoming_bytes) <= max_storage {
                break;
            }

            let mut stmt = conn.prepare(query_sql)?;
            let rows: Vec<(String, String, String, u64)> = stmt
                .query_map(params![now_ms], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? as u64))
                })?
                .filter_map(|r| r.ok())
                .collect();

            for (id, content, payload_path, file_size) in rows {
                let freed_bytes: u64 = if is_chat {
                    conn.execute("DELETE FROM chat_messages WHERE id = ?1", params![id])?;
                    evicted_chats += 1;
                    (content.len() + 256) as u64
                } else {
                    let p = Path::new(&payload_path);
                    let actual_size = if p.exists() {
                        let len = p.metadata().map(|m| m.len()).unwrap_or(file_size);
                        let _ = std::fs::remove_file(p);
                        len
                    } else {
                        file_size
                    };
                    conn.execute("DELETE FROM files_bundles WHERE id = ?1", params![id])?;
                    evicted_files += 1;
                    actual_size
                };

                if let Ok(Some(raw_path)) = conn
                    .query_row(
                        "SELECT raw_path FROM retained_bundles WHERE bundle_id = ?1",
                        params![id],
                        |r| r.get::<_, String>(0),
                    )
                    .map(Some)
                    .or_else(|e| {
                        if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
                            Ok(None)
                        } else {
                            Err(e)
                        }
                    })
                {
                    let retained_dir = self.retained_bundles_dir();
                    if let Some(safe_path) = Self::is_safe_retained_path(&retained_dir, &raw_path) {
                        let _ = std::fs::remove_file(safe_path);
                    }
                    let _ = conn.execute(
                        "DELETE FROM retained_bundles WHERE bundle_id = ?1",
                        params![id],
                    );
                }

                current = current.saturating_sub(freed_bytes);
                if current.saturating_add(incoming_bytes) <= max_storage {
                    break;
                }
            }
        }

        // Clean up empty conversation entries if any chats were evicted
        if evicted_chats > 0 {
            let _ = conn.execute(
                "DELETE FROM chat_conversations WHERE peer NOT IN (SELECT DISTINCT conversation_peer FROM chat_messages)",
                [],
            );
        }

        if evicted_chats > 0 || evicted_files > 0 {
            info!(
                "Storage quota eviction: freed space, removed {} chats, {} files (now using {}/{} bytes)",
                evicted_chats, evicted_files, current, max_storage
            );
        }

        if current.saturating_add(incoming_bytes) > max_storage {
            warn!(
                "Storage quota exceeded: current {} bytes + incoming {} bytes > max {} bytes. Sticky data protected. Rejecting incoming bundle.",
                current, incoming_bytes, max_storage
            );
            anyhow::bail!("Storage quota exceeded: cannot store bundle without exceeding limit");
        }

        Ok(())
    }

    fn init_tables(conn: &Connection) -> anyhow::Result<()> {
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS chat_conversations (
                peer TEXT PRIMARY KEY,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS chat_messages (
                id TEXT PRIMARY KEY,
                conversation_peer TEXT NOT NULL,
                sender_eid TEXT NOT NULL,
                recipient_eid TEXT NOT NULL,
                content TEXT NOT NULL,
                direction TEXT NOT NULL CHECK(direction IN ('inbound', 'outbound')),
                status TEXT NOT NULL CHECK(status IN ('queued', 'sent', 'received')),
                is_read INTEGER NOT NULL DEFAULT 0,
                is_sticky INTEGER NOT NULL DEFAULT 0,
                timestamp INTEGER NOT NULL,
                expiry_timestamp INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                auth_status TEXT NOT NULL DEFAULT 'unsigned',
                delivery_status TEXT,
                delivery_reason INTEGER,
                delivery_updated_at INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_chat_peer ON chat_messages(conversation_peer, timestamp);
            CREATE INDEX IF NOT EXISTS idx_chat_expiry ON chat_messages(is_sticky, expiry_timestamp);

            INSERT OR IGNORE INTO chat_conversations (peer, created_at)
            SELECT DISTINCT conversation_peer, created_at FROM chat_messages;

            CREATE TABLE IF NOT EXISTS files_bundles (
                id TEXT PRIMARY KEY,
                source_eid TEXT NOT NULL,
                destination_eid TEXT NOT NULL,
                creation_timestamp INTEGER NOT NULL,
                lifetime_secs INTEGER NOT NULL,
                expiry_timestamp INTEGER NOT NULL,
                size INTEGER NOT NULL,
                payload_path TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                is_sticky INTEGER NOT NULL DEFAULT 0,
                is_read INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                auth_status TEXT NOT NULL DEFAULT 'unsigned',
                delivery_status TEXT,
                delivery_reason INTEGER,
                delivery_updated_at INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_files_created ON files_bundles(creation_timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_files_expiry ON files_bundles(is_sticky, expiry_timestamp);

            CREATE TABLE IF NOT EXISTS iam_users (
                username TEXT PRIMARY KEY,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('Admin', 'Operator')),
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS iam_sessions (
                session_id TEXT PRIMARY KEY,
                username TEXT NOT NULL REFERENCES iam_users(username) ON DELETE CASCADE,
                role TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                user_agent TEXT,
                client_ip TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_iam_sessions_expires ON iam_sessions(expires_at);
            CREATE INDEX IF NOT EXISTS idx_iam_sessions_username ON iam_sessions(username);

            CREATE TABLE IF NOT EXISTS iam_api_tokens (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                token_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('Admin', 'Operator')),
                created_at INTEGER NOT NULL,
                last_used_at INTEGER
            );

            CREATE TABLE IF NOT EXISTS retained_bundles (
                bundle_id TEXT PRIMARY KEY,
                raw_path TEXT NOT NULL,
                size INTEGER NOT NULL,
                expiry_timestamp INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_retained_bundles_expiry ON retained_bundles(expiry_timestamp);
            "#,
        )?;

        let user_version: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if user_version < 1 {
            conn.execute_batch(
                r#"
                -- Migration: convert DTN BPv7 epoch (relative to 2000-01-01) timestamps to Unix epoch (1970-01-01)
                -- 946684800000 ms is the exact offset between 1970-01-01 and 2000-01-01.
                UPDATE chat_messages
                SET timestamp = timestamp + 946684800000,
                    expiry_timestamp = expiry_timestamp + 946684800000
                WHERE timestamp > 0 AND timestamp < 1000000000000;

                -- Migration: fix legacy outbound chat messages that had 24h (86400s) lifetime instead of 1h (3600s)
                UPDATE chat_messages
                SET expiry_timestamp = timestamp + 3600000
                WHERE is_sticky = 0 AND (expiry_timestamp - timestamp) > 3600000;

                UPDATE files_bundles
                SET creation_timestamp = creation_timestamp + 946684800000,
                    expiry_timestamp = expiry_timestamp + 946684800000
                WHERE creation_timestamp > 0 AND creation_timestamp < 1000000000000;

                PRAGMA user_version = 1;
                "#,
            )?;
        }

        if user_version < 2 {
            // Check if column already exists before adding
            let has_chat_auth: bool = conn
                .prepare("PRAGMA table_info(chat_messages)")?
                .query_map([], |row| row.get::<_, String>(1))?
                .any(|col| col.map(|c| c == "auth_status").unwrap_or(false));
            if !has_chat_auth {
                conn.execute(
                    "ALTER TABLE chat_messages ADD COLUMN auth_status TEXT NOT NULL DEFAULT 'unsigned'",
                    [],
                )?;
            }

            let has_files_auth: bool = conn
                .prepare("PRAGMA table_info(files_bundles)")?
                .query_map([], |row| row.get::<_, String>(1))?
                .any(|col| col.map(|c| c == "auth_status").unwrap_or(false));
            if !has_files_auth {
                conn.execute(
                    "ALTER TABLE files_bundles ADD COLUMN auth_status TEXT NOT NULL DEFAULT 'unsigned'",
                    [],
                )?;
            }

            conn.execute_batch("PRAGMA user_version = 2;")?;
        }

        if user_version < 3 {
            let ensure_column = |table: &str, col: &str, def: &str| -> anyhow::Result<()> {
                let pragma = format!("PRAGMA table_info({table})");
                let exists = conn
                    .prepare(&pragma)?
                    .query_map([], |row| row.get::<_, String>(1))?
                    .any(|c| c.map(|name| name == col).unwrap_or(false));
                if !exists {
                    conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {col} {def}"), [])?;
                }
                Ok(())
            };

            for table in ["chat_messages", "files_bundles"] {
                ensure_column(table, "delivery_status", "TEXT")?;
                ensure_column(table, "delivery_reason", "INTEGER")?;
                ensure_column(table, "delivery_updated_at", "INTEGER")?;
            }

            conn.execute_batch("PRAGMA user_version = 3;")?;
        }
        Ok(())
    }

    // =========================================================================
    // Chat Operations
    // =========================================================================

    /// Inserts or replaces a chat message.
    pub fn insert_chat_message(&self, msg: &ChatMessage) -> anyhow::Result<()> {
        let _ = self.insert_chat_message_inner(msg, false)?;
        Ok(())
    }

    /// Alias for insert_chat_message for backwards compatibility.
    pub fn insert_message(&self, msg: &ChatMessage) -> anyhow::Result<()> {
        self.insert_chat_message(msg)
    }

    /// Idempotently inserts a chat message if its bundle ID is not already present.
    /// Returns `true` if a new row was inserted, `false` if it already existed.
    pub fn insert_chat_message_if_absent(&self, msg: &ChatMessage) -> anyhow::Result<bool> {
        self.insert_chat_message_inner(msg, true)
    }

    fn insert_chat_message_inner(
        &self,
        msg: &ChatMessage,
        ignore_if_exists: bool,
    ) -> anyhow::Result<bool> {
        let estimated_size = (msg.content.len() + 256) as u64;
        self.ensure_capacity(estimated_size)?;

        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;

        conn.execute(
            "INSERT OR IGNORE INTO chat_conversations (peer, created_at) VALUES (?1, ?2)",
            params![msg.conversation_peer, msg.created_at],
        )?;

        let sql = if ignore_if_exists {
            r#"
            INSERT OR IGNORE INTO chat_messages (
                id, conversation_peer, sender_eid, recipient_eid, content,
                direction, status, is_read, is_sticky, timestamp, expiry_timestamp, created_at,
                auth_status, delivery_status, delivery_reason, delivery_updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
            "#
        } else {
            r#"
            INSERT OR REPLACE INTO chat_messages (
                id, conversation_peer, sender_eid, recipient_eid, content,
                direction, status, is_read, is_sticky, timestamp, expiry_timestamp, created_at,
                auth_status, delivery_status, delivery_reason, delivery_updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
            "#
        };

        let changed = conn.execute(
            sql,
            params![
                msg.id,
                msg.conversation_peer,
                msg.sender_eid,
                msg.recipient_eid,
                msg.content,
                msg.direction,
                msg.status,
                if msg.is_read { 1 } else { 0 },
                if msg.is_sticky { 1 } else { 0 },
                msg.timestamp,
                msg.expiry_timestamp,
                msg.created_at,
                msg.auth_status,
                msg.delivery_status,
                msg.delivery_reason
                    .map(|r| i64::try_from(r).unwrap_or(i64::MAX)),
                msg.delivery_updated_at,
            ],
        )?;
        Ok(changed > 0)
    }

    /// Explicitly creates and persists a conversation thread even before any message is sent.
    pub fn create_conversation(&self, peer: &str) -> anyhow::Result<ConversationSummary> {
        let canonical = normalize_chat_target(peer);
        let now = OffsetDateTime::now_utc();
        let created_at = now
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| now.to_string());

        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;

        conn.execute(
            "INSERT OR IGNORE INTO chat_conversations (peer, created_at) VALUES (?1, ?2)",
            params![canonical, created_at],
        )?;

        drop(conn);
        self.get_conversation_summary(&canonical)
    }

    /// Returns a single conversation summary for a peer.
    pub fn get_conversation_summary(&self, peer: &str) -> anyhow::Result<ConversationSummary> {
        let canonical = normalize_chat_target(peer);
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;

        let mut stmt = conn.prepare(
            r#"
            SELECT
                c.peer,
                COALESCE(m.content, '') as content,
                COALESCE(m.direction, 'outbound') as direction,
                COALESCE(m.status, 'queued') as status,
                COALESCE(m.timestamp, 0) as timestamp,
                COALESCE(m.created_at, c.created_at) as created_at,
                (SELECT COUNT(*) FROM chat_messages m2 WHERE m2.conversation_peer = c.peer AND m2.is_read = 0 AND m2.direction = 'inbound') as unread,
                (SELECT COUNT(*) FROM chat_messages m3 WHERE m3.conversation_peer = c.peer) as total
            FROM chat_conversations c
            LEFT JOIN chat_messages m ON m.rowid = (
                SELECT MAX(rowid) FROM chat_messages WHERE conversation_peer = c.peer
            )
            WHERE c.peer = ?1
            "#,
        )?;

        let mut rows = stmt.query_map([&canonical], |row| {
            let peer: String = row.get(0)?;
            let last_message: String = row.get(1)?;
            let last_direction: String = row.get(2)?;
            let last_status: String = row.get(3)?;
            let last_timestamp: i64 = row.get(4)?;
            let last_created_at: String = row.get(5)?;
            let unread_count: u32 = row.get(6)?;
            let total_messages: u32 = row.get(7)?;

            Ok(ConversationSummary {
                peer: peer.clone(),
                callsign: Some(peer),
                last_message,
                last_direction,
                last_status,
                last_timestamp,
                last_created_at,
                unread_count,
                total_messages,
            })
        })?;

        if let Some(r) = rows.next() {
            Ok(r?)
        } else {
            let now = OffsetDateTime::now_utc();
            let created_at = now
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| now.to_string());
            Ok(ConversationSummary {
                peer: canonical.clone(),
                callsign: Some(canonical.clone()),
                last_message: String::new(),
                last_direction: "outbound".to_string(),
                last_status: "queued".to_string(),
                last_timestamp: 0,
                last_created_at: created_at,
                unread_count: 0,
                total_messages: 0,
            })
        }
    }

    /// Lists all conversation threads with summaries.
    pub fn list_conversations(&self) -> anyhow::Result<Vec<ConversationSummary>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;

        let mut stmt = conn.prepare(
            r#"
            SELECT
                c.peer,
                COALESCE(m.content, '') as content,
                COALESCE(m.direction, 'outbound') as direction,
                COALESCE(m.status, 'queued') as status,
                COALESCE(m.timestamp, 0) as timestamp,
                COALESCE(m.created_at, c.created_at) as created_at,
                (SELECT COUNT(*) FROM chat_messages m2 WHERE m2.conversation_peer = c.peer AND m2.is_read = 0 AND m2.direction = 'inbound') as unread,
                (SELECT COUNT(*) FROM chat_messages m3 WHERE m3.conversation_peer = c.peer) as total
            FROM chat_conversations c
            LEFT JOIN chat_messages m ON m.rowid = (
                SELECT MAX(rowid) FROM chat_messages WHERE conversation_peer = c.peer
            )
            ORDER BY COALESCE(m.timestamp, 0) DESC, c.created_at DESC
            "#,
        )?;

        let rows = stmt.query_map([], |row| {
            let peer: String = row.get(0)?;
            let last_message: String = row.get(1)?;
            let last_direction: String = row.get(2)?;
            let last_status: String = row.get(3)?;
            let last_timestamp: i64 = row.get(4)?;
            let last_created_at: String = row.get(5)?;
            let unread_count: u32 = row.get(6)?;
            let total_messages: u32 = row.get(7)?;

            Ok(ConversationSummary {
                peer: peer.clone(),
                callsign: Some(peer),
                last_message,
                last_direction,
                last_status,
                last_timestamp,
                last_created_at,
                unread_count,
                total_messages,
            })
        })?;

        let mut convs = Vec::new();
        for r in rows {
            convs.push(r?);
        }
        Ok(convs)
    }

    /// Gets all messages for a specific conversation peer.
    pub fn get_conversation_messages(&self, peer: &str) -> anyhow::Result<Vec<ChatMessage>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let norm = normalize_chat_target(peer);

        let mut stmt = conn.prepare(
            r#"
            SELECT id, conversation_peer, sender_eid, recipient_eid, content,
                   direction, status, is_read, is_sticky, timestamp, expiry_timestamp, created_at,
                   auth_status, delivery_status, delivery_reason, delivery_updated_at
            FROM chat_messages
            WHERE conversation_peer = ?1
            ORDER BY timestamp ASC
            "#,
        )?;

        let rows = stmt.query_map([norm], map_chat_message_row)?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    }

    /// Gets a single chat message by bundle ID.
    pub fn get_chat_message(&self, id: &str) -> anyhow::Result<Option<ChatMessage>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let mut stmt = conn.prepare(
            r#"
            SELECT id, conversation_peer, sender_eid, recipient_eid, content,
                   direction, status, is_read, is_sticky, timestamp, expiry_timestamp, created_at,
                   auth_status, delivery_status, delivery_reason, delivery_updated_at
            FROM chat_messages
            WHERE id = ?1
            "#,
        )?;

        let mut rows = stmt.query_map(params![id], map_chat_message_row)?;
        if let Some(r) = rows.next() {
            Ok(Some(r?))
        } else {
            Ok(None)
        }
    }

    /// Marks all inbound messages from a peer as read.
    pub fn mark_conversation_read(&self, peer: &str) -> anyhow::Result<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let norm = normalize_chat_target(peer);
        let count = conn.execute(
            "UPDATE chat_messages SET is_read = 1 WHERE conversation_peer = ?1 AND is_read = 0",
            params![norm],
        )?;
        Ok(count)
    }

    /// Toggles the sticky retention flag for a chat message.
    pub fn toggle_chat_sticky(&self, id: &str) -> anyhow::Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let current: Option<i64> = conn
            .query_row(
                "SELECT is_sticky FROM chat_messages WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .ok();

        let Some(val) = current else {
            anyhow::bail!("Chat message not found");
        };

        let next = if val == 0 { 1 } else { 0 };
        conn.execute(
            "UPDATE chat_messages SET is_sticky = ?1 WHERE id = ?2",
            params![next, id],
        )?;
        Ok(next != 0)
    }

    // =========================================================================
    // Files Operations
    // =========================================================================

    /// Inserts or replaces a file bundle record.
    pub fn insert_file_bundle(&self, bundle: &FileBundleRecord) -> anyhow::Result<()> {
        let needed_extra = if Path::new(&bundle.payload_path).exists() {
            0
        } else {
            bundle.size
        };
        if needed_extra > 0 {
            self.ensure_capacity(needed_extra)?;
        }

        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        conn.execute(
            r#"
            INSERT OR REPLACE INTO files_bundles (
                id, source_eid, destination_eid, creation_timestamp, lifetime_secs,
                expiry_timestamp, size, payload_path, mime_type, is_sticky, is_read, created_at,
                auth_status, delivery_status, delivery_reason, delivery_updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
            "#,
            params![
                bundle.id,
                bundle.source_eid,
                bundle.destination_eid,
                bundle.creation_timestamp,
                bundle.lifetime_secs as i64,
                bundle.expiry_timestamp,
                bundle.size as i64,
                bundle.payload_path,
                bundle.mime_type,
                if bundle.is_sticky { 1 } else { 0 },
                if bundle.is_read { 1 } else { 0 },
                bundle.created_at,
                bundle.auth_status,
                bundle.delivery_status,
                bundle
                    .delivery_reason
                    .map(|r| i64::try_from(r).unwrap_or(i64::MAX)),
                bundle.delivery_updated_at,
            ],
        )?;
        Ok(())
    }

    /// Lists all file bundle records ordered by newest first.
    pub fn list_file_bundles(&self) -> anyhow::Result<Vec<FileBundleRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let mut stmt = conn.prepare(
            r#"
            SELECT id, source_eid, destination_eid, creation_timestamp, lifetime_secs,
                   expiry_timestamp, size, payload_path, mime_type, is_sticky, is_read, created_at,
                   auth_status, delivery_status, delivery_reason, delivery_updated_at
            FROM files_bundles
            ORDER BY creation_timestamp DESC
            "#,
        )?;

        let rows = stmt.query_map([], map_file_bundle_row)?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r?);
        }
        Ok(list)
    }

    /// Gets a file bundle record by its ID.
    pub fn get_file_bundle(&self, id: &str) -> anyhow::Result<Option<FileBundleRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let mut stmt = conn.prepare(
            r#"
            SELECT id, source_eid, destination_eid, creation_timestamp, lifetime_secs,
                   expiry_timestamp, size, payload_path, mime_type, is_sticky, is_read, created_at,
                   auth_status, delivery_status, delivery_reason, delivery_updated_at
            FROM files_bundles
            WHERE id = ?1
            "#,
        )?;

        let mut rows = stmt.query_map(params![id], map_file_bundle_row)?;

        if let Some(r) = rows.next() {
            Ok(Some(r?))
        } else {
            Ok(None)
        }
    }

    /// Updates RFC 9171 delivery receipt metadata for a chat bundle without altering `status`.
    pub fn update_chat_delivery_status(
        &self,
        bundle_id: &str,
        delivery_status: &str,
        reason_code: u64,
        updated_at_ms: i64,
    ) -> anyhow::Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        update_bundle_delivery_status(
            &conn,
            "chat_messages",
            bundle_id,
            delivery_status,
            reason_code,
            updated_at_ms,
        )
    }

    /// Updates RFC 9171 delivery receipt metadata for a file bundle.
    pub fn update_file_delivery_status(
        &self,
        bundle_id: &str,
        delivery_status: &str,
        reason_code: u64,
        updated_at_ms: i64,
    ) -> anyhow::Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        update_bundle_delivery_status(
            &conn,
            "files_bundles",
            bundle_id,
            delivery_status,
            reason_code,
            updated_at_ms,
        )
    }

    /// Toggles the sticky retention flag for a file bundle.
    pub fn toggle_file_sticky(&self, id: &str) -> anyhow::Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let current: Option<i64> = conn
            .query_row(
                "SELECT is_sticky FROM files_bundles WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .ok();

        let Some(val) = current else {
            anyhow::bail!("File bundle not found");
        };

        let next = if val == 0 { 1 } else { 0 };
        conn.execute(
            "UPDATE files_bundles SET is_sticky = ?1 WHERE id = ?2",
            params![next, id],
        )?;
        Ok(next != 0)
    }

    /// Marks a file bundle as read.
    pub fn mark_file_read(&self, id: &str) -> anyhow::Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        conn.execute(
            "UPDATE files_bundles SET is_read = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    /// Deletes a file bundle and removes its payload file from disk.
    pub fn delete_file_bundle(&self, id: &str) -> anyhow::Result<bool> {
        let record = self.get_file_bundle(id)?;
        let Some(rec) = record else {
            return Ok(false);
        };

        // Attempt payload deletion; ignore if already absent
        let path = Path::new(&rec.payload_path);
        if path.exists()
            && let Err(e) = std::fs::remove_file(path)
        {
            warn!(
                "Failed to remove payload file {} during deletion: {}",
                rec.payload_path, e
            );
        }

        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let count = conn.execute("DELETE FROM files_bundles WHERE id = ?1", params![id])?;
        drop(conn);
        let _ = self.delete_retained_bundle(id);
        Ok(count > 0)
    }

    // =========================================================================
    // Lifetime-Bounded Raw Bundle Retention (for Chat & Files inspection)
    // =========================================================================

    /// Maximum raw BPv7 bundle size retained on disk for post-delivery inspection (16 MiB).
    pub const MAX_RETAINED_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
    /// Default aggregate disk cap for retained raw bundles (64 MiB).
    pub const DEFAULT_MAX_RETAINED_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

    /// Returns the directory where lifetime-bounded raw BPv7 bundles are retained.
    #[must_use]
    pub fn retained_bundles_dir(&self) -> PathBuf {
        self.files_dir
            .parent()
            .unwrap_or(&self.files_dir)
            .join("retained_bundles")
    }

    /// Returns the current Unix timestamp in milliseconds.
    #[must_use]
    pub fn current_unix_ms() -> i64 {
        i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000).unwrap_or(0)
    }

    fn retained_bundle_filename(bundle_id: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bundle_id.as_bytes());
        format!("{}.cbor", hex::encode(hasher.finalize()))
    }

    fn is_safe_retained_path(dir: &Path, raw_path: &str) -> Option<PathBuf> {
        let candidate = Path::new(raw_path);
        if raw_path.is_empty()
            || candidate
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return None;
        }
        let sym_meta = std::fs::symlink_metadata(candidate).ok()?;
        if sym_meta.file_type().is_symlink() || !sym_meta.is_file() {
            return None;
        }
        let canonical_dir = std::fs::canonicalize(dir).ok()?;
        let canonical_path = std::fs::canonicalize(candidate).ok()?;
        if canonical_path.starts_with(&canonical_dir) && canonical_path != canonical_dir {
            Some(canonical_path)
        } else {
            None
        }
    }

    /// Retains a raw BPv7 bundle on disk until `expiry_timestamp` (Unix ms) for post-delivery
    /// inspection in Chat and Files.
    ///
    /// Returns `Ok(false)` if the bundle is empty, exceeds [`Self::MAX_RETAINED_BUNDLE_BYTES`] or
    /// the aggregate retained quota, or has an invalid/expired `expiry_timestamp <= now_ms`.
    pub fn retain_raw_bundle(
        &self,
        bundle_id: &str,
        raw_bytes: &[u8],
        expiry_timestamp: i64,
    ) -> anyhow::Result<bool> {
        let now_ms = Self::current_unix_ms();
        let _ = self.purge_expired_retained_bundles(now_ms);

        if raw_bytes.is_empty() || raw_bytes.len() > Self::MAX_RETAINED_BUNDLE_BYTES {
            return Ok(false);
        }
        // Reject already-expired or unbounded (<= 0) lifetimes so retained bundles always expire.
        if expiry_timestamp <= now_ms {
            return Ok(false);
        }

        let max_total = self
            .max_storage_bytes()
            .min(Self::DEFAULT_MAX_RETAINED_TOTAL_BYTES);
        let incoming_u64 = raw_bytes.len() as u64;
        if incoming_u64 > max_total {
            return Ok(false);
        }

        let dir = self.retained_bundles_dir();
        std::fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }

        let filename = Self::retained_bundle_filename(bundle_id);
        let target_path = dir.join(&filename);
        let nonce = OffsetDateTime::now_utc().unix_timestamp_nanos();
        let tmp_path = dir.join(format!("{filename}.{}.{nonce}.tmp", std::process::id()));

        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            if let Err(e) = file.write_all(raw_bytes).and_then(|()| file.flush()) {
                drop(file);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e.into());
            }
        }
        if let Err(e) = std::fs::rename(&tmp_path, &target_path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e.into());
        }

        let path_str = target_path.to_string_lossy().into_owned();
        let size = i64::try_from(raw_bytes.len()).unwrap_or(i64::MAX);

        let evicted_paths: Vec<String> = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;

            let mut total_used: u64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(size), 0) FROM retained_bundles WHERE bundle_id != ?1",
                    params![bundle_id],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap_or(0)
                .max(0) as u64;

            let mut to_evict_ids = Vec::new();
            let mut to_evict_paths = Vec::new();
            if total_used.saturating_add(incoming_u64) > max_total {
                let mut stmt = conn.prepare(
                    "SELECT bundle_id, raw_path, size FROM retained_bundles WHERE bundle_id != ?1 ORDER BY expiry_timestamp ASC, created_at ASC",
                )?;
                let candidates: Vec<(String, String, i64)> = stmt
                    .query_map(params![bundle_id], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })?
                    .filter_map(|r| r.ok())
                    .collect();
                drop(stmt);

                for (evict_id, evict_path, evict_size) in candidates {
                    if total_used.saturating_add(incoming_u64) <= max_total {
                        break;
                    }
                    to_evict_ids.push(evict_id);
                    to_evict_paths.push(evict_path);
                    total_used = total_used.saturating_sub(evict_size.max(0) as u64);
                }
            }

            for evict_id in &to_evict_ids {
                let _ = conn.execute(
                    "DELETE FROM retained_bundles WHERE bundle_id = ?1",
                    params![evict_id],
                );
            }

            conn.execute(
                r#"
                INSERT INTO retained_bundles (bundle_id, raw_path, size, expiry_timestamp, created_at)
                VALUES (?1, ?2, ?3, ?4, ?5)
                ON CONFLICT(bundle_id) DO UPDATE SET
                    raw_path = excluded.raw_path,
                    size = excluded.size,
                    expiry_timestamp = excluded.expiry_timestamp
                "#,
                params![bundle_id, path_str, size, expiry_timestamp, now_ms],
            )?;

            to_evict_paths
        };

        for evict_path in evicted_paths {
            if let Some(safe_path) = Self::is_safe_retained_path(&dir, &evict_path) {
                let _ = std::fs::remove_file(safe_path);
            }
        }

        Ok(true)
    }

    /// Returns the safe on-disk path of a retained raw bundle if it exists and has not expired.
    ///
    /// Lazily purges expired or missing records.
    pub fn get_retained_raw_bundle(
        &self,
        bundle_id: &str,
        now_ms: i64,
    ) -> anyhow::Result<Option<PathBuf>> {
        let entry: Option<(String, i64)> = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            match conn.query_row(
                "SELECT raw_path, expiry_timestamp FROM retained_bundles WHERE bundle_id = ?1",
                params![bundle_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ) {
                Ok(v) => Some(v),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            }
        };

        let Some((raw_path, expiry_timestamp)) = entry else {
            return Ok(None);
        };

        if expiry_timestamp > 0 && expiry_timestamp <= now_ms {
            let _ = self.delete_retained_bundle(bundle_id);
            return Ok(None);
        }

        let dir = self.retained_bundles_dir();
        if let Some(safe_path) = Self::is_safe_retained_path(&dir, &raw_path) {
            Ok(Some(safe_path))
        } else {
            let _ = self.delete_retained_bundle(bundle_id);
            Ok(None)
        }
    }

    /// Deletes a retained raw bundle file and its database record.
    pub fn delete_retained_bundle(&self, bundle_id: &str) -> anyhow::Result<bool> {
        let (raw_path, deleted) = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            let raw_path: Option<String> = match conn.query_row(
                "SELECT raw_path FROM retained_bundles WHERE bundle_id = ?1",
                params![bundle_id],
                |r| r.get(0),
            ) {
                Ok(p) => Some(p),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            };

            let deleted = conn.execute(
                "DELETE FROM retained_bundles WHERE bundle_id = ?1",
                params![bundle_id],
            )?;
            (raw_path, deleted)
        };

        if let Some(path_str) = raw_path {
            let dir = self.retained_bundles_dir();
            if let Some(safe_path) = Self::is_safe_retained_path(&dir, &path_str) {
                let _ = std::fs::remove_file(safe_path);
            }
        }

        Ok(deleted > 0)
    }

    /// Purges all retained raw bundles whose `expiry_timestamp <= now_ms`.
    pub fn purge_expired_retained_bundles(&self, now_ms: i64) -> anyhow::Result<usize> {
        let (expired_paths, deleted) = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            let mut stmt =
                conn.prepare("SELECT raw_path FROM retained_bundles WHERE expiry_timestamp <= ?1")?;
            let expired_paths: Vec<String> = stmt
                .query_map(params![now_ms], |r| r.get(0))?
                .filter_map(|r| r.ok())
                .collect();
            drop(stmt);

            let deleted = conn.execute(
                "DELETE FROM retained_bundles WHERE expiry_timestamp <= ?1",
                params![now_ms],
            )?;
            (expired_paths, deleted)
        };

        let dir = self.retained_bundles_dir();
        for path_str in &expired_paths {
            if let Some(safe_path) = Self::is_safe_retained_path(&dir, path_str) {
                let _ = std::fs::remove_file(safe_path);
            }
        }

        Ok(deleted)
    }

    /// Returns the number of unread file bundles.
    pub fn count_unread_files(&self) -> anyhow::Result<u32> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM files_bundles WHERE is_read = 0",
            [],
            |r| r.get(0),
        )?;
        Ok(count as u32)
    }

    // =========================================================================
    // Expiration & Cyclic Purge
    // =========================================================================

    /// Computes the next earliest expiration timestamp across non-sticky items.
    /// Returns `None` if no items are scheduled for expiration.
    pub fn get_next_expiration_deadline(&self) -> anyhow::Result<Option<i64>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;

        let min_files: Option<i64> = conn
            .query_row(
                "SELECT MIN(expiry_timestamp) FROM files_bundles WHERE is_sticky = 0 AND expiry_timestamp > 0",
                [],
                |r| r.get(0),
            )
            .ok()
            .flatten();

        let min_chat: Option<i64> = conn
            .query_row(
                "SELECT MIN(expiry_timestamp) FROM chat_messages WHERE is_sticky = 0 AND expiry_timestamp > 0",
                [],
                |r| r.get(0),
            )
            .ok()
            .flatten();

        let min_retained: Option<i64> = conn
            .query_row(
                "SELECT MIN(expiry_timestamp) FROM retained_bundles WHERE expiry_timestamp > 0",
                [],
                |r| r.get(0),
            )
            .ok()
            .flatten();

        let next = [min_files, min_chat, min_retained]
            .into_iter()
            .flatten()
            .min();

        Ok(next)
    }

    /// Purges all non-sticky bundles/messages whose `expiry_timestamp <= now_ms`.
    /// Returns the total number of items deleted.
    ///
    /// Note: Under ADR 16, this is for explicit/manual cleanup only and is not run automatically
    /// in the background; expired items remain stored until LRU quota eviction via `ensure_capacity`.
    pub fn purge_expired(&self, now_ms: i64) -> anyhow::Result<usize> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;

        // 1. Find and remove expired file bundles
        let expired_files: Vec<(String, String)> = {
            let mut files_stmt = conn.prepare(
                "SELECT id, payload_path FROM files_bundles WHERE is_sticky = 0 AND expiry_timestamp > 0 AND expiry_timestamp <= ?1",
            )?;
            files_stmt
                .query_map(params![now_ms], |row| Ok((row.get(0)?, row.get(1)?)))?
                .filter_map(|r| r.ok())
                .collect()
        };

        for (id, path) in &expired_files {
            let p = Path::new(path);
            if p.exists()
                && let Err(e) = std::fs::remove_file(p)
            {
                warn!(
                    "Expiration: failed to delete payload file {} for bundle {}: {}",
                    path, id, e
                );
            }
        }

        let purged_files = conn.execute(
            "DELETE FROM files_bundles WHERE is_sticky = 0 AND expiry_timestamp > 0 AND expiry_timestamp <= ?1",
            params![now_ms],
        )?;

        // 2. Purge expired chat messages
        let purged_chat = conn.execute(
            "DELETE FROM chat_messages WHERE is_sticky = 0 AND expiry_timestamp > 0 AND expiry_timestamp <= ?1",
            params![now_ms],
        )?;
        drop(conn);

        // 3. Purge expired retained raw bundles
        let purged_retained = self.purge_expired_retained_bundles(now_ms).unwrap_or(0);

        let total = purged_files + purged_chat;
        if total > 0 || purged_retained > 0 {
            info!(
                "Expiration reaper: purged {} expired items (files: {}, chat: {}, retained_bundles: {})",
                total, purged_files, purged_chat, purged_retained
            );
        }

        Ok(total)
    }

    // =========================================================================
    // IAM Users, Sessions, and API Tokens
    // =========================================================================

    /// Normalizes a role label (case-insensitive) to `"Admin"` or `"Operator"`.
    pub fn normalize_iam_role(role: &str) -> anyhow::Result<&'static str> {
        match role.trim().to_ascii_lowercase().as_str() {
            "admin" => Ok("Admin"),
            "operator" => Ok("Operator"),
            other => anyhow::bail!("Invalid IAM role '{other}': expected Admin or Operator"),
        }
    }

    fn argon2_hasher() -> Argon2<'static> {
        Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::default())
    }

    fn hash_password(password: &str) -> anyhow::Result<String> {
        if password.is_empty() {
            anyhow::bail!("Password cannot be empty");
        }
        let salt = SaltString::generate(&mut ArgonOsRng);
        let hash = Self::argon2_hasher()
            .hash_password(password.as_bytes(), &salt)
            .map_err(|e| anyhow::anyhow!("Argon2id password hashing failed: {e}"))?
            .to_string();
        Ok(hash)
    }

    /// Domain separator for IAM session token digests stored in `iam_sessions.session_id`.
    const IAM_SESSION_HASH_DOMAIN: &'static [u8] = b"dtnpm-iam-session-v1:";

    fn generate_random_hex_token(byte_len: usize) -> String {
        let mut buf = vec![0u8; byte_len];
        rand::rngs::OsRng.fill_bytes(&mut buf);
        hex::encode(buf)
    }

    fn hash_iam_session_token(raw_token: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(Self::IAM_SESSION_HASH_DOMAIN);
        hasher.update(raw_token.as_bytes());
        hex::encode(hasher.finalize())
    }

    fn dummy_argon2_hash() -> &'static str {
        static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        DUMMY.get_or_init(|| {
            Self::hash_password("dtnpm-dummy-timing-equalizer-secret")
                .unwrap_or_else(|_| String::new())
        })
    }

    /// Creates a new local IAM user or updates an existing user's password and role.
    /// Invalidates all existing sessions for the user within the same transaction.
    pub fn upsert_iam_user(
        &self,
        username: &str,
        password: &str,
        role: &str,
    ) -> anyhow::Result<IamUserRecord> {
        let username = username.trim();
        if username.is_empty() {
            anyhow::bail!("Username cannot be empty");
        }
        let canonical_role = Self::normalize_iam_role(role)?;
        let password_hash = Self::hash_password(password)?;
        let now_secs = OffsetDateTime::now_utc().unix_timestamp();

        let mut conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let tx = conn.transaction()?;

        tx.execute(
            r#"
            INSERT INTO iam_users (username, password_hash, role, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?4)
            ON CONFLICT(username) DO UPDATE SET
                password_hash = excluded.password_hash,
                role = excluded.role,
                updated_at = excluded.updated_at
            "#,
            params![username, password_hash, canonical_role, now_secs],
        )?;

        tx.execute(
            "DELETE FROM iam_sessions WHERE username = ?1",
            params![username],
        )?;

        let record = tx.query_row(
            "SELECT username, role, created_at, updated_at FROM iam_users WHERE username = ?1",
            params![username],
            |r| {
                Ok(IamUserRecord {
                    username: r.get(0)?,
                    role: r.get(1)?,
                    created_at: r.get(2)?,
                    updated_at: r.get(3)?,
                })
            },
        )?;
        tx.commit()?;
        Ok(record)
    }

    /// Updates an existing user's password and invalidates all active sessions for that user.
    pub fn update_iam_user_password(
        &self,
        username: &str,
        new_password: &str,
    ) -> anyhow::Result<bool> {
        let username = username.trim();
        let password_hash = Self::hash_password(new_password)?;
        let now_secs = OffsetDateTime::now_utc().unix_timestamp();

        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;

        let updated = conn.execute(
            "UPDATE iam_users SET password_hash = ?1, updated_at = ?2 WHERE username = ?3",
            params![password_hash, now_secs, username],
        )?;
        if updated > 0 {
            let _ = conn.execute(
                "DELETE FROM iam_sessions WHERE username = ?1",
                params![username],
            );
        }
        Ok(updated > 0)
    }

    /// Lists all configured IAM users without exposing password hashes.
    pub fn list_iam_users(&self) -> anyhow::Result<Vec<IamUserRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT username, role, created_at, updated_at FROM iam_users ORDER BY username ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(IamUserRecord {
                username: r.get(0)?,
                role: r.get(1)?,
                created_at: r.get(2)?,
                updated_at: r.get(3)?,
            })
        })?;
        let mut users = Vec::new();
        for row in rows {
            users.push(row?);
        }
        Ok(users)
    }

    /// Verifies username and password in Argon2id (equalizing timing on missing usernames).
    pub fn verify_iam_user_password(
        &self,
        username: &str,
        password: &str,
    ) -> anyhow::Result<Option<IamUserRecord>> {
        let username = username.trim();
        let fetched: Option<(IamUserRecord, String)> = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            let mut stmt = conn.prepare(
                "SELECT username, role, created_at, updated_at, password_hash FROM iam_users WHERE username = ?1",
            )?;
            let mut rows = stmt.query_map(params![username], |r| {
                Ok((
                    IamUserRecord {
                        username: r.get(0)?,
                        role: r.get(1)?,
                        created_at: r.get(2)?,
                        updated_at: r.get(3)?,
                    },
                    r.get::<_, String>(4)?,
                ))
            })?;
            match rows.next() {
                Some(row) => Some(row?),
                None => None,
            }
        };

        let (user, stored_hash, user_found) = match fetched {
            Some((u, h)) => (Some(u), h, true),
            None => (None, Self::dummy_argon2_hash().to_string(), false),
        };

        if let Ok(parsed_hash) = PasswordHash::new(&stored_hash) {
            let valid = Self::argon2_hasher()
                .verify_password(password.as_bytes(), &parsed_hash)
                .is_ok();
            if valid && user_found {
                return Ok(user);
            }
        }
        Ok(None)
    }

    /// Creates a new CSPRNG-backed opaque session token.
    ///
    /// Only a domain-separated SHA-256 hex digest is persisted in `iam_sessions.session_id`;
    /// the raw unhashed token is returned once in `IamSessionRecord.session_id` so the caller
    /// can issue the HTTP session cookie.
    pub fn create_iam_session(
        &self,
        username: &str,
        role: &str,
        ttl_secs: u64,
        user_agent: Option<&str>,
        client_ip: Option<&str>,
    ) -> anyhow::Result<IamSessionRecord> {
        let canonical_role = Self::normalize_iam_role(role)?;
        let raw_token = Self::generate_random_hex_token(32);
        let session_hash = Self::hash_iam_session_token(&raw_token);
        let now_secs = OffsetDateTime::now_utc().unix_timestamp();
        let expires_at = now_secs.saturating_add(ttl_secs.min(i64::MAX as u64) as i64);

        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let _ = conn.execute(
            "DELETE FROM iam_sessions WHERE expires_at <= ?1",
            params![now_secs],
        );
        conn.execute(
            r#"
            INSERT INTO iam_sessions (session_id, username, role, created_at, expires_at, last_seen_at, user_agent, client_ip)
            VALUES (?1, ?2, ?3, ?4, ?5, ?4, ?6, ?7)
            "#,
            params![
                session_hash,
                username,
                canonical_role,
                now_secs,
                expires_at,
                user_agent,
                client_ip
            ],
        )?;

        Ok(IamSessionRecord {
            session_id: raw_token,
            username: username.to_string(),
            role: canonical_role.to_string(),
            created_at: now_secs,
            expires_at,
            last_seen_at: now_secs,
            user_agent: user_agent.map(str::to_string),
            client_ip: client_ip.map(str::to_string),
        })
    }

    /// Looks up a valid, unexpired session by raw cookie token and updates `last_seen_at`.
    pub fn get_valid_iam_session(
        &self,
        session_id: &str,
    ) -> anyhow::Result<Option<IamSessionRecord>> {
        if session_id.is_empty() {
            return Ok(None);
        }
        let session_hash = Self::hash_iam_session_token(session_id);
        let now_secs = OffsetDateTime::now_utc().unix_timestamp();
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let _ = conn.execute(
            "DELETE FROM iam_sessions WHERE expires_at <= ?1",
            params![now_secs],
        );

        let mut stmt = conn.prepare(
            "SELECT s.session_id, s.username, u.role, s.created_at, s.expires_at, s.last_seen_at, s.user_agent, s.client_ip \
             FROM iam_sessions s \
             INNER JOIN iam_users u ON s.username = u.username \
             WHERE s.session_id = ?1 AND s.expires_at > ?2",
        )?;
        let mut rows = stmt.query_map(params![session_hash, now_secs], |r| {
            Ok(IamSessionRecord {
                session_id: r.get(0)?,
                username: r.get(1)?,
                role: r.get(2)?,
                created_at: r.get(3)?,
                expires_at: r.get(4)?,
                last_seen_at: r.get(5)?,
                user_agent: r.get(6)?,
                client_ip: r.get(7)?,
            })
        })?;
        let Some(row) = rows.next() else {
            return Ok(None);
        };
        let mut session = row?;
        drop(rows);
        drop(stmt);

        let _ = conn.execute(
            "UPDATE iam_sessions SET last_seen_at = ?1 WHERE session_id = ?2",
            params![now_secs, session_hash],
        );
        session.last_seen_at = now_secs;
        Ok(Some(session))
    }

    /// Deletes a session on explicit logout by raw cookie token.
    pub fn delete_iam_session(&self, session_id: &str) -> anyhow::Result<bool> {
        if session_id.is_empty() {
            return Ok(false);
        }
        let session_hash = Self::hash_iam_session_token(session_id);
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let affected = conn.execute(
            "DELETE FROM iam_sessions WHERE session_id = ?1",
            params![session_hash],
        )?;
        Ok(affected > 0)
    }

    /// Creates a new API / gRPC Bearer token and returns `(raw_token, record)`.
    /// Only the SHA-256 hash of `raw_token` is persisted in SQLite.
    pub fn create_iam_api_token(
        &self,
        name: &str,
        role: &str,
    ) -> anyhow::Result<(String, IamApiTokenRecord)> {
        let name = name.trim();
        if name.is_empty() {
            anyhow::bail!("Token name cannot be empty");
        }
        let canonical_role = Self::normalize_iam_role(role)?;
        let id = Self::generate_random_hex_token(8);
        let raw_token = format!("dtnpm_{}", Self::generate_random_hex_token(32));
        let token_hash = hex::encode(Sha256::digest(raw_token.as_bytes()));
        let now_secs = OffsetDateTime::now_utc().unix_timestamp();

        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        conn.execute(
            r#"
            INSERT INTO iam_api_tokens (id, name, token_hash, role, created_at, last_used_at)
            VALUES (?1, ?2, ?3, ?4, ?5, NULL)
            "#,
            params![id, name, token_hash, canonical_role, now_secs],
        )?;

        Ok((
            raw_token,
            IamApiTokenRecord {
                id,
                name: name.to_string(),
                role: canonical_role.to_string(),
                created_at: now_secs,
                last_used_at: None,
            },
        ))
    }

    /// Lists all configured API tokens without exposing hashes.
    pub fn list_iam_api_tokens(&self) -> anyhow::Result<Vec<IamApiTokenRecord>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT id, name, role, created_at, last_used_at FROM iam_api_tokens ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(IamApiTokenRecord {
                id: r.get(0)?,
                name: r.get(1)?,
                role: r.get(2)?,
                created_at: r.get(3)?,
                last_used_at: r.get(4)?,
            })
        })?;
        let mut tokens = Vec::new();
        for row in rows {
            tokens.push(row?);
        }
        Ok(tokens)
    }

    /// Revokes an API token by ID or unique name.
    pub fn revoke_iam_api_token(&self, id_or_name: &str) -> anyhow::Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let affected = conn.execute(
            "DELETE FROM iam_api_tokens WHERE id = ?1 OR name = ?1",
            params![id_or_name.trim()],
        )?;
        Ok(affected > 0)
    }

    /// Verifies a raw Bearer token against stored SHA-256 hashes in constant time.
    pub fn verify_iam_api_token(
        &self,
        raw_token: &str,
    ) -> anyhow::Result<Option<IamApiTokenRecord>> {
        let candidate_hash = hex::encode(Sha256::digest(raw_token.as_bytes()));
        let candidate_bytes = candidate_hash.as_bytes();
        let now_secs = OffsetDateTime::now_utc().unix_timestamp();

        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
        let mut stmt = conn.prepare(
            "SELECT id, name, role, created_at, last_used_at, token_hash FROM iam_api_tokens",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                IamApiTokenRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    role: r.get(2)?,
                    created_at: r.get(3)?,
                    last_used_at: r.get(4)?,
                },
                r.get::<_, String>(5)?,
            ))
        })?;

        let mut matched: Option<IamApiTokenRecord> = None;
        for row in rows {
            let (record, stored_hash) = row?;
            let is_eq = stored_hash.len() == candidate_bytes.len()
                && bool::from(stored_hash.as_bytes().ct_eq(candidate_bytes));
            if is_eq {
                matched = Some(record);
            }
        }
        drop(stmt);

        if let Some(mut rec) = matched {
            let _ = conn.execute(
                "UPDATE iam_api_tokens SET last_used_at = ?1 WHERE id = ?2",
                params![now_secs, rec.id],
            );
            rec.last_used_at = Some(now_secs);
            return Ok(Some(rec));
        }

        Ok(None)
    }
}

/// Spawns the legacy background expiration reaper task that sleeps until the next earliest deadline.
///
/// Deprecated per ADR 16: expired application bundles are retained in SQLite with visual
/// expiration indicators and only evicted synchronously via [`InternalStorage::ensure_capacity`].
#[deprecated(
    note = "Per ADR 16, expired application bundles are retained until LRU quota eviction via InternalStorage::ensure_capacity"
)]
pub fn spawn_expiration_reaper(
    storage: InternalStorage,
    service_tracker: crate::service_tracker::ServiceTracker,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        debug!("Internal services expiration reaper task started");
        loop {
            // Check current time in milliseconds
            let now_ms = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
            let now_ms = now_ms as i64;

            // Purge anything already expired
            match storage.purge_expired(now_ms) {
                Ok(purged) if purged > 0 => {
                    service_tracker.broadcast_bundles_update();
                }
                Err(e) => {
                    error!("Error running expiration purge: {}", e);
                }
                _ => {}
            }

            // Determine sleep duration until next deadline
            let sleep_duration = match storage.get_next_expiration_deadline() {
                Ok(Some(deadline)) => {
                    if deadline <= now_ms {
                        // Expired item present; minimal backoff before purging
                        Duration::from_millis(50)
                    } else {
                        let diff_ms = (deadline - now_ms) as u64;
                        // Cap sleep between 200ms and 1 hour
                        Duration::from_millis(diff_ms.clamp(200, 3600 * 1000))
                    }
                }
                Ok(None) => {
                    // No expiration scheduled; sleep for 10 minutes or until cancelled
                    Duration::from_secs(600)
                }
                Err(e) => {
                    error!("Failed to fetch next expiration deadline: {}", e);
                    Duration::from_secs(30)
                }
            };

            tokio::select! {
                _ = cancel.cancelled() => {
                    debug!("Expiration reaper task cancelled");
                    break;
                }
                _ = tokio::time::sleep(sleep_duration) => {}
            }
        }
    })
}

/// Converts an RFC 9171 [`StatusNotify`] callback payload into `(status_str, reason_code, timestamp_ms)`.
#[must_use]
pub fn status_notify_to_parts(
    kind: StatusNotify,
    reason: ReasonCode,
    timestamp: Option<OffsetDateTime>,
) -> (&'static str, u64, i64) {
    let status_str = match kind {
        StatusNotify::Received => "received",
        StatusNotify::Forwarded => "forwarded",
        StatusNotify::Delivered => "delivered",
        StatusNotify::Deleted => "deleted",
    };
    let reason_u64 = u64::from(reason);
    let ts_ms = i64::try_from(
        timestamp
            .unwrap_or_else(OffsetDateTime::now_utc)
            .unix_timestamp_nanos()
            / 1_000_000,
    )
    .unwrap_or(0);
    (status_str, reason_u64, ts_ms)
}

fn map_chat_message_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChatMessage> {
    Ok(ChatMessage {
        id: row.get(0)?,
        conversation_peer: row.get(1)?,
        sender_eid: row.get(2)?,
        recipient_eid: row.get(3)?,
        content: row.get(4)?,
        direction: row.get(5)?,
        status: row.get(6)?,
        is_read: row.get::<_, i64>(7)? != 0,
        is_sticky: row.get::<_, i64>(8)? != 0,
        timestamp: row.get(9)?,
        expiry_timestamp: row.get(10)?,
        created_at: row.get(11)?,
        auth_status: row
            .get::<_, Option<String>>(12)?
            .unwrap_or_else(default_auth_status),
        delivery_status: row.get(13)?,
        delivery_reason: row
            .get::<_, Option<i64>>(14)?
            .and_then(|v| u64::try_from(v).ok()),
        delivery_updated_at: row.get(15)?,
    })
}

fn map_file_bundle_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FileBundleRecord> {
    Ok(FileBundleRecord {
        id: row.get(0)?,
        source_eid: row.get(1)?,
        destination_eid: row.get(2)?,
        creation_timestamp: row.get(3)?,
        lifetime_secs: row.get::<_, i64>(4)? as u64,
        expiry_timestamp: row.get(5)?,
        size: row.get::<_, i64>(6)? as u64,
        payload_path: row.get(7)?,
        mime_type: row.get(8)?,
        is_sticky: row.get::<_, i64>(9)? != 0,
        is_read: row.get::<_, i64>(10)? != 0,
        created_at: row.get(11)?,
        auth_status: row
            .get::<_, Option<String>>(12)?
            .unwrap_or_else(default_auth_status),
        delivery_status: row.get(13)?,
        delivery_reason: row
            .get::<_, Option<i64>>(14)?
            .and_then(|v| u64::try_from(v).ok()),
        delivery_updated_at: row.get(15)?,
    })
}

fn update_bundle_delivery_status(
    conn: &Connection,
    table: &str,
    bundle_id: &str,
    delivery_status: &str,
    reason_code: u64,
    updated_at_ms: i64,
) -> anyhow::Result<bool> {
    if !matches!(
        delivery_status,
        "received" | "forwarded" | "delivered" | "deleted"
    ) {
        anyhow::bail!("Invalid RFC 9171 delivery status: {delivery_status}");
    }

    let select_sql = format!("SELECT delivery_status FROM {table} WHERE id = ?1");
    let current: Option<Option<String>> = rusqlite::OptionalExtension::optional(conn.query_row(
        &select_sql,
        params![bundle_id],
        |r| r.get(0),
    ))?;
    let Some(existing) = current else {
        return Ok(false);
    };

    if matches!(existing.as_deref(), Some("delivered")) && delivery_status != "delivered" {
        return Ok(false);
    }
    if delivery_status == "received"
        && matches!(
            existing.as_deref(),
            Some("forwarded" | "delivered" | "deleted")
        )
    {
        return Ok(false);
    }

    let reason_i64 = i64::try_from(reason_code).unwrap_or(i64::MAX);
    let update_sql = format!(
        "UPDATE {table} SET delivery_status = ?1, delivery_reason = ?2, delivery_updated_at = ?3 WHERE id = ?4"
    );
    let rows = conn.execute(
        &update_sql,
        params![delivery_status, reason_i64, updated_at_ms, bundle_id],
    )?;
    Ok(rows > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_internal_storage_crud_and_sticky() {
        let storage = InternalStorage::new_in_memory().unwrap();

        // 1. Files CRUD
        let record = FileBundleRecord {
            id: "bundle-file-1".to_string(),
            source_eid: "dtn://f4jxq/files".to_string(),
            destination_eid: "dtn://stata/files".to_string(),
            creation_timestamp: 1000,
            lifetime_secs: 3600,
            expiry_timestamp: 3601000,
            size: 42,
            payload_path: "/tmp/fake_payload.bin".to_string(),
            mime_type: "text/markdown".to_string(),
            is_sticky: false,
            is_read: false,
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };

        storage.insert_file_bundle(&record).unwrap();
        assert_eq!(storage.count_unread_files().unwrap(), 1);

        let list = storage.list_file_bundles().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "bundle-file-1");
        assert!(!list[0].is_sticky);

        // Toggle sticky
        let is_sticky = storage.toggle_file_sticky("bundle-file-1").unwrap();
        assert!(is_sticky);
        let updated = storage.get_file_bundle("bundle-file-1").unwrap().unwrap();
        assert!(updated.is_sticky);

        // Mark read
        storage.mark_file_read("bundle-file-1").unwrap();
        assert_eq!(storage.count_unread_files().unwrap(), 0);

        // Delete
        let deleted = storage.delete_file_bundle("bundle-file-1").unwrap();
        assert!(deleted);
        assert!(storage.get_file_bundle("bundle-file-1").unwrap().is_none());
    }

    #[test]
    fn test_expiration_reaper_purging() {
        let storage = InternalStorage::new_in_memory().unwrap();

        // Expired non-sticky bundle
        let f1 = FileBundleRecord {
            id: "f1".to_string(),
            source_eid: "dtn://f4jxq/files".to_string(),
            destination_eid: "dtn://stata/files".to_string(),
            creation_timestamp: 1000,
            lifetime_secs: 10,
            expiry_timestamp: 1000 + 10 * 1000, // 11000
            size: 10,
            payload_path: "/tmp/non_existent.bin".to_string(),
            mime_type: "text/plain".to_string(),
            is_sticky: false,
            is_read: false,
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };

        // Expired but STICKY bundle (must NOT be deleted)
        let f2 = FileBundleRecord {
            id: "f2".to_string(),
            source_eid: "dtn://f4jxq/files".to_string(),
            destination_eid: "dtn://stata/files".to_string(),
            creation_timestamp: 1000,
            lifetime_secs: 10,
            expiry_timestamp: 1000 + 10 * 1000,
            size: 10,
            payload_path: "/tmp/non_existent2.bin".to_string(),
            mime_type: "text/plain".to_string(),
            is_sticky: true,
            is_read: false,
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };

        // Future non-sticky bundle (expiry = 50000)
        let f3 = FileBundleRecord {
            id: "f3".to_string(),
            source_eid: "dtn://f4jxq/files".to_string(),
            destination_eid: "dtn://stata/files".to_string(),
            creation_timestamp: 1000,
            lifetime_secs: 49,
            expiry_timestamp: 50000,
            size: 10,
            payload_path: "/tmp/non_existent3.bin".to_string(),
            mime_type: "text/plain".to_string(),
            is_sticky: false,
            is_read: false,
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };

        storage.insert_file_bundle(&f1).unwrap();
        storage.insert_file_bundle(&f2).unwrap();
        storage.insert_file_bundle(&f3).unwrap();

        // Earliest deadline should be 11000 (from f1; f2 is sticky so excluded)
        assert_eq!(storage.get_next_expiration_deadline().unwrap(), Some(11000));

        // Purge at t=20000: only f1 should be purged
        let purged = storage.purge_expired(20000).unwrap();
        assert_eq!(purged, 1);

        assert!(storage.get_file_bundle("f1").unwrap().is_none());
        assert!(storage.get_file_bundle("f2").unwrap().is_some()); // sticky kept!
        assert!(storage.get_file_bundle("f3").unwrap().is_some()); // future kept!

        // Next deadline is now 50000 (from f3)
        assert_eq!(storage.get_next_expiration_deadline().unwrap(), Some(50000));
    }

    #[test]
    fn test_degraded_cases() {
        let storage = InternalStorage::new_in_memory().unwrap();

        // 1. Non-existent ID operations should return safe defaults or not panic
        assert_eq!(storage.get_file_bundle("ghost").unwrap(), None);
        assert!(!storage.delete_file_bundle("ghost").unwrap());
        assert!(storage.toggle_file_sticky("ghost").is_err());
        assert!(storage.toggle_chat_sticky("ghost").is_err());

        // 2. Missing payload file during deletion
        let rec = FileBundleRecord {
            id: "missing-file-test".to_string(),
            source_eid: "dtn://f4jxq/files".to_string(),
            destination_eid: "dtn://stata/files".to_string(),
            creation_timestamp: 1000,
            lifetime_secs: 100,
            expiry_timestamp: 101000,
            size: 5,
            payload_path: "/path/that/does/not/exist/ever.bin".to_string(),
            mime_type: "application/octet-stream".to_string(),
            is_sticky: false,
            is_read: false,
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_file_bundle(&rec).unwrap();
        // Deletion must succeed even if physical file is missing
        assert!(storage.delete_file_bundle("missing-file-test").unwrap());

        // 3. Purging missing file does not fail the purge query
        storage.insert_file_bundle(&rec).unwrap();
        let purged = storage.purge_expired(200000).unwrap();
        assert_eq!(purged, 1);
    }

    #[test]
    fn test_dtn_to_unix_epoch_migration_and_persistence() {
        let storage = InternalStorage::new_in_memory().unwrap();

        // Simulate a legacy message stored with DTN BPv7 epoch (relative to 2000-01-01)
        let dtn_ts: i64 = 847_178_744_614;
        let dtn_expiry: i64 = dtn_ts + 86_400_000; // 24h lifetime
        let legacy_msg = ChatMessage {
            id: "legacy-msg-1".to_string(),
            conversation_peer: "dtn://f4jxq/chat".to_string(),
            sender_eid: "dtn://stata/chat".to_string(),
            recipient_eid: "dtn://f4jxq/chat".to_string(),
            content: "Hello legacy!".to_string(),
            direction: "outbound".to_string(),
            status: "sent".to_string(),
            is_read: true,
            is_sticky: false,
            timestamp: dtn_ts,
            expiry_timestamp: dtn_expiry,
            created_at: "2026-11-05T07:25:44Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };

        storage.insert_chat_message(&legacy_msg).unwrap();

        // Re-run init_tables() to simulate server reboot / migration
        {
            let conn = storage.conn.lock().unwrap();
            conn.execute("PRAGMA user_version = 0", []).unwrap();
            InternalStorage::init_tables(&conn).unwrap();
        }

        // Check that timestamp & expiry_timestamp were migrated to Unix epoch (offset +946684800000)
        // and that legacy 24h messages are aligned to 1h lifetime (3600000 ms)
        let msgs = storage
            .get_conversation_messages("dtn://f4jxq/chat")
            .unwrap();
        assert_eq!(msgs.len(), 1);
        let expected_unix_ts = dtn_ts + 946_684_800_000;
        let expected_unix_expiry = expected_unix_ts + 3_600_000;
        assert_eq!(msgs[0].timestamp, expected_unix_ts);
        assert_eq!(msgs[0].expiry_timestamp, expected_unix_expiry);

        // At current time (which is less than expected_unix_expiry), purge_expired must NOT delete it
        let current_now_ms = expected_unix_ts + 10_000;
        let purged = storage.purge_expired(current_now_ms).unwrap();
        assert_eq!(purged, 0);

        let msgs_after = storage
            .get_conversation_messages("dtn://f4jxq/chat")
            .unwrap();
        assert_eq!(msgs_after.len(), 1);

        // Once expiry passes, purge_expired deletes it
        let future_now_ms = expected_unix_expiry + 1000;
        let purged = storage.purge_expired(future_now_ms).unwrap();
        assert_eq!(purged, 1);

        let msgs_expired = storage
            .get_conversation_messages("dtn://f4jxq/chat")
            .unwrap();
        assert_eq!(msgs_expired.len(), 0);
    }

    #[test]
    fn test_legacy_24h_outbound_chat_migration() {
        let storage = InternalStorage::new_in_memory().unwrap();

        let now_ms = 1_793_863_544_614_i64; // Unix epoch ms
        let old_24h_expiry = now_ms + 86_400_000; // 24h

        let outbound_msg = ChatMessage {
            id: "outbound-legacy-24h".to_string(),
            conversation_peer: "dtn://stata/chat".to_string(),
            sender_eid: "dtn://station/chat".to_string(),
            recipient_eid: "dtn://stata/chat".to_string(),
            content: "Outbound message from yesterday".to_string(),
            direction: "outbound".to_string(),
            status: "sent".to_string(),
            is_read: true,
            is_sticky: false,
            timestamp: now_ms,
            expiry_timestamp: old_24h_expiry,
            created_at: "2026-11-05T08:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };

        // Sticky message should NOT be modified even if > 3600s
        let sticky_msg = ChatMessage {
            id: "outbound-sticky".to_string(),
            conversation_peer: "dtn://stata/chat".to_string(),
            sender_eid: "dtn://station/chat".to_string(),
            recipient_eid: "dtn://stata/chat".to_string(),
            content: "Sticky message".to_string(),
            direction: "outbound".to_string(),
            status: "sent".to_string(),
            is_read: true,
            is_sticky: true,
            timestamp: now_ms,
            expiry_timestamp: old_24h_expiry,
            created_at: "2026-11-05T08:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };

        storage.insert_chat_message(&outbound_msg).unwrap();
        storage.insert_chat_message(&sticky_msg).unwrap();

        // Run migration via init_tables with user_version = 0
        {
            let conn = storage.conn.lock().unwrap();
            conn.execute("PRAGMA user_version = 0", []).unwrap();
            InternalStorage::init_tables(&conn).unwrap();
        }

        let msgs = storage
            .get_conversation_messages("dtn://stata/chat")
            .unwrap();
        let normal = msgs.iter().find(|m| m.id == "outbound-legacy-24h").unwrap();
        let sticky = msgs.iter().find(|m| m.id == "outbound-sticky").unwrap();

        // The non-sticky message should have been clamped to timestamp + 3600s (3600000ms)
        assert_eq!(normal.expiry_timestamp, now_ms + 3_600_000);
        // The sticky message should have kept its original expiry
        assert_eq!(sticky.expiry_timestamp, old_24h_expiry);

        // Advance time to 1 hour and 1 second after message creation:
        // the normal message must be purged, while sticky remains!
        let purge_time = now_ms + 3_601_000;
        let purged = storage.purge_expired(purge_time).unwrap();
        assert_eq!(purged, 1);

        let remaining = storage
            .get_conversation_messages("dtn://stata/chat")
            .unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, "outbound-sticky");

        // Now test that modern messages with 72h or 1 week (604800s) lifetime
        // are PRESERVED and NOT clamped on subsequent server restarts (user_version >= 1)
        let week_secs = 604_800_i64; // 1 week
        let week_msg = ChatMessage {
            id: "outbound-1week".to_string(),
            conversation_peer: "dtn://stata/chat".to_string(),
            sender_eid: "dtn://station/chat".to_string(),
            recipient_eid: "dtn://stata/chat".to_string(),
            content: "Message for the whole week".to_string(),
            direction: "outbound".to_string(),
            status: "sent".to_string(),
            is_read: true,
            is_sticky: false,
            timestamp: now_ms,
            expiry_timestamp: now_ms + (week_secs * 1000),
            created_at: "2026-11-05T08:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_chat_message(&week_msg).unwrap();

        // Server restarts and re-runs init_tables (user_version is already 1)
        {
            let conn = storage.conn.lock().unwrap();
            InternalStorage::init_tables(&conn).unwrap();
        }

        let week_fetched = storage
            .get_conversation_messages("dtn://stata/chat")
            .unwrap();
        let week_found = week_fetched
            .iter()
            .find(|m| m.id == "outbound-1week")
            .unwrap();
        assert_eq!(
            week_found.expiry_timestamp,
            now_ms + (week_secs * 1000),
            "1-week message expiry must remain unchanged across server restarts"
        );
    }

    #[test]
    fn test_storage_quota_and_eviction_cascade() {
        let storage = InternalStorage::new_in_memory().unwrap();
        let now_ms = (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;

        // 1. Setup items across all 4 tiers + sticky
        // Sticky items
        let c_stk = ChatMessage {
            id: "c_stk".to_string(),
            conversation_peer: "dtn://peer/chat".to_string(),
            sender_eid: "dtn://stata/chat".to_string(),
            recipient_eid: "dtn://peer/chat".to_string(),
            content: "Sticky chat message".to_string(),
            direction: "outbound".to_string(),
            status: "sent".to_string(),
            is_read: true,
            is_sticky: true,
            timestamp: now_ms,
            expiry_timestamp: now_ms + 10000,
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_chat_message(&c_stk).unwrap();

        let f_stk_path = storage.files_dir().join("stk.bin");
        std::fs::write(&f_stk_path, vec![0xAA; 1000]).unwrap();
        let f_stk = FileBundleRecord {
            id: "f_stk".to_string(),
            source_eid: "dtn://peer/files".to_string(),
            destination_eid: "dtn://stata/files".to_string(),
            creation_timestamp: now_ms,
            lifetime_secs: 10,
            expiry_timestamp: now_ms - 5000, // expired, but sticky!
            size: 1000,
            payload_path: f_stk_path.to_string_lossy().to_string(),
            mime_type: "application/octet-stream".to_string(),
            is_sticky: true,
            is_read: false,
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_file_bundle(&f_stk).unwrap();

        // Tier 1: Expired chat (timestamp = 100)
        let c_exp = ChatMessage {
            id: "c_exp".to_string(),
            conversation_peer: "dtn://peer/chat".to_string(),
            sender_eid: "dtn://peer/chat".to_string(),
            recipient_eid: "dtn://stata/chat".to_string(),
            content: "Expired chat message".to_string(),
            direction: "inbound".to_string(),
            status: "received".to_string(),
            is_read: true,
            is_sticky: false,
            timestamp: 100,
            expiry_timestamp: now_ms - 1000, // expired!
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_chat_message(&c_exp).unwrap();

        // Tier 2: Expired file (creation_timestamp = 200)
        let f_exp_path = storage.files_dir().join("exp.bin");
        std::fs::write(&f_exp_path, vec![0xBB; 1000]).unwrap();
        let f_exp = FileBundleRecord {
            id: "f_exp".to_string(),
            source_eid: "dtn://peer/files".to_string(),
            destination_eid: "dtn://stata/files".to_string(),
            creation_timestamp: 200,
            lifetime_secs: 10,
            expiry_timestamp: now_ms - 1000, // expired!
            size: 1000,
            payload_path: f_exp_path.to_string_lossy().to_string(),
            mime_type: "application/octet-stream".to_string(),
            is_sticky: false,
            is_read: false,
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_file_bundle(&f_exp).unwrap();

        // Tier 3: Active chat (timestamp = 300)
        let c_act = ChatMessage {
            id: "c_act".to_string(),
            conversation_peer: "dtn://peer/chat".to_string(),
            sender_eid: "dtn://peer/chat".to_string(),
            recipient_eid: "dtn://stata/chat".to_string(),
            content: "Active chat message".to_string(),
            direction: "inbound".to_string(),
            status: "received".to_string(),
            is_read: true,
            is_sticky: false,
            timestamp: 300,
            expiry_timestamp: now_ms + 100000, // valid/active
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_chat_message(&c_act).unwrap();

        // Tier 4: Active file (creation_timestamp = 400)
        let f_act_path = storage.files_dir().join("act.bin");
        std::fs::write(&f_act_path, vec![0xCC; 1000]).unwrap();
        let f_act = FileBundleRecord {
            id: "f_act".to_string(),
            source_eid: "dtn://peer/files".to_string(),
            destination_eid: "dtn://stata/files".to_string(),
            creation_timestamp: 400,
            lifetime_secs: 100,
            expiry_timestamp: now_ms + 100000, // valid/active
            size: 1000,
            payload_path: f_act_path.to_string_lossy().to_string(),
            mime_type: "application/octet-stream".to_string(),
            is_sticky: false,
            is_read: false,
            created_at: "2026-11-05T00:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_file_bundle(&f_act).unwrap();

        // All 6 items currently exist
        assert_eq!(storage.list_file_bundles().unwrap().len(), 3);
        assert_eq!(
            storage
                .get_conversation_messages("dtn://peer/chat")
                .unwrap()
                .len(),
            3
        );

        let initial_usage = storage.current_storage_usage();
        assert!(initial_usage >= 3000); // at least the 3x 1000B files

        // Step 1: Set quota to initial_usage and request 200 bytes.
        // Tier 1 (c_exp, ~276 bytes) must be evicted, satisfying the 200 bytes.
        storage.set_max_storage_bytes(initial_usage);
        storage.ensure_capacity(200).unwrap();

        // Tier 1 (c_exp) should be evicted first!
        let remaining_msgs = storage
            .get_conversation_messages("dtn://peer/chat")
            .unwrap();
        assert!(
            remaining_msgs.iter().all(|m| m.id != "c_exp"),
            "Tier 1 (expired chat) must be evicted first"
        );
        assert!(remaining_msgs.iter().any(|m| m.id == "c_stk"));
        assert!(remaining_msgs.iter().any(|m| m.id == "c_act"));
        // Tier 2 file f_exp must still be present!
        assert!(storage.get_file_bundle("f_exp").unwrap().is_some());

        // Step 2: Request 800 more bytes, forcing eviction of Tier 2 (f_exp, 1000 bytes)
        let usage_after_t1 = storage.current_storage_usage();
        storage.set_max_storage_bytes(usage_after_t1);
        storage.ensure_capacity(800).unwrap();

        // Tier 2 (f_exp) must be evicted next and its file removed from disk
        assert!(storage.get_file_bundle("f_exp").unwrap().is_none());
        assert!(
            !f_exp_path.exists(),
            "f_exp payload file must be removed from disk"
        );
        // Sticky and active files remain
        assert!(storage.get_file_bundle("f_stk").unwrap().is_some());
        assert!(storage.get_file_bundle("f_act").unwrap().is_some());
        // Active chat c_act must still be present!
        let msgs_after_t2 = storage
            .get_conversation_messages("dtn://peer/chat")
            .unwrap();
        assert!(msgs_after_t2.iter().any(|m| m.id == "c_act"));

        // Step 3: Request 200 more bytes, forcing eviction of Tier 3 (c_act, ~276 bytes)
        let usage_after_t2 = storage.current_storage_usage();
        storage.set_max_storage_bytes(usage_after_t2);
        storage.ensure_capacity(200).unwrap();

        let msgs_after_t3 = storage
            .get_conversation_messages("dtn://peer/chat")
            .unwrap();
        assert!(msgs_after_t3.iter().all(|m| m.id != "c_act"));
        assert!(msgs_after_t3.iter().any(|m| m.id == "c_stk")); // Sticky kept!
        // Tier 4 file f_act must still be present!
        assert!(storage.get_file_bundle("f_act").unwrap().is_some());

        // Step 4: Request 800 more bytes, forcing eviction of Tier 4 (f_act, 1000 bytes)
        let usage_after_t3 = storage.current_storage_usage();
        storage.set_max_storage_bytes(usage_after_t3);
        storage.ensure_capacity(800).unwrap();

        assert!(storage.get_file_bundle("f_act").unwrap().is_none());
        assert!(
            !f_act_path.exists(),
            "f_act payload file must be removed from disk"
        );
        // Sticky file STILL preserved!
        assert!(storage.get_file_bundle("f_stk").unwrap().is_some());
        assert!(
            f_stk_path.exists(),
            "f_stk payload file must NOT be removed (sticky)"
        );

        // Step 5: Now only sticky items remain (c_stk and f_stk).
        // If quota is exceeded and only sticky items remain, ensure_capacity MUST fail!
        let usage_only_sticky = storage.current_storage_usage();
        storage.set_max_storage_bytes(usage_only_sticky);
        let res = storage.ensure_capacity(1000);
        assert!(
            res.is_err(),
            "Must reject incoming bundle when all remaining items are sticky"
        );
    }

    #[test]
    fn test_iam_users_sessions_and_tokens() {
        let storage = InternalStorage::new_in_memory().unwrap();

        // 1. Create and list users
        let u1 = storage
            .upsert_iam_user("f4jxq", "SecretRadio!42", "admin")
            .unwrap();
        assert_eq!(u1.username, "f4jxq");
        assert_eq!(u1.role, "Admin");

        let u2 = storage
            .upsert_iam_user("f4abc", "OperatorPass!1", "Operator")
            .unwrap();
        assert_eq!(u2.role, "Operator");

        let users = storage.list_iam_users().unwrap();
        assert_eq!(users.len(), 2);

        // Invalid role fails cleanly
        assert!(storage.upsert_iam_user("bad", "pass", "Superuser").is_err());

        // 2. Password verification (valid, wrong password, unknown user)
        assert_eq!(
            storage
                .verify_iam_user_password("f4jxq", "SecretRadio!42")
                .unwrap()
                .unwrap()
                .username,
            "f4jxq"
        );
        assert!(
            storage
                .verify_iam_user_password("f4jxq", "WrongPassword")
                .unwrap()
                .is_none()
        );
        assert!(
            storage
                .verify_iam_user_password("unknown_callsign", "SecretRadio!42")
                .unwrap()
                .is_none()
        );

        // 3. Sessions + password change invalidation + logout
        let sess = storage
            .create_iam_session("f4jxq", "Admin", 3600, Some("TestUA"), Some("127.0.0.1"))
            .unwrap();
        assert_eq!(sess.session_id.len(), 64);
        assert!(
            storage
                .get_valid_iam_session(&sess.session_id)
                .unwrap()
                .is_some()
        );

        // Updating password must invalidate active sessions
        assert!(
            storage
                .update_iam_user_password("f4jxq", "NewSecret!99")
                .unwrap()
        );
        assert!(
            storage
                .get_valid_iam_session(&sess.session_id)
                .unwrap()
                .is_none()
        );
        assert!(
            storage
                .verify_iam_user_password("f4jxq", "NewSecret!99")
                .unwrap()
                .is_some()
        );

        // Explicit session delete
        let sess2 = storage
            .create_iam_session("f4abc", "Operator", 3600, None, None)
            .unwrap();
        assert!(storage.delete_iam_session(&sess2.session_id).unwrap());
        assert!(
            storage
                .get_valid_iam_session(&sess2.session_id)
                .unwrap()
                .is_none()
        );

        // 4. API tokens create, constant-time verify, list, revoke
        let (raw_tok, tok_rec) = storage
            .create_iam_api_token("ltp-kiss", "Operator")
            .unwrap();
        assert!(raw_tok.starts_with("dtnpm_"));
        assert_eq!(storage.list_iam_api_tokens().unwrap().len(), 1);
        assert_eq!(
            storage.verify_iam_api_token(&raw_tok).unwrap().unwrap().id,
            tok_rec.id
        );
        assert!(
            storage
                .verify_iam_api_token("dtnpm_invalidtoken")
                .unwrap()
                .is_none()
        );
        assert!(storage.revoke_iam_api_token(&tok_rec.id).unwrap());
        assert!(storage.verify_iam_api_token(&raw_tok).unwrap().is_none());
    }

    #[test]
    fn test_iam_session_tokens_are_hashed_before_sqlite_storage() -> anyhow::Result<()> {
        let storage = InternalStorage::new_in_memory()?;
        storage.upsert_iam_user("f4jxq", "SecretRadio!42", "Admin")?;

        let created = storage.create_iam_session(
            "f4jxq",
            "Admin",
            3600,
            Some("TestUA"),
            Some("127.0.0.1"),
        )?;
        let raw_token = &created.session_id;
        assert_eq!(raw_token.len(), 64);

        let expected_hash = hex::encode(Sha256::digest(
            format!("dtnpm-iam-session-v1:{raw_token}").as_bytes(),
        ));
        let plain_sha256 = hex::encode(Sha256::digest(raw_token.as_bytes()));
        assert_eq!(
            InternalStorage::hash_iam_session_token(raw_token),
            expected_hash
        );
        assert_ne!(expected_hash, *raw_token);
        assert_ne!(expected_hash, plain_sha256);

        // Verify the value persisted in SQLite is the domain-separated digest, not the raw token.
        let stored_session_id: String = {
            let conn = storage
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            let stored: String = conn.query_row(
                "SELECT session_id FROM iam_sessions WHERE username = ?1",
                params!["f4jxq"],
                |r| r.get(0),
            )?;
            // Backdate last_seen_at so we can confirm get_valid_iam_session touches the hashed row.
            conn.execute(
                "UPDATE iam_sessions SET last_seen_at = 1 WHERE session_id = ?1",
                params![&stored],
            )?;
            stored
        };
        assert_ne!(stored_session_id, *raw_token);
        assert_eq!(stored_session_id, expected_hash);

        // Lookup succeeds with the raw token and returns the stored hash (not re-exposing raw token).
        let fetched = storage
            .get_valid_iam_session(raw_token)?
            .ok_or_else(|| anyhow::anyhow!("Expected valid session for raw token"))?;
        assert_eq!(fetched.username, "f4jxq");
        assert_eq!(fetched.role, "Admin");
        assert_eq!(fetched.session_id, expected_hash);
        assert_ne!(fetched.session_id, *raw_token);
        assert!(fetched.last_seen_at >= created.created_at);

        // Confirm last_seen_at was actually updated in SQLite.
        let persisted_last_seen: i64 = {
            let conn = storage
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            conn.query_row(
                "SELECT last_seen_at FROM iam_sessions WHERE session_id = ?1",
                params![&stored_session_id],
                |r| r.get(0),
            )?
        };
        assert!(persisted_last_seen >= created.created_at);

        // Presenting the stored hash directly or an empty string must NOT authenticate.
        assert!(storage.get_valid_iam_session(&stored_session_id)?.is_none());
        assert!(storage.get_valid_iam_session("")?.is_none());

        // Attempting to delete using the stored hash directly or empty string must NOT delete the row.
        assert!(!storage.delete_iam_session(&stored_session_id)?);
        assert!(!storage.delete_iam_session("")?);
        assert!(storage.get_valid_iam_session(raw_token)?.is_some());

        // Deleting with the raw token removes the persisted row cleanly.
        assert!(storage.delete_iam_session(raw_token)?);
        assert!(!storage.delete_iam_session(raw_token)?);
        assert!(storage.get_valid_iam_session(raw_token)?.is_none());

        let remaining_rows: i64 = {
            let conn = storage
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            conn.query_row("SELECT COUNT(*) FROM iam_sessions", [], |r| r.get(0))?
        };
        assert_eq!(remaining_rows, 0);

        // Expired session cannot be looked up even with the raw token.
        let expired = storage.create_iam_session("f4jxq", "Admin", 0, None, None)?;
        assert!(
            storage
                .get_valid_iam_session(&expired.session_id)?
                .is_none()
        );

        Ok(())
    }

    #[test]
    fn test_user_version_3_delivery_status_migration_and_progression() {
        let tmp = tempfile::tempdir().unwrap();
        let internal_dir = tmp.path().join("internal_services");
        let files_dir = internal_dir.join("files");
        std::fs::create_dir_all(&files_dir).unwrap();
        let db_path = internal_dir.join("services.db");

        // 1. Seed a legacy PRAGMA user_version = 2 SQLite DB without delivery_* columns
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE chat_conversations (peer TEXT PRIMARY KEY, created_at TEXT NOT NULL);
                CREATE TABLE chat_messages (
                    id TEXT PRIMARY KEY,
                    conversation_peer TEXT NOT NULL,
                    sender_eid TEXT NOT NULL,
                    recipient_eid TEXT NOT NULL,
                    content TEXT NOT NULL,
                    direction TEXT NOT NULL CHECK(direction IN ('inbound', 'outbound')),
                    status TEXT NOT NULL CHECK(status IN ('queued', 'sent', 'received')),
                    is_read INTEGER NOT NULL DEFAULT 0,
                    is_sticky INTEGER NOT NULL DEFAULT 0,
                    timestamp INTEGER NOT NULL,
                    expiry_timestamp INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    auth_status TEXT NOT NULL DEFAULT 'unsigned'
                );
                CREATE TABLE files_bundles (
                    id TEXT PRIMARY KEY,
                    source_eid TEXT NOT NULL,
                    destination_eid TEXT NOT NULL,
                    creation_timestamp INTEGER NOT NULL,
                    lifetime_secs INTEGER NOT NULL,
                    expiry_timestamp INTEGER NOT NULL,
                    size INTEGER NOT NULL,
                    payload_path TEXT NOT NULL,
                    mime_type TEXT NOT NULL,
                    is_sticky INTEGER NOT NULL DEFAULT 0,
                    is_read INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    auth_status TEXT NOT NULL DEFAULT 'unsigned'
                );
                INSERT INTO chat_conversations (peer, created_at) VALUES ('dtn://statb/chat', '2026-11-22T00:00:00Z');
                INSERT INTO chat_messages (
                    id, conversation_peer, sender_eid, recipient_eid, content,
                    direction, status, is_read, is_sticky, timestamp, expiry_timestamp, created_at, auth_status
                ) VALUES (
                    'chat-b-1', 'dtn://statb/chat', 'dtn://stata/chat', 'dtn://statb/chat',
                    'hello', 'outbound', 'sent', 1, 0, 1700000000000, 1700003600000, '2026-11-22T00:00:00Z', 'valid'
                );
                INSERT INTO files_bundles (
                    id, source_eid, destination_eid, creation_timestamp, lifetime_secs,
                    expiry_timestamp, size, payload_path, mime_type, is_sticky, is_read, created_at, auth_status
                ) VALUES (
                    'file-b-1', 'dtn://stata/files', 'dtn://statb/files', 1700000000000, 3600,
                    1700003600000, 5, '/tmp/file.bin', 'text/plain', 0, 1, '2026-11-22T00:00:00Z', 'valid'
                );
                PRAGMA user_version = 2;
                "#,
            )
            .unwrap();
        }

        // 2. Open with InternalStorage -> upgrades cleanly to PRAGMA user_version = 3
        {
            let storage = InternalStorage::new_disk(tmp.path()).unwrap();
            let user_ver: i32 = {
                let conn = storage.conn.lock().unwrap();
                conn.query_row("PRAGMA user_version", [], |r| r.get(0))
                    .unwrap()
            };
            assert_eq!(user_ver, 3);

            // Progress chat status: received -> forwarded -> delivered, reject invalid & downgrade
            assert!(
                !storage
                    .update_chat_delivery_status("missing-id", "received", 0, 100)
                    .unwrap()
            );
            assert!(
                storage
                    .update_chat_delivery_status("chat-b-1", "invalid-kind", 0, 100)
                    .is_err()
            );
            assert!(
                storage
                    .update_chat_delivery_status("chat-b-1", "received", 0, 1001)
                    .unwrap()
            );
            assert!(
                storage
                    .update_chat_delivery_status("chat-b-1", "forwarded", 2, 1002)
                    .unwrap()
            );
            // Cannot downgrade forwarded -> received
            assert!(
                !storage
                    .update_chat_delivery_status("chat-b-1", "received", 0, 1003)
                    .unwrap()
            );
            assert!(
                storage
                    .update_chat_delivery_status("chat-b-1", "delivered", 0, 1004)
                    .unwrap()
            );
            // Cannot downgrade delivered -> forwarded or deleted
            assert!(
                !storage
                    .update_chat_delivery_status("chat-b-1", "forwarded", 0, 1005)
                    .unwrap()
            );
            assert!(
                !storage
                    .update_chat_delivery_status("chat-b-1", "deleted", 1, 1006)
                    .unwrap()
            );

            // Progress file status: forwarded -> delivered
            assert!(
                storage
                    .update_file_delivery_status("file-b-1", "forwarded", 0, 2001)
                    .unwrap()
            );
            assert!(
                storage
                    .update_file_delivery_status("file-b-1", "delivered", 0, 2002)
                    .unwrap()
            );
            assert!(
                !storage
                    .update_file_delivery_status("file-b-1", "received", 0, 2003)
                    .unwrap()
            );
        }

        // 3. Reopen from disk and confirm receipts & legacy status CHECK integrity survived
        {
            let storage2 = InternalStorage::new_disk(tmp.path()).unwrap();
            let msgs = storage2
                .get_conversation_messages("dtn://statb/chat")
                .unwrap();
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0].status, "sent");
            assert_eq!(msgs[0].delivery_status.as_deref(), Some("delivered"));
            assert_eq!(msgs[0].delivery_reason, Some(0));
            assert_eq!(msgs[0].delivery_updated_at, Some(1004));

            let file = storage2.get_file_bundle("file-b-1").unwrap().unwrap();
            assert_eq!(file.delivery_status.as_deref(), Some("delivered"));
            assert_eq!(file.delivery_reason, Some(0));
            assert_eq!(file.delivery_updated_at, Some(2002));
        }
    }

    #[test]
    fn test_status_notify_to_parts_and_get_chat_message() {
        let ts = OffsetDateTime::from_unix_timestamp(1_700_000_123).unwrap();
        assert_eq!(
            status_notify_to_parts(
                StatusNotify::Received,
                ReasonCode::NoAdditionalInformation,
                Some(ts)
            ),
            ("received", 0, 1_700_000_123_000)
        );
        assert_eq!(
            status_notify_to_parts(
                StatusNotify::Forwarded,
                ReasonCode::ForwardedOverUnidirectionalLink,
                Some(ts)
            ),
            ("forwarded", 2, 1_700_000_123_000)
        );
        assert_eq!(
            status_notify_to_parts(
                StatusNotify::Delivered,
                ReasonCode::NoAdditionalInformation,
                Some(ts)
            ),
            ("delivered", 0, 1_700_000_123_000)
        );
        assert_eq!(
            status_notify_to_parts(StatusNotify::Deleted, ReasonCode::LifetimeExpired, Some(ts)),
            ("deleted", 1, 1_700_000_123_000)
        );

        let storage = InternalStorage::new_in_memory().unwrap();
        assert!(storage.get_chat_message("missing").unwrap().is_none());

        let msg = ChatMessage {
            id: "chat-lookup-1".to_string(),
            conversation_peer: "dtn://statb/chat".to_string(),
            sender_eid: "dtn://stata/chat".to_string(),
            recipient_eid: "dtn://statb/chat".to_string(),
            content: "lookup".to_string(),
            direction: "outbound".to_string(),
            status: "sent".to_string(),
            is_read: true,
            is_sticky: false,
            timestamp: 1_700_000_000_000,
            expiry_timestamp: 1_700_003_600_000,
            created_at: "2026-11-22T12:00:00Z".to_string(),
            auth_status: "valid".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_chat_message(&msg).unwrap();
        let fetched = storage.get_chat_message("chat-lookup-1").unwrap().unwrap();
        assert_eq!(fetched.id, "chat-lookup-1");
        assert_eq!(fetched.content, "lookup");
    }

    #[test]
    fn test_is_local_chat_source_and_raw_bundle_mirroring() {
        use crate::security::{Direction, KeyEntry, sign_bundle_with_key};
        use hardy_bpv7::builder::Builder;
        use hardy_bpv7::creation_timestamp::CreationTimestamp;
        use hardy_bpv7::eid::Eid;

        let local_chat: Eid = "dtn://stata/chat".parse().unwrap();
        let foreign_chat: Eid = "dtn://statb/chat".parse().unwrap();
        let local_files: Eid = "dtn://stata/files".parse().unwrap();

        assert!(is_local_chat_source(&local_chat, "dtn://stata/"));
        assert!(is_local_chat_source(&local_chat, "stata"));
        assert!(!is_local_chat_source(&foreign_chat, "dtn://stata/"));
        assert!(!is_local_chat_source(&local_files, "dtn://stata/"));

        let dest: Eid = "dtn://statb/chat".parse().unwrap();
        let (unsigned_bundle, unsigned_bin) = Builder::new(local_chat.clone(), dest.clone())
            .with_payload("hello from dtnsend".as_bytes().into())
            .with_lifetime(std::time::Duration::from_secs(3600))
            .build(CreationTimestamp::now())
            .unwrap();

        let msg = chat_message_from_raw_bundle(&unsigned_bin, "dtn://stata/").unwrap();
        assert_eq!(msg.id, unsigned_bundle.primary.id.to_key());
        assert_eq!(msg.sender_eid, "dtn://stata/chat");
        assert_eq!(msg.recipient_eid, "dtn://statb/chat");
        assert_eq!(msg.conversation_peer, "dtn://statb/chat");
        assert_eq!(msg.content, "hello from dtnsend");
        assert_eq!(msg.direction, "outbound");
        assert_eq!(msg.auth_status, "unsigned");

        // BIB-signed bundle -> auth_status == "valid"
        let key = KeyEntry {
            id: "k1".to_string(),
            direction: Direction::Outbound,
            pattern: "dtn://statb/*".to_string(),
            secret: vec![0xAB; 32],
            label: None,
            created_at: "2026-12-06T00:00:00Z".to_string(),
        };
        let (signed_bundle, signed_raw) = Builder::new(local_chat, dest.clone())
            .with_payload("signed dtnsend".as_bytes().into())
            .with_lifetime(std::time::Duration::from_secs(3600))
            .build(CreationTimestamp::now())
            .unwrap();
        let signed_bin = sign_bundle_with_key(&signed_bundle, &signed_raw, &key, None).unwrap();
        let signed_msg = chat_message_from_raw_bundle(&signed_bin, "dtn://stata/").unwrap();
        assert_eq!(signed_msg.auth_status, "valid");
        assert_eq!(signed_msg.content, "signed dtnsend");

        // Foreign /chat source must be ignored
        let (_foreign_bundle, foreign_bin) = Builder::new(foreign_chat, dest)
            .with_payload("relayed".as_bytes().into())
            .with_lifetime(std::time::Duration::from_secs(3600))
            .build(CreationTimestamp::now())
            .unwrap();
        assert!(chat_message_from_raw_bundle(&foreign_bin, "dtn://stata/").is_none());

        // Idempotent insert_chat_message_if_absent
        let storage = InternalStorage::new_in_memory().unwrap();
        assert!(storage.insert_chat_message_if_absent(&msg).unwrap());
        assert!(!storage.insert_chat_message_if_absent(&msg).unwrap());
        let rows = storage
            .get_conversation_messages("dtn://statb/chat")
            .unwrap();
        assert_eq!(rows.len(), 1);
    }

    #[test]
    fn test_expired_chat_messages_retained_under_quota() {
        let storage = InternalStorage::new_in_memory_with_quota(10 * 1024 * 1024).unwrap();
        let now_ms = (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64;

        let expired_msg = ChatMessage {
            id: "expired-chat-1".to_string(),
            conversation_peer: "dtn://f4jxq/chat".to_string(),
            sender_eid: "dtn://f4jxq/chat".to_string(),
            recipient_eid: "dtn://stata/chat".to_string(),
            content: "Expired message retained under ADR 16".to_string(),
            direction: "inbound".to_string(),
            status: "received".to_string(),
            is_read: false,
            is_sticky: false,
            timestamp: now_ms - 7_200_000,
            expiry_timestamp: now_ms - 3_600_000,
            created_at: "2026-11-04T10:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_message(&expired_msg).unwrap();

        let active_msg = ChatMessage {
            id: "active-chat-2".to_string(),
            conversation_peer: "dtn://f4jxq/chat".to_string(),
            sender_eid: "dtn://stata/chat".to_string(),
            recipient_eid: "dtn://f4jxq/chat".to_string(),
            content: "Active message".to_string(),
            direction: "outbound".to_string(),
            status: "sent".to_string(),
            is_read: true,
            is_sticky: false,
            timestamp: now_ms,
            expiry_timestamp: now_ms + 3_600_000,
            created_at: "2026-11-04T12:00:00Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_message(&active_msg).unwrap();

        let no_expiry_msg = ChatMessage {
            id: "no-expiry-chat-3".to_string(),
            conversation_peer: "dtn://f4jxq/chat".to_string(),
            sender_eid: "dtn://f4jxq/chat".to_string(),
            recipient_eid: "dtn://stata/chat".to_string(),
            content: "No-expiry message".to_string(),
            direction: "inbound".to_string(),
            status: "received".to_string(),
            is_read: true,
            is_sticky: false,
            timestamp: now_ms - 1_000,
            expiry_timestamp: 0,
            created_at: "2026-11-04T11:59:59Z".to_string(),
            auth_status: "unsigned".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };
        storage.insert_message(&no_expiry_msg).unwrap();

        let msgs = storage
            .get_conversation_messages("dtn://f4jxq/chat")
            .unwrap();
        assert_eq!(msgs.len(), 3);
        assert!(msgs.iter().any(|m| m.id == "expired-chat-1"));
        assert!(msgs.iter().any(|m| m.id == "active-chat-2"));
        assert!(msgs.iter().any(|m| m.id == "no-expiry-chat-3"));

        let convs = storage.list_conversations().unwrap();
        assert_eq!(convs.len(), 1);
        assert_eq!(convs[0].total_messages, 3);
    }

    #[test]
    fn test_foreign_keys_enabled_and_iam_session_cascade() -> anyhow::Result<()> {
        let query_fk_enabled = |storage: &InternalStorage| -> anyhow::Result<i64> {
            let conn = storage
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            let enabled: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
            Ok(enabled)
        };

        // 1. Both in-memory and disk connections (including reopen) must enable foreign keys.
        let storage = InternalStorage::new_in_memory()?;
        assert_eq!(query_fk_enabled(&storage)?, 1);

        let tmp = tempfile::tempdir()?;
        let disk_storage = InternalStorage::new_disk(tmp.path())?;
        assert_eq!(query_fk_enabled(&disk_storage)?, 1);
        drop(disk_storage);
        let reopened_disk = InternalStorage::new_disk(tmp.path())?;
        assert_eq!(query_fk_enabled(&reopened_disk)?, 1);

        // 2. Inserting an iam_sessions row for a non-existent user must fail with an FK violation.
        let orphan_err = match storage.create_iam_session(
            "nonexistent_callsign",
            "Operator",
            3600,
            Some("TestUA"),
            Some("127.0.0.1"),
        ) {
            Ok(_) => anyhow::bail!("Expected FK violation when inserting orphan iam_sessions row"),
            Err(e) => e,
        };
        let sqlite_err = orphan_err
            .downcast_ref::<rusqlite::Error>()
            .ok_or_else(|| {
                anyhow::anyhow!("Expected rusqlite::Error for FK violation, got: {orphan_err:#}")
            })?;
        match sqlite_err {
            rusqlite::Error::SqliteFailure(err, _) => {
                assert_eq!(err.code, rusqlite::ErrorCode::ConstraintViolation);
                assert_eq!(
                    err.extended_code,
                    rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY
                );
            }
            other => anyhow::bail!("Expected SqliteFailure FK constraint error, got: {other:?}"),
        }

        // 3. Deleting an iam_users row must cascade-delete its iam_sessions rows without affecting other users.
        storage.upsert_iam_user("f4jxq", "SecretRadio!42", "Admin")?;
        storage.upsert_iam_user("f4other", "OtherSecret!99", "Operator")?;

        let sess_a1 = storage.create_iam_session("f4jxq", "Admin", 3600, None, None)?;
        let sess_a2 = storage.create_iam_session("f4jxq", "Admin", 3600, None, None)?;
        let sess_b1 = storage.create_iam_session("f4other", "Operator", 3600, None, None)?;

        assert!(
            storage
                .get_valid_iam_session(&sess_a1.session_id)?
                .is_some()
        );
        assert!(
            storage
                .get_valid_iam_session(&sess_a2.session_id)?
                .is_some()
        );
        assert!(
            storage
                .get_valid_iam_session(&sess_b1.session_id)?
                .is_some()
        );

        let deleted_users = {
            let conn = storage
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            conn.execute(
                "DELETE FROM iam_users WHERE username = ?1",
                params!["f4jxq"],
            )?
        };
        assert_eq!(deleted_users, 1);

        assert!(
            storage
                .get_valid_iam_session(&sess_a1.session_id)?
                .is_none()
        );
        assert!(
            storage
                .get_valid_iam_session(&sess_a2.session_id)?
                .is_none()
        );
        assert!(
            storage
                .get_valid_iam_session(&sess_b1.session_id)?
                .is_some()
        );

        let (deleted_user_sessions, remaining_sessions): (i64, i64) = {
            let conn = storage
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            let for_deleted: i64 = conn.query_row(
                "SELECT COUNT(*) FROM iam_sessions WHERE username = ?1",
                params!["f4jxq"],
                |r| r.get(0),
            )?;
            let total: i64 =
                conn.query_row("SELECT COUNT(*) FROM iam_sessions", [], |r| r.get(0))?;
            (for_deleted, total)
        };
        assert_eq!(deleted_user_sessions, 0);
        assert_eq!(remaining_sessions, 1);

        // Upserting an existing user rotates credentials/role and invalidates its active sessions atomically.
        storage.upsert_iam_user("f4other", "RotatedSecret!88", "Operator")?;
        assert!(
            storage
                .get_valid_iam_session(&sess_b1.session_id)?
                .is_none()
        );

        Ok(())
    }

    #[test]
    fn test_retained_raw_bundle_lifecycle() -> anyhow::Result<()> {
        let storage = InternalStorage::new_in_memory()?;
        let now_ms = InternalStorage::current_unix_ms();
        let future_exp = now_ms + 60_000;
        let bundle_id = "dtn://stata/chat@12345.0";
        let raw_bytes = b"\x9f\x88\x07\x00\xff";

        // Retain valid bundle
        assert!(storage.retain_raw_bundle(bundle_id, raw_bytes, future_exp)?);

        // Read before expiry
        let path = storage
            .get_retained_raw_bundle(bundle_id, now_ms)?
            .expect("retained bundle should exist before expiry");
        assert_eq!(std::fs::read(&path)?, raw_bytes);

        // Lazy purge after expiry
        assert!(
            storage
                .get_retained_raw_bundle(bundle_id, future_exp + 1)?
                .is_none()
        );
        assert!(!path.exists(), "expired file must be deleted from disk");

        // Explicit delete
        let bundle_id_2 = "dtn://statb/files@99999.1";
        assert!(storage.retain_raw_bundle(bundle_id_2, raw_bytes, future_exp)?);
        let path_2 = storage
            .get_retained_raw_bundle(bundle_id_2, now_ms)?
            .expect("second retained bundle should exist");
        assert!(storage.delete_retained_bundle(bundle_id_2)?);
        assert!(!path_2.exists());
        assert!(
            storage
                .get_retained_raw_bundle(bundle_id_2, now_ms)?
                .is_none()
        );

        // Empty, unbounded (<= 0), or already-expired bundles are skipped
        assert!(!storage.retain_raw_bundle("empty", b"", future_exp)?);
        assert!(!storage.retain_raw_bundle("unbounded", raw_bytes, 0)?);
        assert!(!storage.retain_raw_bundle("negative", raw_bytes, -5)?);
        assert!(!storage.retain_raw_bundle("expired", raw_bytes, now_ms - 10)?);

        // Next expiration deadline includes retained_bundles
        let bundle_id_3 = "dtn://statc/chat@333";
        assert!(storage.retain_raw_bundle(bundle_id_3, raw_bytes, future_exp)?);
        assert_eq!(storage.get_next_expiration_deadline()?, Some(future_exp));

        // Aggregate quota LRU eviction
        let small_storage = InternalStorage::new_in_memory_with_quota(12)?;
        assert!(small_storage.retain_raw_bundle("b1", b"12345678", now_ms + 10_000)?);
        assert!(small_storage.retain_raw_bundle("b2", b"abcdefgh", now_ms + 20_000)?);
        assert!(
            small_storage
                .get_retained_raw_bundle("b1", now_ms)?
                .is_none()
        );
        assert!(
            small_storage
                .get_retained_raw_bundle("b2", now_ms)?
                .is_some()
        );

        Ok(())
    }

    #[test]
    fn test_upsert_iam_user_invalidates_sessions_and_joins_live_role() -> anyhow::Result<()> {
        let storage = InternalStorage::new_in_memory()?;
        storage.upsert_iam_user("f4admin", "InitialSecret!42", "Admin")?;
        storage.upsert_iam_user("f4peer", "PeerSecret!42", "Operator")?;

        let admin_sess =
            storage.create_iam_session("f4admin", "Admin", 3600, Some("UA"), Some("127.0.0.1"))?;
        let peer_sess = storage.create_iam_session("f4peer", "Operator", 3600, None, None)?;

        let loaded = storage
            .get_valid_iam_session(&admin_sess.session_id)?
            .ok_or_else(|| anyhow::anyhow!("Expected active admin session"))?;
        assert_eq!(loaded.role, "Admin");

        // 1. Live role JOIN: direct role demotion in iam_users must immediately reflect in
        //    get_valid_iam_session without trusting stale iam_sessions.role.
        {
            let conn = storage
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            conn.execute(
                "UPDATE iam_users SET role = 'Operator' WHERE username = ?1",
                params!["f4admin"],
            )?;
        }
        let demoted = storage
            .get_valid_iam_session(&admin_sess.session_id)?
            .ok_or_else(|| anyhow::anyhow!("Expected session to remain readable before upsert"))?;
        assert_eq!(
            demoted.role, "Operator",
            "get_valid_iam_session must read live role from iam_users"
        );

        // Restore role to Admin and verify upsert_iam_user invalidates existing sessions.
        {
            let conn = storage
                .conn
                .lock()
                .map_err(|_| anyhow::anyhow!("Mutex poisoned"))?;
            conn.execute(
                "UPDATE iam_users SET role = 'Admin' WHERE username = ?1",
                params!["f4admin"],
            )?;
        }

        storage.upsert_iam_user("f4admin", "RotatedSecret!99", "Operator")?;
        assert!(
            storage
                .get_valid_iam_session(&admin_sess.session_id)?
                .is_none(),
            "upsert_iam_user must invalidate all existing sessions for the updated user"
        );
        assert!(
            storage
                .get_valid_iam_session(&peer_sess.session_id)?
                .is_some(),
            "upsert_iam_user must not invalidate sessions belonging to other users"
        );

        Ok(())
    }

    #[test]
    fn test_file_bundle_record_json_omits_payload_path() -> anyhow::Result<()> {
        let rec = FileBundleRecord {
            id: "dtn://f4jxq/files@12345.0".to_string(),
            source_eid: "dtn://f4jxq/files".to_string(),
            destination_eid: "dtn://stata/files".to_string(),
            creation_timestamp: 1_700_000_000_000,
            lifetime_secs: 3600,
            expiry_timestamp: 1_700_003_600_000,
            size: 1024,
            payload_path: "/var/lib/dtnpm/internal_services/files/internal_blob.bin".to_string(),
            mime_type: "application/octet-stream".to_string(),
            is_sticky: false,
            is_read: false,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            auth_status: "valid".to_string(),
            delivery_status: None,
            delivery_reason: None,
            delivery_updated_at: None,
        };

        let val = serde_json::to_value(&rec)?;
        assert!(
            val.get("payload_path").is_none(),
            "FileBundleRecord JSON must omit server-local payload_path, got: {val}"
        );
        let json_str = serde_json::to_string(&rec)?;
        assert!(!json_str.contains("payload_path"));
        assert!(!json_str.contains("internal_blob.bin"));

        // Deserializing JSON without payload_path must still succeed with default empty string.
        let roundtrip: FileBundleRecord = serde_json::from_str(&json_str)?;
        assert_eq!(roundtrip.id, rec.id);
        assert!(roundtrip.payload_path.is_empty());

        Ok(())
    }
}
