//! Bundle storage inspector and payload MIME inferrer for `dtn-hdy-ham`.

use hardy_bpv7::bundle::Id as Bpv7Id;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use tracing::debug;

/// Verifies that a storage filename is safe and contains no path traversal components.
pub fn safe_payload_path(payload_dir: &Path, storage_name: &str) -> anyhow::Result<PathBuf> {
    if storage_name.contains('\\') {
        anyhow::bail!(
            "Invalid storage_name path traversal attempt: {:?}",
            storage_name
        );
    }
    let name_path = Path::new(storage_name);
    if name_path.is_absolute() {
        anyhow::bail!(
            "Invalid storage_name path traversal attempt: {:?}",
            storage_name
        );
    }
    for component in name_path.components() {
        match component {
            std::path::Component::Normal(_) => {}
            _ => anyhow::bail!(
                "Invalid storage_name path traversal attempt: {:?}",
                storage_name
            ),
        }
    }
    let target = payload_dir.join(name_path);
    Ok(target)
}

/// Summary metadata of a stored BPv7 bundle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BundleSummary {
    pub id: String,
    pub source: String,
    pub destination: String,
    pub creation_time: u64,
    pub created_at: String,
    pub lifetime_secs: u64,
    pub size: usize,
    pub status: String,
    #[serde(default = "default_auth_status")]
    pub auth_status: String,
}

fn default_auth_status() -> String {
    "unsigned".to_string()
}

/// Detailed metadata of a stored BPv7 bundle including payload preview.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleDetail {
    pub id: String,
    pub source: String,
    pub destination: String,
    pub creation_time: u64,
    pub created_at: String,
    pub lifetime_secs: u64,
    pub size: usize,
    pub status: String,
    pub mime_type: String,
    pub is_binary: bool,
    pub payload_size: usize,
    pub storage_name: Option<String>,
    pub payload_preview: Option<String>,
    pub hex_dump: Option<String>,
    #[serde(default = "default_auth_status")]
    pub auth_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_extensions: Option<crate::mesh_blocks::RoutingExtensionsSummary>,
}

/// Infers the MIME type and whether a payload is binary or textual.
#[must_use]
pub fn infer_mime_type(data: &[u8]) -> (&'static str, bool) {
    if data.is_empty() {
        return ("text/plain", false);
    }

    // Image signatures
    if data.len() >= 8 && &data[0..8] == b"\x89PNG\r\n\x1a\n" {
        return ("image/png", true);
    }
    if data.len() >= 3 && &data[0..3] == b"\xFF\xD8\xFF" {
        return ("image/jpeg", true);
    }
    if data.len() >= 6 && (&data[0..6] == b"GIF87a" || &data[0..6] == b"GIF89a") {
        return ("image/gif", true);
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return ("image/webp", true);
    }
    if data.len() >= 2 && &data[0..2] == b"BM" {
        return ("image/bmp", true);
    }

    // Video signatures
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        let brand = &data[8..12];
        if brand == b"M4A " || brand == b"m4a " || brand == b"M4B " || brand == b"f4a " {
            return ("audio/mp4", true);
        }
        if brand == b"avif" || brand == b"avis" {
            return ("image/avif", true);
        }
        return ("video/mp4", true);
    }
    if data.len() >= 4 && &data[0..4] == b"\x1A\x45\xDF\xA3" {
        let search_len = data.len().min(128);
        if data[..search_len].windows(4).any(|w| w == b"webm") {
            return ("video/webm", true);
        }
        if data[..search_len].windows(8).any(|w| w == b"matroska") {
            return ("video/x-matroska", true);
        }
        return ("video/webm", true);
    }

    // Audio signatures
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        return ("audio/wav", true);
    }
    if data.len() >= 4 && &data[0..4] == b"fLaC" {
        return ("audio/flac", true);
    }
    if data.len() >= 4 && &data[0..4] == b"OggS" {
        if data.len() >= 36 {
            let page_segments = data[26] as usize;
            let packet_offset = 27 + page_segments;
            if data.len() >= packet_offset + 8
                && &data[packet_offset..packet_offset + 8] == b"OpusHead"
            {
                return ("audio/ogg; codecs=opus", true);
            }
            if data.len() >= packet_offset + 7
                && &data[packet_offset..packet_offset + 7] == b"\x80theora"
            {
                return ("video/ogg", true);
            }
        }
        return ("audio/ogg", true);
    }
    if (data.len() >= 3 && &data[0..3] == b"ID3")
        || (data.len() >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0)
    {
        return ("audio/mpeg", true);
    }

    // Document and Database signatures
    if data.len() >= 5 && &data[0..5] == b"%PDF-" {
        return ("application/pdf", true);
    }
    if data.len() >= 16 && &data[0..16] == b"SQLite format 3\0" {
        return ("application/vnd.sqlite3", true);
    }

    // Archive & Compressed signatures
    if data.len() >= 2 && &data[0..2] == b"\x1F\x8B" {
        return ("application/gzip", true);
    }
    if data.len() >= 3 && &data[0..3] == b"BZh" {
        return ("application/x-bzip2", true);
    }
    if data.len() >= 6 && &data[0..6] == b"\xFD7zXZ\x00" {
        return ("application/x-xz", true);
    }
    if data.len() >= 4 && &data[0..4] == b"\x28\xB5\x2F\xFD" {
        return ("application/zstd", true);
    }
    if data.len() >= 6 && &data[0..6] == b"7z\xBC\xAF\x27\x1C" {
        return ("application/x-7z-compressed", true);
    }
    if data.len() >= 4
        && (&data[0..4] == b"PK\x03\x04"
            || &data[0..4] == b"PK\x05\x06"
            || &data[0..4] == b"PK\x07\x08")
    {
        return ("application/zip", true);
    }
    if data.len() >= 262 && &data[257..262] == b"ustar" {
        return ("application/x-tar", true);
    }

    // Check if valid UTF-8 text (bounded prefix to avoid multi-MB full scans on large files)
    let prefix = &data[..data.len().min(65_536)];
    let utf8_prefix = match std::str::from_utf8(prefix) {
        Ok(s) => Some(s),
        Err(e) if e.valid_up_to() > 0 && prefix.len() == 65_536 => {
            std::str::from_utf8(&prefix[..e.valid_up_to()]).ok()
        }
        Err(_) => None,
    };

    if let Some(text) = utf8_prefix {
        let trimmed = text.trim_start();
        if trimmed.starts_with("<svg")
            || ((trimmed.starts_with("<?xml") || trimmed.starts_with("<!DOCTYPE"))
                && trimmed.contains("<svg"))
        {
            return ("image/svg+xml", false);
        }

        if trimmed.starts_with("<gpx")
            || ((trimmed.starts_with("<?xml") || trimmed.starts_with("<!--"))
                && trimmed.contains("<gpx"))
        {
            return ("application/gpx+xml", false);
        }

        if trimmed.starts_with("<kml")
            || ((trimmed.starts_with("<?xml") || trimmed.starts_with("<!--"))
                && trimmed.contains("<kml"))
        {
            return ("application/vnd.google-earth.kml+xml", false);
        }

        if data.len() <= 262_144
            && (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(full_text) = std::str::from_utf8(data)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(full_text)
        {
            let is_senml = if let Some(arr) = val.as_array() {
                arr.iter().any(|item| {
                    item.get("n").is_some() || item.get("v").is_some() || item.get("bn").is_some()
                })
            } else if let Some(obj) = val.as_object() {
                obj.contains_key("bn") || obj.contains_key("n") || obj.contains_key("e")
            } else {
                false
            };

            if is_senml {
                return ("application/senml+json", false);
            }

            if let Some(t) = val.get("type").and_then(|t| t.as_str())
                && (t == "FeatureCollection" || t == "Feature" || t == "GeometryCollection")
            {
                return ("application/geo+json", false);
            }

            return ("application/json", false);
        }

        // Markdown heuristic
        if text.contains('#') || text.contains('*') || text.contains('[') || text.contains('`') {
            return ("text/markdown", false);
        }
        return ("text/plain", false);
    }

    ("application/octet-stream", true)
}

/// Generates a standard formatted hex dump string from binary data.
#[must_use]
pub fn format_hex_dump(data: &[u8]) -> String {
    let mut out = String::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:08x}  ", i * 16);

        // Hex bytes
        for (j, byte) in chunk.iter().enumerate() {
            if j == 8 {
                out.push(' ');
            }
            let _ = write!(&mut out, "{:02x} ", byte);
        }

        // Padding if last chunk < 16 bytes
        if chunk.len() < 16 {
            let missing = 16 - chunk.len();
            for j in 0..missing {
                if chunk.len() + j == 8 {
                    out.push(' ');
                }
                out.push_str("   ");
            }
        }

        out.push_str(" |");
        for byte in chunk {
            if byte.is_ascii_graphic() || *byte == b' ' {
                out.push(*byte as char);
            } else {
                out.push('.');
            }
        }
        out.push_str("|\n");
    }
    out
}

/// Opens a SQLite bundle metadata database with foreign-key enforcement enabled.
fn open_bundle_db(db_path: &Path) -> anyhow::Result<Connection> {
    let conn = Connection::open(db_path)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    Ok(conn)
}

/// Lists all stored bundles from the SQLite metadata database.
pub fn list_bundles_from_db(
    db_path: &Path,
    payload_dir: Option<&Path>,
    keystore: Option<&crate::security::DirectionalKeyStore>,
) -> anyhow::Result<Vec<BundleSummary>> {
    if !db_path.exists() {
        return Ok(Vec::new());
    }

    let conn = open_bundle_db(db_path)?;
    let mut stmt =
        conn.prepare("SELECT bundle_id, bundle, status_code FROM bundles ORDER BY rowid DESC")?;

    let rows = stmt.query_map([], |row| {
        let id_bytes: Vec<u8> = row.get(0)?;
        let bundle_bytes: Option<Vec<u8>> = row.get(1)?;
        let status_code: Option<i64> = row.get(2)?;
        Ok((id_bytes, bundle_bytes, status_code))
    })?;

    let mut list = Vec::new();
    for r in rows {
        let (id_bytes, bundle_bytes, status_code) = match r {
            Ok(v) => v,
            Err(e) => {
                debug!("Failed to read bundle row: {e}");
                continue;
            }
        };

        let bpv7_id: Bpv7Id = match serde_json::from_slice(&id_bytes) {
            Ok(id) => id,
            Err(_) => continue,
        };

        let (dest, lifetime_secs, size, status, auth_status) = if let Some(bytes) = bundle_bytes {
            let bundle_json: serde_json::Value = match serde_json::from_slice(&bytes) {
                Ok(j) => j,
                Err(_) => continue,
            };

            let dest = bundle_json["bpv7"]["primary"]["destination"]
                .as_str()
                .unwrap_or("dtn:none")
                .to_string();

            let lifetime_secs = bundle_json["bpv7"]["primary"]["lifetime"]
                .as_u64()
                .unwrap_or(3600);

            let size = bundle_json["bpv7"]["blocks"]
                .as_object()
                .map(|blocks| {
                    blocks
                        .values()
                        .filter_map(|b| b["extent"]["end"].as_u64())
                        .max()
                        .unwrap_or(0) as usize
                })
                .unwrap_or(0);

            let status = match status_code.unwrap_or(0) {
                0 => "New",
                1 => "Waiting",
                2 => "ForwardPending",
                3 => "AduFragment",
                4 => "Dispatching",
                5 => "WaitingForService",
                _ => "Stored",
            };

            let has_bib = bundle_json["bpv7"]["blocks"]
                .as_object()
                .map(|blocks| {
                    blocks.values().any(|b| {
                        b["block_type"].as_u64() == Some(11)
                            || b["type"].as_str() == Some("BlockIntegrity")
                    })
                })
                .unwrap_or(false);

            let auth_status = if !has_bib {
                "unsigned".to_string()
            } else if let Some(ks) = keystore {
                if ks.get_policy() == crate::security::VerifyPolicy::Ignore {
                    "unsigned".to_string()
                } else {
                    let storage_name = bundle_json["metadata"]["storage_name"]
                        .as_str()
                        .map(|s| s.to_string());
                    let verified = if let (Some(name), Some(dir)) = (storage_name, payload_dir) {
                        if let Ok(path) = safe_payload_path(dir, &name) {
                            if let Ok(raw_bytes) = std::fs::read(&path) {
                                Some(crate::security::verify_bundle(&raw_bytes, ks))
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                    match verified {
                        Some(status) => status.as_str().to_string(),
                        None => {
                            let src = bpv7_id.source.to_string();
                            if ks.find_inbound_key(&src).is_none() {
                                "missing_key".to_string()
                            } else {
                                "valid".to_string()
                            }
                        }
                    }
                }
            } else {
                "unsigned".to_string()
            };

            (dest, lifetime_secs, size, status.to_string(), auth_status)
        } else {
            (
                "-".to_string(),
                3600,
                0,
                "Completed".to_string(),
                "unsigned".to_string(),
            )
        };

        let created_at = bpv7_id
            .timestamp
            .as_datetime()
            .map(|dt| {
                dt.format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_else(|_| dt.to_string())
            })
            .unwrap_or_else(|| "Clockless".to_string());

        let creation_time = bpv7_id
            .timestamp
            .creation_time()
            .map_or(0, |t| t.millisecs());

        list.push(BundleSummary {
            id: bpv7_id.to_key(),
            source: bpv7_id.source.to_string(),
            destination: dest,
            creation_time,
            created_at,
            lifetime_secs,
            size,
            status,
            auth_status,
        });
    }

    Ok(list)
}

/// Looks up a bundle's raw ID bytes and optional storage filename synchronously.
pub fn lookup_bundle_storage_info(
    db_path: &Path,
    bundle_key: &str,
) -> anyhow::Result<Option<(Vec<u8>, Option<String>)>> {
    if !db_path.exists() {
        return Ok(None);
    }

    let conn = open_bundle_db(db_path)?;
    let mut stmt = conn.prepare("SELECT bundle_id, bundle FROM bundles ORDER BY rowid DESC")?;

    let rows = stmt.query_map([], |row| {
        let id_bytes: Vec<u8> = row.get(0)?;
        let bundle_bytes: Option<Vec<u8>> = row.get(1)?;
        Ok((id_bytes, bundle_bytes))
    })?;

    for r in rows {
        let (id_bytes, bundle_bytes_opt) = match r {
            Ok(v) => v,
            Err(_) => continue,
        };
        let bpv7_id: Bpv7Id = match serde_json::from_slice(&id_bytes) {
            Ok(id) => id,
            Err(_) => continue,
        };

        if bpv7_id.to_key() == bundle_key {
            let storage_name = if let Some(bytes) = bundle_bytes_opt {
                let bundle_json: serde_json::Value =
                    serde_json::from_slice(&bytes).unwrap_or_default();
                bundle_json["metadata"]["storage_name"]
                    .as_str()
                    .map(|s| s.to_string())
            } else {
                None
            };
            return Ok(Some((id_bytes, storage_name)));
        }
    }

    Ok(None)
}

/// Deletes a bundle row by ID from SQLite metadata database.
pub fn delete_bundle_db_record(db_path: &Path, id_bytes: &[u8]) -> anyhow::Result<bool> {
    if !db_path.exists() {
        return Ok(false);
    }
    let conn = open_bundle_db(db_path)?;
    let deleted = conn.execute("DELETE FROM bundles WHERE bundle_id = ?", params![id_bytes])?;
    Ok(deleted > 0)
}

/// Describes the disk location and byte slice of an extracted bundle payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePayloadLocation {
    pub path: PathBuf,
    pub offset: u64,
    pub length: u64,
    pub mime_type: &'static str,
}

/// Locates the disk path, byte slice, and MIME type of a bundle's payload.
///
/// Uses incremental parsing to determine the payload block boundaries without
/// loading large payload bodies into memory.
pub async fn get_bundle_payload_location(
    db_path: &Path,
    payload_dir: &Path,
    bundle_key: &str,
) -> anyhow::Result<Option<BundlePayloadLocation>> {
    let Some((_id_bytes, storage_name)) = lookup_bundle_storage_info(db_path, bundle_key)? else {
        return Ok(None);
    };

    let Some(name) = storage_name else {
        return Ok(None);
    };

    let payload_path = safe_payload_path(payload_dir, &name)?;
    if !payload_path.exists() {
        return Ok(None);
    }

    let file_metadata = tokio::fs::metadata(&payload_path).await?;
    let file_len = file_metadata.len();
    if file_len == 0 {
        return Ok(Some(BundlePayloadLocation {
            path: payload_path,
            offset: 0,
            length: 0,
            mime_type: "application/octet-stream",
        }));
    }

    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(&payload_path).await?;

    // Read up to 64 KiB header prefix to parse bundle structure with O(1) memory
    let to_read = (file_len.min(65536)) as usize;
    let mut header_buf = vec![0u8; to_read];
    file.read_exact(&mut header_buf).await?;

    let mut parser = hardy_bpv7::parse::BundleParser::default();
    let parsed_opt = match parser.push(bytes::Bytes::from(header_buf)) {
        Ok(hardy_bpv7::parse::ParserProgress::Ready(b)) => parser.finish(b).ok(),
        Ok(hardy_bpv7::parse::ParserProgress::Partial { consumed, .. }) => {
            parser.finish(consumed).ok()
        }
        _ => None,
    };

    let (offset, length) = if let Some(parsed) = parsed_opt
        && let Some(p_block) = parsed.bundle.blocks.get(&1)
    {
        let r = p_block.payload_range();
        let len = r.end.saturating_sub(r.start);
        (r.start, len)
    } else {
        (0, file_len)
    };

    // Sample up to 512 bytes of the payload body to infer MIME type
    let mut sample_buf = [0u8; 512];
    let sample_len = (length.min(512)) as usize;
    let sample_n = if sample_len > 0 {
        if file.seek(std::io::SeekFrom::Start(offset)).await.is_ok() {
            file.read(&mut sample_buf[..sample_len]).await.unwrap_or(0)
        } else {
            0
        }
    } else {
        0
    };

    let (mime, _) = infer_mime_type(&sample_buf[..sample_n]);

    Ok(Some(BundlePayloadLocation {
        path: payload_path,
        offset,
        length,
        mime_type: mime,
    }))
}

/// Fetches up to 64 KiB of raw payload bytes and its detected MIME type for a given bundle key.
pub async fn get_bundle_payload(
    db_path: &Path,
    payload_dir: &Path,
    bundle_key: &str,
) -> anyhow::Result<Option<(Vec<u8>, &'static str)>> {
    let Some(loc) = get_bundle_payload_location(db_path, payload_dir, bundle_key).await? else {
        return Ok(None);
    };

    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(&loc.path).await?;
    let to_read = (loc.length.min(65536)) as usize;
    let mut buf = vec![0u8; to_read];
    file.seek(std::io::SeekFrom::Start(loc.offset)).await?;
    let n = file.read(&mut buf).await?;
    buf.truncate(n);
    Ok(Some((buf, loc.mime_type)))
}

/// Retrieves detailed bundle metadata, MIME type, and formatted preview.
pub async fn get_bundle_detail(
    db_path: &Path,
    payload_dir: &Path,
    bundle_key: &str,
    keystore: Option<&crate::security::DirectionalKeyStore>,
) -> anyhow::Result<Option<BundleDetail>> {
    if !db_path.exists() {
        return Ok(None);
    }

    let summaries = list_bundles_from_db(db_path, Some(payload_dir), keystore)?;
    let Some(summary) = summaries.into_iter().find(|s| s.id == bundle_key) else {
        return Ok(None);
    };

    let storage_name = lookup_bundle_storage_info(db_path, bundle_key)?.and_then(|(_, name)| name);

    let routing_extensions =
        extract_bundle_routing_extensions(payload_dir, storage_name.as_deref()).await;

    let (payload_bytes, _) =
        if let Some((bytes, mime)) = get_bundle_payload(db_path, payload_dir, bundle_key).await? {
            (bytes, mime)
        } else {
            (Vec::new(), "text/plain")
        };

    let (mime_type, is_binary) = if summary.status == "Completed" {
        ("text/plain", false)
    } else {
        infer_mime_type(&payload_bytes)
    };

    let payload_preview = if summary.status == "Completed" {
        Some(
            "[Payload released: bundle forwarding or local delivery completed successfully]"
                .to_string(),
        )
    } else if !is_binary {
        const MAX_PREVIEW_BYTES: usize = 16 * 1024;
        let preview_slice = &payload_bytes[..payload_bytes.len().min(MAX_PREVIEW_BYTES)];
        String::from_utf8(preview_slice.to_vec()).ok()
    } else {
        None
    };

    let hex_dump = if is_binary && !payload_bytes.is_empty() {
        const MAX_HEX_BYTES: usize = 4 * 1024;
        let hex_slice = &payload_bytes[..payload_bytes.len().min(MAX_HEX_BYTES)];
        Some(format_hex_dump(hex_slice))
    } else {
        None
    };

    Ok(Some(BundleDetail {
        id: summary.id,
        source: summary.source,
        destination: summary.destination,
        creation_time: summary.creation_time,
        created_at: summary.created_at,
        lifetime_secs: summary.lifetime_secs,
        size: summary.size,
        status: summary.status,
        mime_type: mime_type.to_string(),
        is_binary,
        payload_size: payload_bytes.len(),
        storage_name,
        payload_preview,
        hex_dump,
        auth_status: summary.auth_status,
        routing_extensions,
    }))
}

async fn extract_bundle_routing_extensions(
    payload_dir: &Path,
    storage_name: Option<&str>,
) -> Option<crate::mesh_blocks::RoutingExtensionsSummary> {
    let name = storage_name?;
    let payload_path = safe_payload_path(payload_dir, name).ok()?;
    let meta = tokio::fs::metadata(&payload_path).await.ok()?;
    let file_len = meta.len();
    if file_len == 0 {
        return None;
    }

    use tokio::io::AsyncReadExt;
    let mut file = tokio::fs::File::open(&payload_path).await.ok()?;
    let to_read = (file_len.min(256 * 1024)) as usize;
    let mut buf = vec![0u8; to_read];
    file.read_exact(&mut buf).await.ok()?;

    let raw = bytes::Bytes::from(buf);
    let mut parser = hardy_bpv7::parse::BundleParser::default();
    let parsed = match parser.push(raw.clone()) {
        Ok(hardy_bpv7::parse::ParserProgress::Ready(b)) => parser.finish(b).ok()?,
        Ok(hardy_bpv7::parse::ParserProgress::Partial { consumed, .. }) => {
            parser.finish(consumed).ok()?
        }
        _ => return None,
    };

    let summary = crate::mesh_blocks::extract_routing_extensions(&parsed.bundle, &parsed.data);
    if summary.is_empty() {
        None
    } else {
        Some(summary)
    }
}

/// Deletes a bundle and its payload file from storage.
pub async fn delete_bundle_from_storage(
    db_path: &Path,
    payload_dir: &Path,
    bundle_key: &str,
) -> anyhow::Result<bool> {
    let Some((id_bytes, storage_name)) = lookup_bundle_storage_info(db_path, bundle_key)? else {
        return Ok(false);
    };

    // Delete payload file if present
    if let Some(ref name) = storage_name
        && let Ok(payload_file) = safe_payload_path(payload_dir, name)
        && payload_file.exists()
    {
        let _ = tokio::fs::remove_file(payload_file).await;
    }

    // Delete row from SQLite
    delete_bundle_db_record(db_path, &id_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safe_payload_path() {
        let base = Path::new("/tmp/payloads");
        assert!(safe_payload_path(base, "bundle_123.bin").is_ok());
        assert!(safe_payload_path(base, "70/be/40352f2a").is_ok());
        assert_eq!(
            safe_payload_path(base, "70/be/40352f2a").unwrap(),
            base.join("70/be/40352f2a")
        );

        assert!(safe_payload_path(base, "../etc/passwd").is_err());
        assert!(safe_payload_path(base, "/etc/passwd").is_err());
        assert!(safe_payload_path(base, "70/../passwd").is_err());
        assert!(safe_payload_path(base, "..\\windows\\system32").is_err());
        assert!(safe_payload_path(base, ".").is_err());
        assert!(safe_payload_path(base, "..").is_err());
    }

    #[test]
    fn test_infer_mime_type_video() {
        let mp4 = b"\x00\x00\x00\x20ftypisom\x00\x00\x02\x00isomiso2mp41";
        assert_eq!(infer_mime_type(mp4), ("video/mp4", true));

        let m4a = b"\x00\x00\x00\x20ftypM4A \x00\x00\x00\x00M4A mp42isom";
        assert_eq!(infer_mime_type(m4a), ("audio/mp4", true));

        let webm = b"\x1A\x45\xDF\xA3\x9F\x42\x86\x81\x01\x42\xF7\x81\x01\x42\xF2\x81\x04\x42\xF3\x81\x08\x42\x82\x84webm";
        assert_eq!(infer_mime_type(webm), ("video/webm", true));
    }

    #[test]
    fn test_infer_mime_type_images() {
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        assert_eq!(infer_mime_type(png), ("image/png", true));

        let jpeg = b"\xFF\xD8\xFF\xE0\x00\x10JFIF";
        assert_eq!(infer_mime_type(jpeg), ("image/jpeg", true));

        let gif = b"GIF89a\x01\x00\x01\x00";
        assert_eq!(infer_mime_type(gif), ("image/gif", true));

        let webp = b"RIFF\x14\x00\x00\x00WEBPVP8 ";
        assert_eq!(infer_mime_type(webp), ("image/webp", true));

        let svg_direct = b"<svg xmlns=\"http://www.w3.org/2000/svg\"><circle r=\"10\"/></svg>";
        assert_eq!(infer_mime_type(svg_direct), ("image/svg+xml", false));

        let svg_xml =
            b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg viewBox=\"0 0 100 100\"></svg>";
        assert_eq!(infer_mime_type(svg_xml), ("image/svg+xml", false));

        let bmp = b"BM\x36\x00\x00\x00\x00\x00\x00\x00";
        assert_eq!(infer_mime_type(bmp), ("image/bmp", true));

        let avif = b"\x00\x00\x00\x20ftypavif\x00\x00\x00\x00avifmif1";
        assert_eq!(infer_mime_type(avif), ("image/avif", true));
    }

    #[test]
    fn test_infer_mime_type_documents_and_archives() {
        let pdf = b"%PDF-1.7\n%abc";
        assert_eq!(infer_mime_type(pdf), ("application/pdf", true));

        let sqlite = b"SQLite format 3\0\x10\x00\x01\x01";
        assert_eq!(infer_mime_type(sqlite), ("application/vnd.sqlite3", true));

        let zip = b"PK\x03\x04\x14\x00\x00\x00";
        assert_eq!(infer_mime_type(zip), ("application/zip", true));

        let gzip = b"\x1F\x8B\x08\x00\x00\x00\x00\x00";
        assert_eq!(infer_mime_type(gzip), ("application/gzip", true));

        let bzip2 = b"BZh91AY&SY";
        assert_eq!(infer_mime_type(bzip2), ("application/x-bzip2", true));

        let xz = b"\xFD7zXZ\x00\x00\x01";
        assert_eq!(infer_mime_type(xz), ("application/x-xz", true));

        let zstd = b"\x28\xB5\x2F\xFD\x04\x00";
        assert_eq!(infer_mime_type(zstd), ("application/zstd", true));

        let seven_z = b"7z\xBC\xAF\x27\x1C\x00\x04";
        assert_eq!(
            infer_mime_type(seven_z),
            ("application/x-7z-compressed", true)
        );

        let flac = b"fLaC\x00\x00\x00\x22";
        assert_eq!(infer_mime_type(flac), ("audio/flac", true));

        let gpx = b"<?xml version=\"1.0\"?>\n<gpx version=\"1.1\"><wpt lat=\"48.85\" lon=\"2.35\"></wpt></gpx>";
        assert_eq!(infer_mime_type(gpx), ("application/gpx+xml", false));

        let kml = b"<?xml version=\"1.0\"?>\n<kml xmlns=\"http://www.opengis.net/kml/2.2\"><Placemark></Placemark></kml>";
        assert_eq!(
            infer_mime_type(kml),
            ("application/vnd.google-earth.kml+xml", false)
        );

        let geojson = br#"{"type": "FeatureCollection", "features": []}"#;
        assert_eq!(infer_mime_type(geojson), ("application/geo+json", false));
    }

    #[test]
    fn test_infer_mime_type_audio() {
        let wav = b"RIFF\x24\x00\x00\x00WAVEfmt ";
        assert_eq!(infer_mime_type(wav), ("audio/wav", true));

        let ogg = b"OggS\x00\x02\x00\x00";
        assert_eq!(infer_mime_type(ogg), ("audio/ogg", true));

        let mp3_id3 = b"ID3\x03\x00\x00\x00";
        assert_eq!(infer_mime_type(mp3_id3), ("audio/mpeg", true));

        let mp3_sync = b"\xFF\xFB\x90\x64\x00";
        assert_eq!(infer_mime_type(mp3_sync), ("audio/mpeg", true));
    }

    #[test]
    fn test_infer_mime_type_senml_and_json() {
        let senml = r#"[{"bn":"urn:dev:mac:0024e400000451e6/","n":"temp","v":23.1}]"#;
        assert_eq!(
            infer_mime_type(senml.as_bytes()),
            ("application/senml+json", false)
        );

        let generic_json = r#"{"station":"F4JXQ","active":true}"#;
        assert_eq!(
            infer_mime_type(generic_json.as_bytes()),
            ("application/json", false)
        );
    }

    #[test]
    fn test_infer_mime_type_markdown_and_text() {
        let md = "# Emergency DTN Bulletin\n\n* Priority: High\n* Frequency: 144.800 MHz";
        assert_eq!(infer_mime_type(md.as_bytes()), ("text/markdown", false));

        let plain = "Hello world from DTN station F4JXQ";
        assert_eq!(infer_mime_type(plain.as_bytes()), ("text/plain", false));

        let binary = b"\x00\x01\x02\x03\xFF\xFE\xFD";
        assert_eq!(infer_mime_type(binary), ("application/octet-stream", true));
    }

    #[test]
    fn test_format_hex_dump() {
        let data = b"Hello, DTN BPv7 world!\x00\x01\x02";
        let dump = format_hex_dump(data);
        assert!(dump.starts_with("00000000  48 65 6c 6c 6f 2c 20 44  54 4e 20 42 50 76 37 20"));
        assert!(dump.contains("|Hello, DTN BPv7 |"));
        assert!(dump.contains("00000010"));
    }

    #[tokio::test]
    async fn test_bundle_payload_location_non_existent() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        let payload_dir = dir.path().join("payloads");
        let res = get_bundle_payload_location(&db_path, &payload_dir, "non-existent-key").await;
        assert!(res.unwrap().is_none());
    }

    #[test]
    fn test_open_bundle_db_enables_foreign_keys() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("bundles.db");
        let conn = open_bundle_db(&db_path)?;
        let fk_enabled: i64 = conn.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
        assert_eq!(fk_enabled, 1);
        Ok(())
    }
}
