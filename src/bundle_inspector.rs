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

/// Detailed metadata of the BPv7 Primary Block (Block #0).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrimaryBlockInfo {
    pub version: u64,
    pub flags: Vec<String>,
    pub crc_type: String,
    pub destination: String,
    pub source: String,
    pub report_to: String,
    pub creation_timestamp_ms: u64,
    pub sequence_number: u64,
    pub lifetime_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_adu_length: Option<u64>,
}

/// Detailed metadata of a single BPv7 canonical or extension block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleBlockInfo {
    pub block_number: u64,
    pub block_type_code: u64,
    pub block_type_name: String,
    pub is_known: bool,
    pub crc_type: String,
    pub flags: Vec<String>,
    pub data_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoded: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hex_dump: Option<String>,
    #[serde(default)]
    pub hex_dump_truncated: bool,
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
    #[serde(default)]
    pub hex_dump_truncated: bool,
    #[serde(default = "default_auth_status")]
    pub auth_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_extensions: Option<crate::mesh_blocks::RoutingExtensionsSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_block: Option<PrimaryBlockInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<BundleBlockInfo>,
}

/// Maximum payload size inspected for structured JSON or CBOR SenML detection (256 KiB).
const MAX_STRUCTURED_SNIFF_BYTES: usize = 262_144;
/// Maximum number of CBOR SenML records inspected in a single pack.
const MAX_CBOR_SENML_RECORDS: usize = 4_096;
/// Maximum number of key-value pairs allowed in a single CBOR SenML record map.
const MAX_CBOR_SENML_MAP_ENTRIES: usize = 64;
/// Maximum nesting depth when skipping unknown/extension CBOR values in a SenML record.
const MAX_CBOR_SKIP_DEPTH: usize = 8;
/// Maximum raw bundle file size read into memory for BPSec BIB verification in
/// [`list_bundles_from_db`] (16 MiB, bounded per ADR 0001).
pub const MAX_BIB_VERIFY_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
/// Initial buffer pre-allocation cap when reading a bounded bundle file (64 KiB).
const INITIAL_BOUNDED_READ_CAPACITY: usize = 64 * 1024;
/// Chunk size used by [`read_reader_bounded`] to stream reads without over-allocating.
const BOUNDED_READ_CHUNK_BYTES: usize = 8 * 1024;

/// Result of reading a file with an upper byte bound.
#[derive(Debug, PartialEq, Eq)]
enum BoundedRead {
    /// Entire file contents fit within `max_bytes`.
    Loaded(Vec<u8>),
    /// File exceeded `max_bytes`, is not a regular file, or memory reservation failed;
    /// read was aborted without unbounded allocation.
    Skipped,
    /// File could not be opened or read due to an I/O error.
    IoError(std::io::ErrorKind),
}

/// Reads all bytes from `reader` if its total length is at most `max_bytes`.
///
/// Streams in fixed chunks, never grows the output buffer beyond `max_bytes`,
/// and probes one extra byte at the limit to detect oversized inputs (including
/// concurrent file growth after `fstat`).
fn read_reader_bounded<R: std::io::Read>(
    mut reader: R,
    max_bytes: usize,
    initial_cap: usize,
) -> BoundedRead {
    let mut buf = Vec::new();
    let prealloc = initial_cap
        .min(max_bytes)
        .min(INITIAL_BOUNDED_READ_CAPACITY);
    if prealloc > 0 && buf.try_reserve_exact(prealloc).is_err() {
        return BoundedRead::Skipped;
    }

    let mut chunk = [0u8; BOUNDED_READ_CHUNK_BYTES];
    loop {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            let mut extra = [0u8; 1];
            match reader.read(&mut extra) {
                Ok(0) => return BoundedRead::Loaded(buf),
                Ok(_) => return BoundedRead::Skipped,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return BoundedRead::IoError(e.kind()),
            }
        }

        let to_read = chunk.len().min(remaining);
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => return BoundedRead::Loaded(buf),
            Ok(n) => {
                let Some(slice) = chunk.get(..n).filter(|_| n <= to_read) else {
                    return BoundedRead::IoError(std::io::ErrorKind::InvalidData);
                };
                if buf.capacity().saturating_sub(buf.len()) < n {
                    let target_cap = buf
                        .capacity()
                        .saturating_mul(2)
                        .max(buf.len().saturating_add(n))
                        .min(max_bytes);
                    let needed = target_cap.saturating_sub(buf.len());
                    if buf.try_reserve_exact(needed).is_err() {
                        return BoundedRead::Skipped;
                    }
                }
                buf.extend_from_slice(slice);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return BoundedRead::IoError(e.kind()),
        }
    }
}

/// Opens `path`, verifies via `fstat` that it is a regular file within `max_bytes`,
/// and reads it via [`read_reader_bounded`] so concurrent file growth (TOCTOU)
/// cannot cause unbounded memory allocation.
fn read_file_bounded(path: &Path, max_bytes: usize) -> BoundedRead {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return BoundedRead::IoError(e.kind()),
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => return BoundedRead::IoError(e.kind()),
    };
    let cap_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if !meta.is_file() || meta.len() > cap_u64 {
        return BoundedRead::Skipped;
    }
    let initial_cap = usize::try_from(meta.len()).unwrap_or(INITIAL_BOUNDED_READ_CAPACITY);
    read_reader_bounded(file, max_bytes, initial_cap)
}

/// Returns `true` if a JSON object carries RFC 8428 SenML indicator fields
/// (`"bn"`, `"n"`, `"v"`, `"vs"`, or legacy SenML `"e"` on top-level objects).
fn is_json_senml_object(
    obj: &serde_json::Map<String, serde_json::Value>,
    allow_legacy_e: bool,
) -> bool {
    obj.get("bn").is_some_and(serde_json::Value::is_string)
        || obj.get("n").is_some_and(serde_json::Value::is_string)
        || obj.get("v").is_some_and(serde_json::Value::is_number)
        || obj.get("vs").is_some_and(serde_json::Value::is_string)
        || (allow_legacy_e && obj.get("e").is_some_and(serde_json::Value::is_array))
}

fn is_json_senml(val: &serde_json::Value) -> bool {
    if let Some(arr) = val.as_array() {
        !arr.is_empty()
            && arr.iter().all(serde_json::Value::is_object)
            && arr.iter().any(|item| {
                item.as_object()
                    .is_some_and(|obj| is_json_senml_object(obj, false))
            })
    } else if let Some(obj) = val.as_object() {
        is_json_senml_object(obj, true)
    } else {
        false
    }
}

struct NotCborSenml;

impl From<hardy_cbor::decode::Error> for NotCborSenml {
    fn from(_: hardy_cbor::decode::Error) -> Self {
        Self
    }
}

enum CborSenmlKey {
    /// Standard RFC 8428 §6 integer label in `-6..=8`.
    Label(i8),
    /// Extension label (other integer or text string per RFC 8428 §4.4).
    Extension,
}

impl hardy_cbor::decode::FromCbor for CborSenmlKey {
    type Error = NotCborSenml;

    fn from_cbor(data: &[u8]) -> Result<(Self, bool, usize), Self::Error> {
        let ((key, shortest), len) =
            hardy_cbor::decode::parse_value(data, |val, shortest, tags| {
                if !tags.is_empty() {
                    return Err(NotCborSenml);
                }
                let key = match val {
                    hardy_cbor::decode::Value::UnsignedInteger(v) if v <= 8 => Self::Label(v as i8),
                    hardy_cbor::decode::Value::NegativeInteger(n) if n <= 5 => {
                        Self::Label(-1 - (n as i8))
                    }
                    hardy_cbor::decode::Value::UnsignedInteger(_)
                    | hardy_cbor::decode::Value::NegativeInteger(_)
                    | hardy_cbor::decode::Value::Text(_)
                    | hardy_cbor::decode::Value::TextStream(_) => Self::Extension,
                    _ => return Err(NotCborSenml),
                };
                Ok((key, shortest))
            })?;
        Ok((key, shortest, len))
    }
}

enum CborSenmlValue {
    Unsigned(u64),
    Negative,
    FiniteFloat,
    Text { non_empty: bool },
    Bool,
    Bytes,
}

impl hardy_cbor::decode::FromCbor for CborSenmlValue {
    type Error = NotCborSenml;

    fn from_cbor(data: &[u8]) -> Result<(Self, bool, usize), Self::Error> {
        let ((parsed, shortest), len) =
            hardy_cbor::decode::parse_value(data, |val, shortest, tags| {
                if !tags.is_empty() {
                    return Err(NotCborSenml);
                }
                let parsed = match val {
                    hardy_cbor::decode::Value::UnsignedInteger(v) => Self::Unsigned(v),
                    hardy_cbor::decode::Value::NegativeInteger(_) => Self::Negative,
                    hardy_cbor::decode::Value::Float(f) if f.is_finite() => Self::FiniteFloat,
                    hardy_cbor::decode::Value::Text(s) => Self::Text {
                        non_empty: !s.is_empty(),
                    },
                    hardy_cbor::decode::Value::TextStream(chunks) => Self::Text {
                        non_empty: chunks.iter().any(|c| !c.is_empty()),
                    },
                    hardy_cbor::decode::Value::True | hardy_cbor::decode::Value::False => {
                        Self::Bool
                    }
                    hardy_cbor::decode::Value::Bytes(_)
                    | hardy_cbor::decode::Value::ByteStream(_) => Self::Bytes,
                    _ => return Err(NotCborSenml),
                };
                Ok((parsed, shortest))
            })?;
        Ok((parsed, shortest, len))
    }
}

struct CborSenmlRecordFlags {
    has_senml_label: bool,
    has_name: bool,
    has_value: bool,
}

fn apply_cbor_senml_field(
    label: i8,
    value: CborSenmlValue,
    flags: &mut CborSenmlRecordFlags,
) -> Result<(), NotCborSenml> {
    match (label, value) {
        // bver (-1): positive unsigned integer (default 10 per RFC 8428 §4.5.1)
        (-1, CborSenmlValue::Unsigned(v)) if v > 0 => Ok(()),
        // bn (-2), n (0): text string
        (-2 | 0, CborSenmlValue::Text { non_empty }) => {
            flags.has_name |= non_empty;
            Ok(())
        }
        // bu (-4), u (1): text string
        (-4 | 1, CborSenmlValue::Text { .. }) => Ok(()),
        // vs (3): text string value
        (3, CborSenmlValue::Text { .. }) => {
            flags.has_value = true;
            Ok(())
        }
        // vb (4): boolean value
        (4, CborSenmlValue::Bool) => {
            flags.has_value = true;
            Ok(())
        }
        // v (2), s (5): numeric value / sum
        (
            2 | 5,
            CborSenmlValue::Unsigned(_) | CborSenmlValue::Negative | CborSenmlValue::FiniteFloat,
        ) => {
            flags.has_value = true;
            Ok(())
        }
        // bt (-3), bv (-5), bs (-6), t (6), ut (7): numeric base / time fields
        (
            -3 | -5 | -6 | 6 | 7,
            CborSenmlValue::Unsigned(_) | CborSenmlValue::Negative | CborSenmlValue::FiniteFloat,
        ) => Ok(()),
        // vd (8): binary data value (RFC 8428 §6 byte string; also tolerate text string)
        (8, CborSenmlValue::Bytes | CborSenmlValue::Text { .. }) => {
            flags.has_value = true;
            Ok(())
        }
        _ => Err(NotCborSenml),
    }
}

fn parse_cbor_senml_record(
    map: &mut hardy_cbor::decode::Map,
    _shortest: bool,
    tags: &[u64],
) -> Result<CborSenmlRecordFlags, NotCborSenml> {
    if !tags.is_empty() {
        return Err(NotCborSenml);
    }
    if let Some(count) = map.count()
        && (count == 0 || count > MAX_CBOR_SENML_MAP_ENTRIES)
    {
        return Err(NotCborSenml);
    }

    let mut entry_count: usize = 0;
    let mut seen_labels: u16 = 0;
    let mut flags = CborSenmlRecordFlags {
        has_senml_label: false,
        has_name: false,
        has_value: false,
    };

    while !map.at_end()? {
        entry_count += 1;
        if entry_count > MAX_CBOR_SENML_MAP_ENTRIES {
            return Err(NotCborSenml);
        }

        let key = map.parse::<hardy_cbor::decode::Untagged<CborSenmlKey>>()?.0;

        match key {
            CborSenmlKey::Label(label) => {
                // Labels span -6..=8 (15 distinct bits in 0..=14).
                let Some(bit_idx) = label.checked_add(6).and_then(|v| u32::try_from(v).ok()) else {
                    return Err(NotCborSenml);
                };
                let Some(bit) = 1u16.checked_shl(bit_idx) else {
                    return Err(NotCborSenml);
                };
                if (seen_labels & bit) != 0 {
                    return Err(NotCborSenml);
                }
                seen_labels |= bit;
                flags.has_senml_label = true;

                let value = map
                    .parse::<hardy_cbor::decode::Untagged<CborSenmlValue>>()?
                    .0;
                apply_cbor_senml_field(label, value, &mut flags)?;
            }
            CborSenmlKey::Extension => {
                map.skip_value(MAX_CBOR_SKIP_DEPTH)?;
            }
        }
    }

    if entry_count == 0 || !flags.has_senml_label {
        return Err(NotCborSenml);
    }

    Ok(flags)
}

/// Returns `true` if `data` is a well-formed RFC 8428 §6 CBOR SenML pack
/// (`application/senml+cbor`), bounded against oversized or deeply nested inputs.
fn is_cbor_senml(data: &[u8]) -> bool {
    if data.is_empty() || data.len() > MAX_STRUCTURED_SNIFF_BYTES {
        return false;
    }

    // Allow optional RFC 8949 self-described CBOR tag (55799 = 0xD9 0xD9 0xF7).
    let cbor = data.strip_prefix(&[0xD9, 0xD9, 0xF7]).unwrap_or(data);

    // Must start with an untagged non-empty CBOR array head (0x81..=0x9B or indefinite 0x9F).
    if !matches!(cbor.first(), Some(0x81..=0x9B | 0x9F)) {
        return false;
    }

    let parsed = hardy_cbor::decode::parse_array(cbor, |arr, _, tags| {
        if !tags.is_empty() {
            return Err(NotCborSenml);
        }
        if let Some(count) = arr.count()
            && (count == 0 || count > MAX_CBOR_SENML_RECORDS)
        {
            return Err(NotCborSenml);
        }

        let mut record_count: usize = 0;
        let mut has_name = false;
        let mut has_value = false;

        while !arr.at_end()? {
            record_count += 1;
            if record_count > MAX_CBOR_SENML_RECORDS {
                return Err(NotCborSenml);
            }
            // Each element must be an untagged non-empty CBOR map (0xA1..=0xBB or 0xBF).
            if !matches!(cbor.get(arr.offset()), Some(0xA1..=0xBB | 0xBF)) {
                return Err(NotCborSenml);
            }

            let flags = arr.parse_map(parse_cbor_senml_record)?;
            has_name |= flags.has_name;
            has_value |= flags.has_value;
        }

        if record_count == 0 || !has_name || !has_value {
            return Err(NotCborSenml);
        }

        Ok(())
    });

    matches!(parsed, Ok(((), consumed)) if consumed == cbor.len())
}

/// Infers the MIME type and whether a payload is binary or textual.
/// Returns `true` when `data` begins with a valid Codec 2 `.c2` container header
/// (3-byte magic `0xC0 0xDE 0xC2` followed by version `>= 0.8` in a 7-byte header).
#[must_use]
pub fn is_codec2_magic(data: &[u8]) -> bool {
    data.len() >= 7 && &data[0..3] == b"\xC0\xDE\xC2" && (data[3] > 0 || data[4] >= 8)
}

/// Infers the MIME type and whether the payload is binary from leading bytes.
///
/// Returns `(mime_type, is_binary)`.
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

    // Codec 2 .c2 container: 7-byte header (magic 0xC0 0xDE 0xC2, major/minor version >= 0.8, mode/flags)
    if is_codec2_magic(data) {
        return ("audio/codec2", true);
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

        if data.len() <= MAX_STRUCTURED_SNIFF_BYTES
            && (trimmed.starts_with('{') || trimmed.starts_with('['))
            && let Ok(full_text) = std::str::from_utf8(data)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(full_text)
        {
            if is_json_senml(&val) {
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

    if is_cbor_senml(data) {
        return ("application/senml+cbor", true);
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
                            match read_file_bounded(&path, MAX_BIB_VERIFY_BUNDLE_BYTES) {
                                BoundedRead::Loaded(raw_bytes) => {
                                    Some(crate::security::verify_bundle(&raw_bytes, ks))
                                }
                                BoundedRead::Skipped => {
                                    debug!(
                                        bundle_id = %bpv7_id.to_key(),
                                        max_bytes = MAX_BIB_VERIFY_BUNDLE_BYTES,
                                        "Skipping BIB verification for oversized or non-regular bundle file"
                                    );
                                    Some(crate::security::AuthStatus::Unsigned)
                                }
                                BoundedRead::IoError(kind) => {
                                    debug!(
                                        bundle_id = %bpv7_id.to_key(),
                                        error_kind = ?kind,
                                        "Skipping BIB verification: bundle payload file unreadable"
                                    );
                                    Some(crate::security::AuthStatus::Unsigned)
                                }
                            }
                        } else {
                            Some(crate::security::AuthStatus::Unsigned)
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
                                // Never report "valid" without cryptographic HMAC verification (ADR 0020).
                                "unsigned".to_string()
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
    let db_path_owned = db_path.to_path_buf();
    let bundle_key_owned = bundle_key.to_string();
    let storage_info = tokio::task::spawn_blocking(move || {
        lookup_bundle_storage_info(&db_path_owned, &bundle_key_owned)
    })
    .await??;

    let Some((_id_bytes, Some(name))) = storage_info else {
        return Ok(None);
    };

    let payload_path = safe_payload_path(payload_dir, &name)?;
    get_raw_bundle_payload_location(&payload_path).await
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

/// Maximum payload bytes formatted into a block or payload hex dump (4 KiB).
const MAX_BLOCK_HEX_BYTES: usize = 4 * 1024;

fn format_crc_type(crc: hardy_bpv7::crc::CrcType) -> String {
    match crc {
        hardy_bpv7::crc::CrcType::None => "None".to_string(),
        hardy_bpv7::crc::CrcType::CRC16_X25 => "CRC-16".to_string(),
        hardy_bpv7::crc::CrcType::CRC32_CASTAGNOLI => "CRC-32C".to_string(),
        hardy_bpv7::crc::CrcType::Unrecognised(code) => format!("CRC ({code})"),
    }
}

fn format_bundle_flags(flags: &hardy_bpv7::bundle::Flags) -> Vec<String> {
    let f = flags.clone().canonicalize();
    let mut out = Vec::new();
    if f.is_fragment {
        out.push("is_fragment".to_string());
    }
    if f.is_admin_record {
        out.push("is_admin_record".to_string());
    }
    if f.do_not_fragment {
        out.push("do_not_fragment".to_string());
    }
    if f.app_ack_requested {
        out.push("app_ack_requested".to_string());
    }
    if f.report_status_time {
        out.push("report_status_time".to_string());
    }
    if f.receipt_report_requested {
        out.push("receipt_report_requested".to_string());
    }
    if f.forward_report_requested {
        out.push("forward_report_requested".to_string());
    }
    if f.delivery_report_requested {
        out.push("delivery_report_requested".to_string());
    }
    if f.delete_report_requested {
        out.push("delete_report_requested".to_string());
    }
    if f.unrecognised != 0 {
        out.push(format!("unrecognised(0x{:x})", f.unrecognised));
    }
    out
}

fn format_block_flags(flags: &hardy_bpv7::block::Flags) -> Vec<String> {
    let f = flags.clone().canonicalize();
    let mut out = Vec::new();
    if f.must_replicate {
        out.push("must_replicate".to_string());
    }
    if f.report_on_failure {
        out.push("report_on_failure".to_string());
    }
    if f.delete_bundle_on_failure {
        out.push("delete_bundle_on_failure".to_string());
    }
    if f.delete_block_on_failure {
        out.push("delete_block_on_failure".to_string());
    }
    if f.unrecognised != 0 {
        out.push(format!("unrecognised(0x{:x})", f.unrecognised));
    }
    out
}

/// Extracts structured metadata from the BPv7 Primary Block (Block #0).
#[must_use]
pub fn extract_primary_block_info(bundle: &hardy_bpv7::bundle::Bundle) -> PrimaryBlockInfo {
    let creation_timestamp_ms = bundle
        .primary
        .id
        .timestamp
        .creation_time()
        .map_or(0, |t| t.millisecs());
    let sequence_number = bundle.primary.id.timestamp.sequence_number();
    let (fragment_offset, total_adu_length) = bundle
        .primary
        .id
        .fragment_info
        .as_ref()
        .map_or((None, None), |f| (Some(f.offset), Some(f.total_adu_length)));

    PrimaryBlockInfo {
        version: 7,
        flags: format_bundle_flags(&bundle.primary.flags),
        crc_type: format_crc_type(bundle.primary.crc_type),
        destination: bundle.primary.destination.to_string(),
        source: bundle.primary.id.source.to_string(),
        report_to: bundle.primary.report_to.to_string(),
        creation_timestamp_ms,
        sequence_number,
        lifetime_ms: u64::try_from(bundle.primary.lifetime.as_millis()).unwrap_or(u64::MAX),
        fragment_offset,
        total_adu_length,
    }
}

/// Extracts all canonical and extension blocks (excluding Block #0 primary) sorted by block number.
#[must_use]
pub fn extract_all_blocks(
    bundle: &hardy_bpv7::bundle::Bundle,
    raw_bundle: &[u8],
    auth_status: &str,
) -> Vec<BundleBlockInfo> {
    let mut entries: Vec<(u64, &hardy_bpv7::block::Block)> = bundle
        .blocks
        .iter()
        .filter(|(num, _)| **num != 0)
        .map(|(num, blk)| (*num, blk))
        .collect();
    entries.sort_by_key(|(num, _)| *num);

    entries
        .into_iter()
        .map(|(block_number, block)| {
            let canonical_type = block.block_type.canonicalize();
            let block_type_code = u64::from(canonical_type);
            let payload_opt = block.payload(raw_bundle);
            let data_size = payload_opt.map_or_else(
                || usize::try_from(block.data.end.saturating_sub(block.data.start)).unwrap_or(0),
                <[u8]>::len,
            );

            let (block_type_name, is_known, decoded) = match canonical_type {
                hardy_bpv7::block::Type::Primary => ("Primary".to_string(), true, None),
                hardy_bpv7::block::Type::Payload => (
                    "Payload".to_string(),
                    true,
                    Some(serde_json::json!({ "size": data_size })),
                ),
                hardy_bpv7::block::Type::PreviousNode => {
                    let dec = payload_opt.and_then(|p| {
                        hardy_cbor::decode::parse::<hardy_bpv7::eid::Eid>(p)
                            .ok()
                            .map(|eid| serde_json::json!({ "previous_node_eid": eid.to_string() }))
                    });
                    ("Previous Node".to_string(), true, dec)
                }
                hardy_bpv7::block::Type::BundleAge => {
                    let dec = payload_opt.and_then(|p| {
                        hardy_cbor::decode::parse::<u64>(p)
                            .ok()
                            .map(|age_ms| serde_json::json!({ "age_ms": age_ms }))
                    });
                    ("Bundle Age".to_string(), true, dec)
                }
                hardy_bpv7::block::Type::HopCount => {
                    let dec = payload_opt.and_then(|p| {
                        <hardy_bpv7::hop_info::HopInfo as hardy_cbor::decode::FromCbor>::from_cbor(
                            p,
                        )
                        .ok()
                        .map(|(info, _, _)| {
                            serde_json::json!({
                                "count": info.count,
                                "limit": info.limit.get()
                            })
                        })
                    });
                    ("Hop Count".to_string(), true, dec)
                }
                hardy_bpv7::block::Type::BlockIntegrity => (
                    "BPSec BIB".to_string(),
                    true,
                    Some(serde_json::json!({ "auth_status": auth_status })),
                ),
                hardy_bpv7::block::Type::BlockSecurity => (
                    "BPSec BCB".to_string(),
                    true,
                    Some(serde_json::json!({ "summary": "Encrypted block" })),
                ),
                hardy_bpv7::block::Type::Unrecognised(
                    crate::mesh_blocks::BLOCK_TYPE_SPRAY_PERMIT,
                ) => {
                    let dec = payload_opt.and_then(|p| {
                        crate::mesh_blocks::decode_spray_permit(p)
                            .ok()
                            .map(|permit| serde_json::json!({ "spray_permit": permit }))
                    });
                    ("Spray Permit".to_string(), true, dec)
                }
                hardy_bpv7::block::Type::Unrecognised(
                    crate::mesh_blocks::BLOCK_TYPE_MESH_ROUTING,
                ) => {
                    let dec = payload_opt.and_then(|p| {
                        crate::mesh_blocks::MeshRoutingData::decode_cbor(p)
                            .ok()
                            .map(|mesh| serde_json::json!(mesh))
                    });
                    ("Mesh Routing / APRS".to_string(), true, dec)
                }
                hardy_bpv7::block::Type::Unrecognised(
                    crate::mesh_blocks::DEFAULT_BLOCK_TYPE_TREB,
                ) => {
                    let dec = payload_opt.and_then(|p| {
                        crate::mesh_blocks::TrebData::decode_cbor(p)
                            .ok()
                            .map(|treb| serde_json::json!(treb))
                    });
                    ("TREB (Traceroute)".to_string(), true, dec)
                }
                hardy_bpv7::block::Type::Unrecognised(_) => ("Unknown".to_string(), false, None),
            };

            let (hex_dump, hex_dump_truncated) =
                if canonical_type != hardy_bpv7::block::Type::Payload {
                    if let Some(p) = payload_opt {
                        if p.is_empty() {
                            (None, false)
                        } else {
                            let truncated = p.len() > MAX_BLOCK_HEX_BYTES;
                            let slice = &p[..p.len().min(MAX_BLOCK_HEX_BYTES)];
                            (Some(format_hex_dump(slice)), truncated)
                        }
                    } else {
                        (None, false)
                    }
                } else {
                    (None, false)
                };

            BundleBlockInfo {
                block_number,
                block_type_code,
                block_type_name,
                is_known,
                crc_type: format_crc_type(block.crc_type),
                flags: format_block_flags(&block.flags),
                data_size,
                decoded,
                hex_dump,
                hex_dump_truncated,
            }
        })
        .collect()
}

/// Decodes up to `max_bytes` of UTF-8 text without failing when `max_bytes` cuts
/// through a multi-byte UTF-8 character boundary.
fn truncate_utf8_preview(bytes: &[u8], max_bytes: usize) -> Option<String> {
    let end = bytes.len().min(max_bytes);
    let slice = &bytes[..end];
    match std::str::from_utf8(slice) {
        Ok(s) => Some(s.to_string()),
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            if err.error_len().is_none() && valid_up_to > 0 {
                std::str::from_utf8(&slice[..valid_up_to])
                    .ok()
                    .map(str::to_string)
            } else {
                None
            }
        }
    }
}

/// Retrieves detailed bundle metadata, MIME type, and formatted preview.
pub async fn get_bundle_detail(
    db_path: &Path,
    payload_dir: &Path,
    bundle_key: &str,
    keystore: Option<&crate::security::DirectionalKeyStore>,
) -> anyhow::Result<Option<BundleDetail>> {
    if !tokio::fs::try_exists(db_path).await.unwrap_or(false) {
        return Ok(None);
    }

    let summaries = list_bundles_from_db(db_path, Some(payload_dir), keystore)?;
    let Some(summary) = summaries.into_iter().find(|s| s.id == bundle_key) else {
        return Ok(None);
    };

    let db_path_owned = db_path.to_path_buf();
    let bundle_key_owned = bundle_key.to_string();
    let storage_name = tokio::task::spawn_blocking(move || {
        lookup_bundle_storage_info(&db_path_owned, &bundle_key_owned)
    })
    .await??
    .and_then(|(_, name)| name);

    let (routing_extensions, primary_block, blocks) =
        extract_bundle_structure(payload_dir, storage_name.as_deref(), &summary.auth_status).await;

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
        truncate_utf8_preview(&payload_bytes, MAX_PREVIEW_BYTES)
    } else {
        None
    };

    let (hex_dump, hex_dump_truncated) =
        if summary.status != "Completed" && !payload_bytes.is_empty() {
            let truncated = payload_bytes.len() > MAX_BLOCK_HEX_BYTES;
            let hex_slice = &payload_bytes[..payload_bytes.len().min(MAX_BLOCK_HEX_BYTES)];
            (Some(format_hex_dump(hex_slice)), truncated)
        } else {
            (None, false)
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
        hex_dump_truncated,
        auth_status: summary.auth_status,
        routing_extensions,
        primary_block,
        blocks,
    }))
}

async fn extract_bundle_structure(
    payload_dir: &Path,
    storage_name: Option<&str>,
    auth_status: &str,
) -> (
    Option<crate::mesh_blocks::RoutingExtensionsSummary>,
    Option<PrimaryBlockInfo>,
    Vec<BundleBlockInfo>,
) {
    let Some(name) = storage_name else {
        return (None, None, Vec::new());
    };
    let Ok(payload_path) = safe_payload_path(payload_dir, name) else {
        return (None, None, Vec::new());
    };
    let auth_status_owned = auth_status.to_string();

    tokio::task::spawn_blocking(move || {
        let Ok(meta) = std::fs::metadata(&payload_path) else {
            return (None, None, Vec::new());
        };
        let file_len = meta.len();
        if file_len == 0 {
            return (None, None, Vec::new());
        }

        let raw_opt = match read_file_bounded(&payload_path, MAX_BIB_VERIFY_BUNDLE_BYTES) {
            BoundedRead::Loaded(bytes) => Some(bytes::Bytes::from(bytes)),
            BoundedRead::Skipped => {
                use std::io::Read;
                let Ok(mut file) = std::fs::File::open(&payload_path) else {
                    return (None, None, Vec::new());
                };
                let to_read = (file_len.min(256 * 1024)) as usize;
                let mut buf = vec![0u8; to_read];
                if file.read_exact(&mut buf).is_err() {
                    return (None, None, Vec::new());
                }
                Some(bytes::Bytes::from(buf))
            }
            BoundedRead::IoError(_) => None,
        };

        let Some(raw) = raw_opt else {
            return (None, None, Vec::new());
        };

        let mut parser = hardy_bpv7::parse::BundleParser::default();
        let parsed = match parser.push(raw) {
            Ok(hardy_bpv7::parse::ParserProgress::Ready(b)) => match parser.finish(b) {
                Ok(p) => p,
                Err(_) => return (None, None, Vec::new()),
            },
            Ok(hardy_bpv7::parse::ParserProgress::Partial { consumed, .. }) => {
                match parser.finish(consumed) {
                    Ok(p) => p,
                    Err(_) => return (None, None, Vec::new()),
                }
            }
            _ => return (None, None, Vec::new()),
        };

        let summary = crate::mesh_blocks::extract_routing_extensions(&parsed.bundle, &parsed.data);
        let routing_extensions = if summary.is_empty() {
            None
        } else {
            Some(summary)
        };
        let primary_block = Some(extract_primary_block_info(&parsed.bundle));
        let blocks = extract_all_blocks(&parsed.bundle, &parsed.data, &auth_status_owned);
        (routing_extensions, primary_block, blocks)
    })
    .await
    .unwrap_or((None, None, Vec::new()))
}

/// Inspects a complete raw BPv7 bundle file on disk (e.g. from `retained_bundles`)
/// and produces the exact same [`BundleDetail`] representation as [`get_bundle_detail`].
pub async fn inspect_raw_bundle_file(
    path: &Path,
    bundle_key: &str,
    status: &str,
    keystore: Option<&crate::security::DirectionalKeyStore>,
) -> anyhow::Result<Option<BundleDetail>> {
    let path_owned = path.to_path_buf();
    let parsed_opt = tokio::task::spawn_blocking(move || {
        let raw_bytes = match read_file_bounded(&path_owned, MAX_BIB_VERIFY_BUNDLE_BYTES) {
            BoundedRead::Loaded(b) => b,
            BoundedRead::Skipped | BoundedRead::IoError(_) => return None,
        };
        hardy_bpv7::parse::parse(bytes::Bytes::from(raw_bytes)).ok()
    })
    .await?;

    let Some(parsed) = parsed_opt else {
        return Ok(None);
    };

    let bundle = &parsed.bundle;
    let auth_status = if let Some(ks) = keystore {
        if ks.get_policy() == crate::security::VerifyPolicy::Ignore {
            "unsigned".to_string()
        } else {
            crate::security::verify_parsed_bundle(&parsed, ks)
                .as_str()
                .to_string()
        }
    } else {
        "unsigned".to_string()
    };

    let payload_slice = bundle
        .blocks
        .get(&1)
        .and_then(|block| block.payload(&parsed.data))
        .unwrap_or(&[]);

    let (mime_type, is_binary) = infer_mime_type(payload_slice);
    let payload_preview = if !is_binary {
        const MAX_PREVIEW_BYTES: usize = 16 * 1024;
        truncate_utf8_preview(payload_slice, MAX_PREVIEW_BYTES)
    } else {
        None
    };

    let (hex_dump, hex_dump_truncated) = if !payload_slice.is_empty() {
        let truncated = payload_slice.len() > MAX_BLOCK_HEX_BYTES;
        let hex_slice = &payload_slice[..payload_slice.len().min(MAX_BLOCK_HEX_BYTES)];
        (Some(format_hex_dump(hex_slice)), truncated)
    } else {
        (None, false)
    };

    let creation_time = bundle
        .primary
        .id
        .timestamp
        .creation_time()
        .map_or(0, |t| t.millisecs());
    let created_at = bundle
        .primary
        .id
        .timestamp
        .as_datetime()
        .map(|dt| {
            dt.format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_else(|_| dt.to_string())
        })
        .unwrap_or_else(|| "Clockless".to_string());

    let summary = crate::mesh_blocks::extract_routing_extensions(bundle, &parsed.data);
    let routing_extensions = if summary.is_empty() {
        None
    } else {
        Some(summary)
    };
    let primary_block = Some(extract_primary_block_info(bundle));
    let blocks = extract_all_blocks(bundle, &parsed.data, &auth_status);

    Ok(Some(BundleDetail {
        id: bundle_key.to_string(),
        source: bundle.primary.id.source.to_string(),
        destination: bundle.primary.destination.to_string(),
        creation_time,
        created_at,
        lifetime_secs: bundle.primary.lifetime.as_secs(),
        size: parsed.data.len(),
        status: status.to_string(),
        mime_type: mime_type.to_string(),
        is_binary,
        payload_size: payload_slice.len(),
        storage_name: None,
        payload_preview,
        hex_dump,
        hex_dump_truncated,
        auth_status,
        routing_extensions,
        primary_block,
        blocks,
    }))
}

/// Locates the payload byte slice inside a complete raw BPv7 bundle file on disk.
pub async fn get_raw_bundle_payload_location(
    path: &Path,
) -> anyhow::Result<Option<BundlePayloadLocation>> {
    if !tokio::fs::try_exists(path).await.unwrap_or(false) {
        return Ok(None);
    }
    let meta = tokio::fs::metadata(path).await?;
    let file_len = meta.len();
    if file_len == 0 {
        return Ok(Some(BundlePayloadLocation {
            path: path.to_path_buf(),
            offset: 0,
            length: 0,
            mime_type: "application/octet-stream",
        }));
    }

    use tokio::io::{AsyncReadExt, AsyncSeekExt};
    let mut file = tokio::fs::File::open(path).await?;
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
        path: path.to_path_buf(),
        offset,
        length,
        mime_type: mime,
    }))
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

        let c2_valid = b"\xC0\xDE\xC2\x00\x08\x05\x00\x11\x22";
        assert_eq!(infer_mime_type(c2_valid), ("audio/codec2", true));

        let c2_v1 = b"\xC0\xDE\xC2\x01\x00\x08\x00";
        assert_eq!(infer_mime_type(c2_v1), ("audio/codec2", true));

        let c2_truncated = b"\xC0\xDE\xC2\x00\x08\x05";
        assert_eq!(
            infer_mime_type(c2_truncated),
            ("application/octet-stream", true)
        );

        let c2_old_version = b"\xC0\xDE\xC2\x00\x07\x05\x00";
        assert_eq!(
            infer_mime_type(c2_old_version),
            ("application/octet-stream", true)
        );
    }

    #[test]
    fn test_infer_mime_type_senml_and_json() {
        let senml = r#"[{"bn":"urn:dev:mac:0024e400000451e6/","n":"temp","v":23.1}]"#;
        assert_eq!(
            infer_mime_type(senml.as_bytes()),
            ("application/senml+json", false)
        );

        let senml_nv = r#"[{"n":"temp","v":23.1}]"#;
        assert_eq!(
            infer_mime_type(senml_nv.as_bytes()),
            ("application/senml+json", false)
        );

        let senml_vs_array = r#"[{"vs":"STANDBY"}]"#;
        assert_eq!(
            infer_mime_type(senml_vs_array.as_bytes()),
            ("application/senml+json", false)
        );

        let senml_vs_named = r#"[{"n":"state/mode","vs":"STANDBY"}]"#;
        assert_eq!(
            infer_mime_type(senml_vs_named.as_bytes()),
            ("application/senml+json", false)
        );

        let senml_vs_object = r#"{"vs":"OK"}"#;
        assert_eq!(
            infer_mime_type(senml_vs_object.as_bytes()),
            ("application/senml+json", false)
        );

        let senml_legacy_e = r#"{"bn":"urn:dev:","e":[{"n":"temp","v":23.1}]}"#;
        assert_eq!(
            infer_mime_type(senml_legacy_e.as_bytes()),
            ("application/senml+json", false)
        );

        let generic_json = r#"{"station":"F4JXQ","active":true}"#;
        assert_eq!(
            infer_mime_type(generic_json.as_bytes()),
            ("application/json", false)
        );

        let non_senml_array = r#"[{"foo":"bar"}]"#;
        assert_eq!(
            infer_mime_type(non_senml_array.as_bytes()),
            ("application/json", false)
        );

        let empty_array = r#"[]"#;
        assert_eq!(
            infer_mime_type(empty_array.as_bytes()),
            ("application/json", false)
        );

        let wrong_type_senml_keys = r#"[{"vs":123,"n":42,"v":"not-a-number"}]"#;
        assert_eq!(
            infer_mime_type(wrong_type_senml_keys.as_bytes()),
            ("application/json", false)
        );

        let mixed_array = r#"[{"n":"temp","v":23.1},"not-an-object"]"#;
        assert_eq!(
            infer_mime_type(mixed_array.as_bytes()),
            ("application/json", false)
        );
    }

    #[test]
    fn test_infer_mime_type_cbor_senml() {
        use hardy_cbor::encode;

        // Standard RFC 8428 §6 SenML pack with base fields (-1..-6) and regular fields (0..7)
        let numeric_pack = encode::emit_array(Some(2), |a| {
            a.emit_map(Some(11), |m| {
                m.emit(&-1i64);
                m.emit(&10u64);
                m.emit(&-2i64);
                m.emit("urn:cbor:station:");
                m.emit(&-3i64);
                m.emit(&1_731_000_050.0f64);
                m.emit(&-4i64);
                m.emit("A");
                m.emit(&-5i64);
                m.emit(&0.0f64);
                m.emit(&-6i64);
                m.emit(&10.0f64);
                m.emit(&0i64);
                m.emit("solar_amps");
                m.emit(&1i64);
                m.emit("A");
                m.emit(&2i64);
                m.emit(&4.8f64);
                m.emit(&6i64);
                m.emit(&-5i64);
                m.emit(&7i64);
                m.emit(&60u64);
            });
            a.emit_map(Some(2), |m| {
                m.emit(&0i64);
                m.emit("rx_packets");
                m.emit(&5i64);
                m.emit(&7.0f64);
            });
        });
        assert_eq!(
            infer_mime_type(&numeric_pack),
            ("application/senml+cbor", true)
        );

        // RFC 8428 §6 pack using vs (3), vb (4), vd (8), and an extension text key
        let typed_values_pack = encode::emit_array(Some(3), |a| {
            a.emit_map(Some(3), |m| {
                m.emit(&0i64);
                m.emit("state/mode");
                m.emit(&3i64);
                m.emit("STANDBY");
                m.emit("vendor_ext");
                m.emit_array(Some(2), |ext| {
                    ext.emit(&1u64);
                    ext.emit(&2u64);
                });
            });
            a.emit_map(Some(2), |m| {
                m.emit(&0i64);
                m.emit("status/online");
                m.emit(&4i64);
                m.emit(&true);
            });
            a.emit_map(Some(2), |m| {
                m.emit(&0i64);
                m.emit("raw/frame");
                m.emit(&8i64);
                m.emit(&encode::Bytes(&[0xDE, 0xAD, 0xBE, 0xEF]));
            });
        });
        assert_eq!(
            infer_mime_type(&typed_values_pack),
            ("application/senml+cbor", true)
        );

        // Indefinite-length array and map encoding
        let indefinite_pack = encode::emit_array(None, |a| {
            a.emit_map(None, |m| {
                m.emit(&-2i64);
                m.emit("urn:dev:node1:");
                m.emit(&3i64);
                m.emit("OK");
            });
        });
        assert_eq!(
            infer_mime_type(&indefinite_pack),
            ("application/senml+cbor", true)
        );

        // Self-described CBOR (tag 55799 = 0xD9 0xD9 0xF7) wrapping valid CBOR SenML
        let mut self_described = vec![0xD9, 0xD9, 0xF7];
        self_described.extend_from_slice(&numeric_pack);
        assert_eq!(
            infer_mime_type(&self_described),
            ("application/senml+cbor", true)
        );
    }

    #[test]
    fn test_infer_mime_type_cbor_invalid_and_non_senml_fallback() {
        use hardy_cbor::encode;

        let valid_pack = encode::emit_array(Some(1), |a| {
            a.emit_map(Some(2), |m| {
                m.emit(&0i64);
                m.emit("temp");
                m.emit(&2i64);
                m.emit(&21.5f64);
            });
        });

        // Every truncated prefix must fall back cleanly without panicking
        for len in 1..valid_pack.len() {
            assert_eq!(
                infer_mime_type(&valid_pack[..len]),
                ("application/octet-stream", true),
                "truncated CBOR prefix of len {len} must not classify as SenML"
            );
        }

        // Trailing garbage bytes after valid CBOR SenML must not classify as SenML
        let mut with_trailing = valid_pack.clone();
        with_trailing.push(0x00);
        assert_eq!(
            infer_mime_type(&with_trailing),
            ("application/octet-stream", true)
        );

        // Empty CBOR arrays (definite and indefinite)
        assert_eq!(infer_mime_type(&[0x80]), ("application/octet-stream", true));
        assert_eq!(
            infer_mime_type(&[0x9F, 0xFF]),
            ("application/octet-stream", true)
        );

        // Non-SenML CBOR array of maps with text keys: [{"foo": "bar"}]
        let non_senml_text_keys = encode::emit_array(Some(1), |a| {
            a.emit_map(Some(1), |m| {
                m.emit("foo");
                m.emit("bar");
            });
        });
        assert_eq!(
            infer_mime_type(&non_senml_text_keys),
            ("application/octet-stream", true)
        );

        // Non-SenML CBOR array of maps with out-of-range integer keys
        let non_senml_int_keys = encode::emit_array(Some(1), |a| {
            a.emit_map(Some(2), |m| {
                m.emit(&100i64);
                m.emit("foo");
                m.emit(&200i64);
                m.emit(&42u64);
            });
        });
        assert_eq!(
            infer_mime_type(&non_senml_int_keys),
            ("application/octet-stream", true)
        );

        // Non-SenML CBOR array resembling Basket RequestItem (key 0 is u64, not text)
        let wrong_value_types = encode::emit_array(Some(1), |a| {
            a.emit_map(Some(3), |m| {
                m.emit(&0u64);
                m.emit(&0u64);
                m.emit(&1u64);
                m.emit("dtn://node/doc");
                m.emit(&2u64);
                m.emit(&1024u64);
            });
        });
        assert_eq!(
            infer_mime_type(&wrong_value_types),
            ("application/octet-stream", true)
        );

        // Top-level CBOR map (not an array) must not classify as application/senml+cbor
        let bare_map = encode::emit_map(Some(2), |m| {
            m.emit(&0i64);
            m.emit("temp");
            m.emit(&2i64);
            m.emit(&21.5f64);
        });
        assert_eq!(
            infer_mime_type(&bare_map),
            ("application/octet-stream", true)
        );

        // Missing value field, missing name field, or empty resolved name
        let missing_value = encode::emit_array(Some(1), |a| {
            a.emit_map(Some(1), |m| {
                m.emit(&0i64);
                m.emit("only_name");
            });
        });
        assert_eq!(
            infer_mime_type(&missing_value),
            ("application/octet-stream", true)
        );

        let missing_name = encode::emit_array(Some(1), |a| {
            a.emit_map(Some(1), |m| {
                m.emit(&2i64);
                m.emit(&21.5f64);
            });
        });
        assert_eq!(
            infer_mime_type(&missing_name),
            ("application/octet-stream", true)
        );

        let empty_name = encode::emit_array(Some(1), |a| {
            a.emit_map(Some(2), |m| {
                m.emit(&0i64);
                m.emit("");
                m.emit(&2i64);
                m.emit(&21.5f64);
            });
        });
        assert_eq!(
            infer_mime_type(&empty_name),
            ("application/octet-stream", true)
        );

        // Non-finite float (NaN / Inf) in SenML value field
        for bad_float in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let bad_cbor = encode::emit_array(Some(1), |a| {
                a.emit_map(Some(2), |m| {
                    m.emit(&0i64);
                    m.emit("temp");
                    m.emit(&2i64);
                    m.emit(&bad_float);
                });
            });
            assert_eq!(
                infer_mime_type(&bad_cbor),
                ("application/octet-stream", true)
            );
        }

        // Duplicate SenML label in the same record map: [{0: "a", 0: "b", 2: 1}]
        let duplicate_label = &[0x81, 0xA3, 0x00, 0x61, b'a', 0x00, 0x61, b'b', 0x02, 0x01];
        assert_eq!(
            infer_mime_type(duplicate_label),
            ("application/octet-stream", true)
        );

        // Malformed / adversarial inputs: partial indefinite map, huge declared length, deep nesting
        assert_eq!(
            infer_mime_type(&[0x81, 0xBF, 0x00, 0xFF]),
            ("application/octet-stream", true)
        );
        assert_eq!(
            infer_mime_type(&[0x9A, 0xFF, 0xFF, 0xFF, 0xFF]),
            ("application/octet-stream", true)
        );

        // Deeply nested extension value exceeding MAX_CBOR_SKIP_DEPTH
        let mut deeply_nested = vec![0x81, 0xA3, 0x00, 0x61, b'a', 0x02, 0x01, 0x61, b'x'];
        deeply_nested.extend(std::iter::repeat_n(0x81, MAX_CBOR_SKIP_DEPTH + 4));
        deeply_nested.push(0x01);
        assert_eq!(
            infer_mime_type(&deeply_nested),
            ("application/octet-stream", true)
        );

        // Zero bver (-1: 0), invalid UTF-8 in name, tag-flooded map key, and oversized payload
        let zero_bver = encode::emit_array(Some(1), |a| {
            a.emit_map(Some(3), |m| {
                m.emit(&-1i64);
                m.emit(&0u64);
                m.emit(&0i64);
                m.emit("temp");
                m.emit(&2i64);
                m.emit(&21.5f64);
            });
        });
        assert_eq!(
            infer_mime_type(&zero_bver),
            ("application/octet-stream", true)
        );

        let invalid_utf8_name = &[0x81, 0xA2, 0x00, 0x62, 0xFF, 0xFE, 0x02, 0x01];
        assert_eq!(
            infer_mime_type(invalid_utf8_name),
            ("application/octet-stream", true)
        );

        let mut tag_flood = vec![0x81, 0xA2];
        tag_flood.extend(std::iter::repeat_n(0xC0, 256));
        tag_flood.extend_from_slice(&[0x00, 0x61, b'a', 0x02, 0x01]);
        assert_eq!(
            infer_mime_type(&tag_flood),
            ("application/octet-stream", true)
        );

        let mut oversized = vec![0x81, 0xA2, 0x00, 0x61, b'a', 0x02, 0x01];
        oversized.resize(MAX_STRUCTURED_SNIFF_BYTES + 1, 0x00);
        assert_eq!(
            infer_mime_type(&oversized),
            ("application/octet-stream", true)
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

    #[test]
    fn test_read_file_and_reader_bounded_limits() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;

        // Empty file with cap 0 succeeds
        let empty_path = dir.path().join("empty.bin");
        std::fs::write(&empty_path, b"")?;
        assert_eq!(
            read_file_bounded(&empty_path, 0),
            BoundedRead::Loaded(Vec::new())
        );

        // Exact cap boundary succeeds
        let exact_path = dir.path().join("exact.bin");
        std::fs::write(&exact_path, b"0123456789abcdef")?;
        assert_eq!(
            read_file_bounded(&exact_path, 16),
            BoundedRead::Loaded(b"0123456789abcdef".to_vec())
        );

        // One byte over cap is skipped via fstat before reading
        let over_path = dir.path().join("over.bin");
        std::fs::write(&over_path, b"0123456789abcdef!")?;
        assert_eq!(read_file_bounded(&over_path, 16), BoundedRead::Skipped);

        // Directory (non-regular file) is skipped cleanly
        assert_eq!(read_file_bounded(dir.path(), 16), BoundedRead::Skipped);

        // Missing file reports IoError(NotFound)
        assert_eq!(
            read_file_bounded(&dir.path().join("missing.bin"), 16),
            BoundedRead::IoError(std::io::ErrorKind::NotFound)
        );

        // Simulated TOCTOU growth: reader delivers more than `max_bytes` despite small `initial_cap`
        let oversized_stream = vec![0xABu8; 20];
        assert_eq!(
            read_reader_bounded(std::io::Cursor::new(&oversized_stream), 16, 4),
            BoundedRead::Skipped
        );

        // Reader delivering exact `max_bytes` succeeds without over-allocating beyond `max_bytes`
        let exact_stream = vec![0xCDu8; 16];
        match read_reader_bounded(std::io::Cursor::new(&exact_stream), 16, 4) {
            BoundedRead::Loaded(bytes) => {
                assert_eq!(bytes, exact_stream);
                assert!(bytes.capacity() <= 16);
            }
            other => anyhow::bail!("expected BoundedRead::Loaded, got {other:?}"),
        }

        // Multi-chunk growth from initial_cap = 0 (simulating file grown from 0 after fstat)
        let multi_chunk_cap = BOUNDED_READ_CHUNK_BYTES * 2 + 123;
        let multi_chunk_exact = vec![0x5Au8; multi_chunk_cap];
        match read_reader_bounded(std::io::Cursor::new(&multi_chunk_exact), multi_chunk_cap, 0) {
            BoundedRead::Loaded(bytes) => {
                assert_eq!(bytes.len(), multi_chunk_cap);
                assert!(bytes.capacity() <= multi_chunk_cap);
            }
            other => anyhow::bail!("expected BoundedRead::Loaded, got {other:?}"),
        }
        let multi_chunk_over = vec![0x5Au8; multi_chunk_cap + 1];
        assert_eq!(
            read_reader_bounded(std::io::Cursor::new(&multi_chunk_over), multi_chunk_cap, 0),
            BoundedRead::Skipped
        );

        // EINTR (ErrorKind::Interrupted) is retried cleanly
        struct InterruptedOnceReader<'a> {
            interrupted: bool,
            inner: std::io::Cursor<&'a [u8]>,
        }
        impl std::io::Read for InterruptedOnceReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "simulated EINTR",
                    ));
                }
                self.inner.read(buf)
            }
        }
        let interrupted_reader = InterruptedOnceReader {
            interrupted: false,
            inner: std::io::Cursor::new(b"retry-ok"),
        };
        assert_eq!(
            read_reader_bounded(interrupted_reader, 16, 8),
            BoundedRead::Loaded(b"retry-ok".to_vec())
        );

        Ok(())
    }

    #[test]
    fn test_list_bundles_from_db_skips_oversized_bib_verification() -> anyhow::Result<()> {
        use crate::security::{Direction, DirectionalKeyStore, KeyEntry, sign_bundle_with_key};
        use hardy_bpv7::builder::Builder;
        use hardy_bpv7::creation_timestamp::CreationTimestamp;
        use hardy_bpv7::eid::Eid;

        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("bundles.db");
        let payload_dir = dir.path().join("payloads");
        std::fs::create_dir_all(&payload_dir)?;

        let store = DirectionalKeyStore::empty();
        let secret = b"test_secret_key_for_bib_32_bytes";
        store.add_key(
            Direction::Inbound,
            "dtn://alpha/*".to_string(),
            secret.to_vec(),
            None,
        )?;
        let out_key = KeyEntry {
            id: "k1".to_string(),
            direction: Direction::Outbound,
            pattern: "dtn://bravo/*".to_string(),
            label: None,
            secret: secret.to_vec(),
            created_at: "now".to_string(),
        };

        let src_eid: Eid = "dtn://alpha/app".parse()?;
        let dst_eid: Eid = "dtn://bravo/app".parse()?;

        // 1. Valid signed bundle within cap
        let (valid_bundle, valid_unsigned) = Builder::new(src_eid.clone(), dst_eid.clone())
            .with_lifetime(std::time::Duration::from_secs(3600))
            .with_payload(b"signed payload".to_vec().into())
            .build(CreationTimestamp::now())
            .map_err(|e| anyhow::anyhow!("build valid bundle: {e}"))?;
        let valid_signed = sign_bundle_with_key(&valid_bundle, &valid_unsigned, &out_key, None)?;
        std::fs::write(payload_dir.join("valid.bin"), &valid_signed)?;

        // 2. Tampered signed bundle within cap
        let (tampered_bundle, tampered_unsigned) = Builder::new(src_eid.clone(), dst_eid.clone())
            .with_lifetime(std::time::Duration::from_secs(3600))
            .with_payload(b"tamper target".to_vec().into())
            .build(CreationTimestamp::now())
            .map_err(|e| anyhow::anyhow!("build tampered bundle: {e}"))?;
        let mut tampered_signed =
            sign_bundle_with_key(&tampered_bundle, &tampered_unsigned, &out_key, None)?;
        let pos = tampered_signed
            .windows(6)
            .position(|w| w == b"tamper")
            .ok_or_else(|| anyhow::anyhow!("tamper payload bytes not found"))?;
        tampered_signed[pos] ^= 0x20;
        std::fs::write(payload_dir.join("tampered.bin"), &tampered_signed)?;

        // 3. Oversized bundle file exceeding MAX_BIB_VERIFY_BUNDLE_BYTES (sparse file: 0 disk blocks)
        let (oversized_bundle, _) = Builder::new(src_eid.clone(), dst_eid.clone())
            .with_lifetime(std::time::Duration::from_secs(3600))
            .with_payload(b"oversized placeholder".to_vec().into())
            .build(CreationTimestamp::now())
            .map_err(|e| anyhow::anyhow!("build oversized bundle: {e}"))?;
        let oversized_path = payload_dir.join("oversized.bin");
        let oversized_file = std::fs::File::create(&oversized_path)?;
        let oversized_len = u64::try_from(MAX_BIB_VERIFY_BUNDLE_BYTES)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        oversized_file.set_len(oversized_len)?;

        // 4. Missing/unreadable payload file with a configured inbound key (must not fail open)
        let (missing_bundle, _) = Builder::new(src_eid, dst_eid)
            .with_lifetime(std::time::Duration::from_secs(3600))
            .with_payload(b"missing payload".to_vec().into())
            .build(CreationTimestamp::now())
            .map_err(|e| anyhow::anyhow!("build missing bundle: {e}"))?;

        // Populate SQLite bundles table with all entries marked as carrying a BIB block
        let conn = open_bundle_db(&db_path)?;
        conn.execute(
            "CREATE TABLE bundles (bundle_id BLOB NOT NULL, bundle BLOB, status_code INTEGER)",
            [],
        )?;

        let insert_row = |id: &Bpv7Id,
                          storage_name: &str,
                          reported_size: u64|
         -> anyhow::Result<()> {
            let id_json = serde_json::to_vec(id)?;
            let meta_json = serde_json::to_vec(&serde_json::json!({
                "bpv7": {
                    "primary": {
                        "destination": "dtn://bravo/app",
                        "lifetime": 3600
                    },
                    "blocks": {
                        "1": { "block_type": 1, "extent": { "end": reported_size } },
                        "2": { "block_type": 11, "type": "BlockIntegrity", "extent": { "end": reported_size } }
                    }
                },
                "metadata": {
                    "storage_name": storage_name
                }
            }))?;
            conn.execute(
                "INSERT INTO bundles (bundle_id, bundle, status_code) VALUES (?, ?, 1)",
                params![id_json, meta_json],
            )?;
            Ok(())
        };

        insert_row(
            &valid_bundle.primary.id,
            "valid.bin",
            valid_signed.len() as u64,
        )?;
        insert_row(
            &tampered_bundle.primary.id,
            "tampered.bin",
            tampered_signed.len() as u64,
        )?;
        insert_row(&oversized_bundle.primary.id, "oversized.bin", oversized_len)?;
        insert_row(&missing_bundle.primary.id, "missing.bin", 64)?;

        let summaries = list_bundles_from_db(&db_path, Some(&payload_dir), Some(&store))?;
        assert_eq!(summaries.len(), 4);

        let valid_summary = summaries
            .iter()
            .find(|s| s.id == valid_bundle.primary.id.to_key())
            .ok_or_else(|| anyhow::anyhow!("missing valid bundle summary"))?;
        assert_eq!(valid_summary.auth_status, "valid");

        let tampered_summary = summaries
            .iter()
            .find(|s| s.id == tampered_bundle.primary.id.to_key())
            .ok_or_else(|| anyhow::anyhow!("missing tampered bundle summary"))?;
        assert_eq!(tampered_summary.auth_status, "invalid");

        // Oversized bundle must not error, must not be loaded into memory, and must not fail open as "valid"
        let oversized_summary = summaries
            .iter()
            .find(|s| s.id == oversized_bundle.primary.id.to_key())
            .ok_or_else(|| anyhow::anyhow!("missing oversized bundle summary"))?;
        assert_eq!(oversized_summary.auth_status, "unsigned");

        // Missing/unreadable bundle file must never fail open as "valid"
        let missing_summary = summaries
            .iter()
            .find(|s| s.id == missing_bundle.primary.id.to_key())
            .ok_or_else(|| anyhow::anyhow!("missing unreadable bundle summary"))?;
        assert_eq!(missing_summary.auth_status, "unsigned");

        // Listing without payload_dir must also never fail open as "valid"
        let no_dir_summaries = list_bundles_from_db(&db_path, None, Some(&store))?;
        assert_eq!(no_dir_summaries.len(), 4);
        assert!(no_dir_summaries.iter().all(|s| s.auth_status == "unsigned"));

        Ok(())
    }

    #[tokio::test]
    async fn test_extract_all_blocks_treb_and_unknown_hex_and_raw_inspect() -> anyhow::Result<()> {
        use hardy_bpv7::block;
        use hardy_bpv7::builder::Builder;
        use hardy_bpv7::creation_timestamp::CreationTimestamp;
        use hardy_bpv7::eid::Eid;
        use hardy_bpv7::hop_info::HopInfo;
        use std::num::NonZeroU8;

        let src: Eid = "dtn://alpha/chat".parse()?;
        let dst: Eid = "dtn://bravo/chat".parse()?;
        let prev_node: Eid = "dtn://relay1/".parse()?;

        let treb = crate::mesh_blocks::TrebData {
            hops: vec![
                crate::mesh_blocks::TrebHopEntry {
                    node_eid: "dtn://alpha/".to_string(),
                    arrival_time_ms: Some(1_700_000_000_000),
                    departure_time_ms: Some(1_700_000_000_120),
                    cla_info: Some("tcpclv4".to_string()),
                },
                crate::mesh_blocks::TrebHopEntry {
                    node_eid: "dtn://relay1/".to_string(),
                    arrival_time_ms: Some(1_700_000_001_000),
                    departure_time_ms: Some(1_700_000_001_450),
                    cla_info: Some("hqfbp".to_string()),
                },
            ],
        };
        let treb_cbor = treb.encode_cbor()?;

        // Unknown block type 242 with payload > 4096 bytes to verify truncation flag
        let unknown_payload = vec![0xABu8; 4200];

        let mut builder = Builder::new(src, dst)
            .with_lifetime(std::time::Duration::from_secs(3600))
            .with_payload(b"hello full inspector".to_vec().into())
            .with_hop_count(&HopInfo {
                limit: NonZeroU8::new(10).unwrap(),
                count: 2,
            });

        builder = builder
            .add_extension_block(block::Type::PreviousNode)
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .build(hardy_cbor::encode::emit(&prev_node).0.into());

        builder = builder
            .add_extension_block(block::Type::Unrecognised(
                crate::mesh_blocks::DEFAULT_BLOCK_TYPE_TREB,
            ))
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_flags(block::Flags {
                must_replicate: true,
                ..Default::default()
            })
            .build(treb_cbor.into_vec().into());

        builder = builder
            .add_extension_block(block::Type::Unrecognised(242))
            .map_err(|e| anyhow::anyhow!("{e}"))?
            .with_flags(block::Flags {
                report_on_failure: true,
                ..Default::default()
            })
            .build(unknown_payload.into());

        let (bundle, raw_bytes) = builder
            .build(CreationTimestamp::now())
            .map_err(|e| anyhow::anyhow!("build test bundle: {e}"))?;

        let temp_dir = tempfile::tempdir()?;
        let raw_path = temp_dir.path().join("test.cbor");
        std::fs::write(&raw_path, &raw_bytes)?;

        let detail =
            inspect_raw_bundle_file(&raw_path, &bundle.primary.id.to_key(), "Delivered", None)
                .await?
                .expect("raw bundle detail should succeed");

        assert_eq!(detail.status, "Delivered");
        assert_eq!(
            detail.payload_preview.as_deref(),
            Some("hello full inspector")
        );
        assert!(detail.hex_dump.is_some());
        assert!(!detail.hex_dump_truncated);

        let primary = detail.primary_block.expect("primary_block present");
        assert_eq!(primary.version, 7);
        assert_eq!(primary.source, "dtn://alpha/chat");
        assert_eq!(primary.destination, "dtn://bravo/chat");

        // Verify all blocks are present and sorted by block_number
        let block_nums: Vec<u64> = detail.blocks.iter().map(|b| b.block_number).collect();
        let mut sorted_nums = block_nums.clone();
        sorted_nums.sort();
        assert_eq!(block_nums, sorted_nums);

        // Previous Node (Type 6)
        let prev_blk = detail
            .blocks
            .iter()
            .find(|b| b.block_type_code == 6)
            .expect("Previous Node block");
        assert!(prev_blk.is_known);
        assert_eq!(
            prev_blk
                .decoded
                .as_ref()
                .and_then(|d| d["previous_node_eid"].as_str()),
            Some("dtn://relay1/")
        );

        // TREB (Type 201)
        let treb_blk = detail
            .blocks
            .iter()
            .find(|b| b.block_type_code == 201)
            .expect("TREB block");
        assert!(treb_blk.is_known);
        assert!(treb_blk.flags.contains(&"must_replicate".to_string()));
        let ext_treb = detail
            .routing_extensions
            .as_ref()
            .and_then(|r| r.treb.as_ref())
            .expect("TREB summary");
        assert_eq!(ext_treb.hops.len(), 2);
        assert_eq!(ext_treb.hops[0].cla_info.as_deref(), Some("tcpclv4"));
        assert_eq!(ext_treb.hops[1].node_eid, "dtn://relay1/");

        // Unknown block (Type 242) with truncated hex dump
        let unk_blk = detail
            .blocks
            .iter()
            .find(|b| b.block_type_code == 242)
            .expect("Unknown block 242");
        assert!(!unk_blk.is_known);
        assert_eq!(unk_blk.block_type_name, "Unknown");
        assert_eq!(unk_blk.data_size, 4200);
        assert!(unk_blk.hex_dump.is_some());
        assert!(unk_blk.hex_dump_truncated);
        assert!(unk_blk.flags.contains(&"report_on_failure".to_string()));

        Ok(())
    }

    #[test]
    fn test_truncate_utf8_preview_multibyte_boundary() {
        // "é" is 2 bytes (0xC3 0xA9), "🚀" is 4 bytes (0xF0 0x9F 0x9A 0x80)
        let s = "abcé🚀def";
        let bytes = s.as_bytes();
        // Cutting inside "é" (at index 4) must walk back to "abc"
        assert_eq!(truncate_utf8_preview(bytes, 4).as_deref(), Some("abc"));
        // Cutting inside "🚀" (at index 7) must walk back to "abcé"
        assert_eq!(truncate_utf8_preview(bytes, 7).as_deref(), Some("abcé"));
        // Exact boundary returns full prefix
        assert_eq!(truncate_utf8_preview(bytes, 9).as_deref(), Some("abcé🚀"));
    }
}
