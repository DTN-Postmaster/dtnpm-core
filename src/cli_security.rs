use anyhow::{Context, Result, anyhow};
use clap::ValueEnum;
use hardy_bpv7::bpsec::key::{Key, KeyAlgorithm, KeySource, Operation, Type};
use hardy_bpv7::bpsec::rfc9173::ScopeFlags;
use hardy_bpv7::bpsec::signer::{Context as SignerContext, Signer};
use hardy_bpv7::eid::Eid;
use serde::Deserialize;
use std::io::Read;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Maximum permitted size for a CLI keystore TOML file (1 MiB).
const MAX_KEYSTORE_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum permitted size for an individual CLI key file (64 KiB).
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let file = crate::secure_fs::open_regular_nofollow(path)
        .with_context(|| format!("Failed to open {label} at '{}'", path.display()))?;
    crate::secure_fs::warn_if_permissive_mode(path, label);

    let meta = file.metadata().with_context(|| {
        format!(
            "Failed to inspect metadata for {label} at '{}'",
            path.display()
        )
    })?;
    if meta.len() > max_bytes {
        anyhow::bail!(
            "{label} '{}' exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        );
    }

    let mut data = Zeroizing::new(Vec::new());
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut data)
        .with_context(|| format!("Failed to read {label} at '{}'", path.display()))?;
    if (data.len() as u64) > max_bytes {
        anyhow::bail!(
            "{label} '{}' exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        );
    }
    Ok(data)
}

/// Supported signature algorithms for bundle authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
pub enum SignAlg {
    /// HMAC-SHA256 symmetric MAC
    #[value(name = "hmac-sha256", alias = "hmac")]
    #[serde(rename = "hmac-sha256", alias = "hmac")]
    HmacSha256,
}

/// Verification policy for receiving bundles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VerifyPolicy {
    /// Drop and reject unauthenticated or invalidly signed bundles.
    Strict,
    /// Log warning to stderr if signature is invalid or missing, but print payload.
    Warn,
    /// Do not perform or check signatures.
    Ignore,
}

/// Container for loaded key material.
#[derive(Debug, Clone)]
pub struct KeyMaterial {
    /// Raw key bytes
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct KeyEntryConfig {
    pub eid: String,
    pub alg: Option<SignAlg>,
    pub key: Option<String>,
    pub key_file: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct KeystoreConfig {
    #[serde(default)]
    pub keys: Vec<KeyEntryConfig>,
}

/// A store of public and symmetric keys for verifying received bundles.
#[derive(Debug, Clone, Default)]
pub struct KeyStore {
    entries: Vec<(String, Key)>,
}

impl KeyStore {
    /// Create an empty keystore.
    pub fn empty() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Add a key entry manually for an EID pattern.
    pub fn add_key(&mut self, eid_pattern: impl Into<String>, key_bytes: &[u8]) {
        let key = Key {
            key_type: Type::octet_sequence(key_bytes),
            key_algorithm: Some(KeyAlgorithm::HS256),
            operations: Some([Operation::Sign, Operation::Verify].into_iter().collect()),
            ..Default::default()
        };
        self.entries.push((eid_pattern.into(), key));
    }

    /// Load keystore from TOML file.
    pub fn load_file(path: &Path) -> Result<Self> {
        let raw = read_regular_file_bounded(path, MAX_KEYSTORE_FILE_BYTES, "Keystore file")?;
        let content = std::str::from_utf8(&raw)
            .with_context(|| format!("Keystore file at '{}' is not valid UTF-8", path.display()))?;
        let config: KeystoreConfig = toml::from_str(content)
            .with_context(|| format!("Failed to parse keystore TOML at {}", path.display()))?;
        Self::from_config(config, path.parent())
    }

    /// Load keystore from specified path, or default standard path ~/.config/dtn/keystore.toml if present.
    pub fn load_default_or(path_opt: Option<&Path>) -> Result<Self> {
        if let Some(path) = path_opt {
            Self::load_file(path)
        } else if let Some(default_path) = default_keystore_path() {
            if default_path.exists() {
                Self::load_file(&default_path)
            } else {
                Ok(Self::empty())
            }
        } else {
            Ok(Self::empty())
        }
    }

    fn from_config(config: KeystoreConfig, base_dir: Option<&Path>) -> Result<Self> {
        let mut store = Self::empty();
        for entry in config.keys {
            let key_file_str = entry.key_file.as_ref().map(|f| {
                if let Some(dir) = base_dir {
                    dir.join(f).to_string_lossy().to_string()
                } else {
                    f.clone()
                }
            });
            let key_mat = load_key(entry.key.as_deref(), key_file_str.as_deref())?;
            store.add_key(entry.eid, &key_mat.raw);
        }
        Ok(store)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Return all candidate keys matching the target EID.
    pub fn find_keys(&self, source: &Eid) -> Vec<&Key> {
        let source_str = source.to_string();
        self.entries
            .iter()
            .filter(|(pattern, _)| matches_eid_pattern(pattern, &source_str))
            .map(|(_, key)| key)
            .collect()
    }
}

pub fn default_keystore_path() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|dirs| dirs.config_dir().join("dtn").join("keystore.toml"))
}

impl KeySource for KeyStore {
    fn key<'a>(&'a self, source: &Eid, _operations: &[Operation]) -> Option<&'a Key> {
        let source_str = source.to_string();
        for (pattern, key) in &self.entries {
            if matches_eid_pattern(pattern, &source_str) {
                return Some(key);
            }
        }
        None
    }
}

/// Helper function to match EID strings against pattern expressions (supports wildcard '*').
pub fn matches_eid_pattern(pattern: &str, eid: &str) -> bool {
    if pattern == "*" || pattern == eid {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        eid.starts_with(prefix)
    } else {
        false
    }
}

/// Result of bundle verification.
#[derive(Debug, PartialEq, Eq)]
pub enum VerifyResult {
    /// Bundle signature is valid
    Valid,
    /// Bundle parsing failed, signature check failed, or key is missing
    Invalid(String),
    /// Bundle has no BPSec signature block
    Unsigned,
}

/// Load key material from either inline key parameter or key file path.
/// Performs auto-detection for PEM, Hex, or raw binary format.
pub fn load_key(key_opt: Option<&str>, key_file_opt: Option<&str>) -> Result<KeyMaterial> {
    let (input_data, is_file) = match (key_opt, key_file_opt) {
        (Some(inline_key), None) => (Zeroizing::new(inline_key.as_bytes().to_vec()), false),
        (None, Some(file_path)) => {
            let data =
                read_regular_file_bounded(Path::new(file_path), MAX_KEY_FILE_BYTES, "Key file")?;
            (data, true)
        }
        (Some(_), Some(_)) => {
            return Err(anyhow!(
                "Cannot specify both inline key material and key file path"
            ));
        }
        (None, None) => {
            return Err(anyhow!(
                "Neither inline key material nor key file path was provided"
            ));
        }
    };

    parse_key_data(&input_data, is_file)
}

fn parse_key_data(data: &[u8], is_file: bool) -> Result<KeyMaterial> {
    let text = String::from_utf8_lossy(data).trim().to_string();

    // 1. PEM Format Detection
    if text.contains("-----BEGIN") {
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let b64_clean = lines.concat().replace(['\r', '\n', ' '], "");
        if let Ok(decoded) = base64_decode(&b64_clean) {
            return Ok(KeyMaterial { raw: decoded });
        }
    }

    // 2. Hex String Detection
    let (is_explicit_hex, hex_candidate) =
        if let Some(stripped) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (true, stripped)
        } else {
            (false, text.as_str())
        };

    if is_explicit_hex {
        let hex_bytes =
            hex::decode(hex_candidate).map_err(|e| anyhow!("Invalid hex key material: {e}"))?;
        return Ok(KeyMaterial { raw: hex_bytes });
    }

    if !hex_candidate.is_empty()
        && hex_candidate.len() % 2 == 0
        && hex_candidate.chars().all(|c| c.is_ascii_hexdigit())
        && let Ok(hex_bytes) = hex::decode(hex_candidate)
    {
        return Ok(KeyMaterial { raw: hex_bytes });
    }

    // 3. Raw Binary / Raw Text Fallback
    if is_file {
        Ok(KeyMaterial { raw: data.to_vec() })
    } else {
        Ok(KeyMaterial {
            raw: text.into_bytes(),
        })
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, anyhow::Error> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(input)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(input))
        .map_err(|e| anyhow!("Base64 decoding error: {e}"))
}

/// Sign a bundle payload block using RFC 9172 BPSec BIB with the specified key.
pub fn sign_bundle(
    binbundle: &[u8],
    key_mat: &KeyMaterial,
    security_source: Option<Eid>,
) -> Result<(hardy_bpv7::bundle::Bundle, Vec<u8>)> {
    let parsed_bundle = hardy_bpv7::parse::parse(bytes::Bytes::copy_from_slice(binbundle))
        .map_err(|e| anyhow!("Failed to parse bundle for signing: {e}"))?;

    let sec_source =
        security_source.unwrap_or_else(|| parsed_bundle.bundle.primary.id.source.clone());

    let key_bytes = key_mat.raw.clone();

    let key = Key {
        key_type: Type::octet_sequence(key_bytes),
        key_algorithm: Some(KeyAlgorithm::HS256),
        operations: Some([Operation::Sign].into_iter().collect()),
        ..Default::default()
    };

    let signer = Signer::new(&parsed_bundle.bundle, binbundle);
    let signed_signer = signer
        .sign_block(
            1, // payload block target index
            SignerContext::HMAC_SHA2(ScopeFlags::default()),
            sec_source,
            &key,
        )
        .map_err(|(_, e)| anyhow!("BPSec BIB signing failed: {e}"))?;

    let signed_bytes = signed_signer
        .rebuild()
        .map_err(|e| anyhow!("Failed to rebuild signed bundle: {e}"))?;

    let signed_parsed = hardy_bpv7::parse::parse(bytes::Bytes::copy_from_slice(&signed_bytes))
        .map_err(|e| anyhow!("Failed to parse newly signed bundle: {e}"))?;

    Ok((signed_parsed.bundle, signed_bytes.into_vec()))
}

/// Verify bundle authentication using the provided KeyStore.
pub fn verify_bundle(binbundle: &[u8], keystore: &KeyStore) -> VerifyResult {
    let parsed = match hardy_bpv7::parse::parse(bytes::Bytes::copy_from_slice(binbundle)) {
        Ok(p) => p,
        Err(e) => return VerifyResult::Invalid(e.to_string()),
    };

    let has_bib = !parsed.bibs.is_empty()
        || parsed
            .bundle
            .blocks
            .values()
            .any(|b| matches!(b.block_type, hardy_bpv7::block::Type::BlockIntegrity));

    if !has_bib {
        return VerifyResult::Unsigned;
    }

    // Require at least one BIB explicitly targeting payload block #1 and enforce node concordance
    // between every payload BIB's security_source and the bundle's primary.id.source.
    let primary_source_str = parsed.bundle.primary.id.source.to_string();
    let primary_node = crate::internal_storage::normalize_peer_node(&primary_source_str);

    let mut has_payload_bib = false;
    for ops in parsed.bibs.values() {
        if ops.operations().contains_key(&1) {
            has_payload_bib = true;
            let bib_source_str = ops.source().to_string();
            let bib_node = crate::internal_storage::normalize_peer_node(&bib_source_str);
            if bib_node != primary_node {
                return VerifyResult::Invalid(format!(
                    "Security source node ({bib_node}) does not match bundle primary source node ({primary_node})"
                ));
            }
        }
    }

    if !has_payload_bib {
        return VerifyResult::Invalid(
            "Bundle integrity block does not target payload block #1".to_string(),
        );
    }

    // Check for missing keys
    for ops in parsed.bibs.values() {
        let sec_source = ops.source();
        let matching_keys = keystore.find_keys(sec_source);
        if matching_keys.is_empty() {
            return VerifyResult::Invalid(format!(
                "Missing key for security source {}",
                sec_source
            ));
        }
    }

    let empty_decrypted = std::collections::HashMap::default();
    let empty_updates = std::collections::HashMap::default();

    if let Err(e) = hardy_bpv7::checks::verify_all_bibs(
        &parsed.data,
        keystore,
        &parsed.bundle.blocks,
        &parsed.bibs,
        &empty_decrypted,
        &empty_updates,
    ) {
        return VerifyResult::Invalid(e.to_string());
    }

    let verifiers_res = hardy_bpv7::checks::begin_payload_verification(
        &parsed.data,
        keystore,
        &parsed.bundle.blocks,
        &parsed.bibs,
    );
    let verifiers = match verifiers_res {
        Ok(v) => v,
        Err(e) => return VerifyResult::Invalid(e.to_string()),
    };

    if verifiers.is_empty() {
        return VerifyResult::Invalid(
            "No payload integrity verifier produced for payload block #1".to_string(),
        );
    }

    let payload_slice = parsed
        .bundle
        .blocks
        .get(&1)
        .and_then(|b| b.payload(&parsed.data))
        .unwrap_or(&[]);

    for (_, verifier) in verifiers.into_iter() {
        let mut v = verifier;
        v.update(payload_slice);
        if let Err(e) = v.finish() {
            return VerifyResult::Invalid(e.to_string());
        }
    }

    VerifyResult::Valid
}

/// Sign a bundle if key material is supplied.
pub fn maybe_sign_bundle(
    bundle: hardy_bpv7::bundle::Bundle,
    binbundle: Vec<u8>,
    sign_key: Option<&str>,
    sign_key_file: Option<&str>,
    security_source: Option<&str>,
    verbose: bool,
) -> Result<(hardy_bpv7::bundle::Bundle, Vec<u8>)> {
    if sign_key.is_some() || sign_key_file.is_some() {
        let key_mat = load_key(sign_key, sign_key_file)?;
        let sec_source = if let Some(sec_str) = security_source {
            Some(
                crate::normalize_eid(sec_str)
                    .parse::<Eid>()
                    .map_err(|e| anyhow!("Invalid security source EID: {e}"))?,
            )
        } else {
            None
        };
        if verbose {
            eprintln!("Signing bundle with HMAC-SHA256...");
        }
        let (signed_bundle, signed_binbundle) = sign_bundle(&binbundle, &key_mat, sec_source)?;
        Ok((signed_bundle, signed_binbundle))
    } else {
        Ok((bundle, binbundle))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hardy_bpv7::builder::Builder;
    use hardy_bpv7::creation_timestamp::CreationTimestamp;
    use std::time::Duration;

    #[test]
    fn test_load_key_hmac_and_verify() {
        let secret = "my-secret-hamradio-key";
        let key_mat = load_key(Some(secret), None).unwrap();

        let source = "dtn://node1/service".parse::<Eid>().unwrap();
        let destination = "dtn://node2/service".parse::<Eid>().unwrap();

        let (_orig_bundle, binbundle) = Builder::new(source, destination)
            .with_payload(b"hamradio data".to_vec().into())
            .with_lifetime(Duration::from_secs(3600))
            .build(CreationTimestamp::now())
            .unwrap();

        let (_signed_bundle, signed_bytes) = sign_bundle(&binbundle, &key_mat, None).unwrap();

        // Verify with KeyStore
        let mut keystore = KeyStore::empty();
        keystore.add_key("dtn://node1/*", secret.as_bytes());

        let res = verify_bundle(&signed_bytes, &keystore);
        assert_eq!(res, VerifyResult::Valid);

        // Verify with wrong key
        let mut wrong_keystore = KeyStore::empty();
        wrong_keystore.add_key("dtn://node1/*", b"wrong-secret");
        let res_wrong = verify_bundle(&signed_bytes, &wrong_keystore);
        assert!(matches!(res_wrong, VerifyResult::Invalid(_)));

        // Unsigned bundle verification result
        let res_unsigned = verify_bundle(&binbundle, &keystore);
        assert_eq!(res_unsigned, VerifyResult::Unsigned);
    }

    #[test]
    fn test_verify_signed_missing_key() {
        let secret = "my-secret-hamradio-key";
        let key_mat = load_key(Some(secret), None).unwrap();
        let source = "dtn://node1/service".parse::<Eid>().unwrap();
        let destination = "dtn://node2/service".parse::<Eid>().unwrap();

        let (_orig_bundle, binbundle) = Builder::new(source, destination)
            .with_payload(b"signed payload".to_vec().into())
            .with_lifetime(Duration::from_secs(3600))
            .build(CreationTimestamp::now())
            .unwrap();

        let (_signed_bundle, signed_bytes) = sign_bundle(&binbundle, &key_mat, None).unwrap();

        // Empty keystore -> key is NOT in keystore (Missing Key case)
        let empty_keystore = KeyStore::empty();
        let res = verify_bundle(&signed_bytes, &empty_keystore);
        assert!(matches!(res, VerifyResult::Invalid(_)));
    }

    #[test]
    fn test_eid_pattern_matching() {
        assert!(matches_eid_pattern("dtn://node1/*", "dtn://node1/incoming"));
        assert!(matches_eid_pattern("ipn:1.*", "ipn:1.5"));
        assert!(matches_eid_pattern("*", "dtn://node2/service"));
        assert!(!matches_eid_pattern(
            "dtn://node1/*",
            "dtn://node2/incoming"
        ));
    }

    fn build_signed_test_fixture() -> Result<(Vec<u8>, Vec<u8>, KeyStore)> {
        let secret = "my-secret-hamradio-key";
        let key_mat = load_key(Some(secret), None)?;

        let source = "dtn://node1/service".parse::<Eid>()?;
        let destination = "dtn://node2/service".parse::<Eid>()?;

        let (_orig_bundle, binbundle) = Builder::new(source, destination)
            .with_payload(b"hamradio data".to_vec().into())
            .with_lifetime(Duration::from_secs(3600))
            .build(CreationTimestamp::now())
            .map_err(|e| anyhow!("Failed to build test bundle: {e}"))?;

        let (_signed_bundle, signed_bytes) = sign_bundle(&binbundle, &key_mat, None)?;

        let mut keystore = KeyStore::empty();
        keystore.add_key("dtn://node1/*", secret.as_bytes());

        Ok((binbundle.into_vec(), signed_bytes, keystore))
    }

    fn assert_invalid_with_nonempty_reason(res: VerifyResult, case: &str) -> Result<String> {
        match res {
            VerifyResult::Invalid(reason) => {
                if reason.is_empty() {
                    anyhow::bail!("{case}: expected non-empty Invalid reason");
                }
                Ok(reason)
            }
            other => anyhow::bail!("{case}: expected VerifyResult::Invalid, got {other:?}"),
        }
    }

    #[test]
    fn test_verify_non_canonical_cbor_returns_invalid() -> Result<()> {
        let (binbundle, signed_bytes, keystore) = build_signed_test_fixture()?;
        let empty_keystore = KeyStore::empty();

        // Sanity check valid canonical bundles first.
        assert_eq!(verify_bundle(&binbundle, &keystore), VerifyResult::Unsigned);
        assert_eq!(verify_bundle(&signed_bytes, &keystore), VerifyResult::Valid);

        // 1. Definite-length outer CBOR array (0x82 instead of RFC 9171 §4.1 indefinite 0x9F..0xFF)
        //    on an unsigned bundle must return Invalid, never Unsigned.
        if binbundle.first() != Some(&0x9F) || binbundle.last() != Some(&0xFF) {
            anyhow::bail!("Expected canonical BPv7 bundle framed with 0x9F..0xFF");
        }
        let mut non_canonical_unsigned = Vec::with_capacity(binbundle.len().saturating_sub(1));
        non_canonical_unsigned.push(0x82);
        non_canonical_unsigned.extend_from_slice(&binbundle[1..binbundle.len() - 1]);

        for (label, ks) in [
            ("populated keystore", &keystore),
            ("empty keystore", &empty_keystore),
        ] {
            let reason = assert_invalid_with_nonempty_reason(
                verify_bundle(&non_canonical_unsigned, ks),
                &format!("definite-length unsigned bundle ({label})"),
            )?;
            assert!(
                reason.contains("violates RFC 9171 canonical CBOR"),
                "expected canonical CBOR error message, got: {reason}"
            );
        }

        // 2. Definite-length outer CBOR array (0x83 for primary + BIB + payload) on a signed bundle.
        if signed_bytes.first() != Some(&0x9F) || signed_bytes.last() != Some(&0xFF) {
            anyhow::bail!("Expected canonical signed BPv7 bundle framed with 0x9F..0xFF");
        }
        let mut non_canonical_signed = Vec::with_capacity(signed_bytes.len().saturating_sub(1));
        non_canonical_signed.push(0x83);
        non_canonical_signed.extend_from_slice(&signed_bytes[1..signed_bytes.len() - 1]);

        let reason = assert_invalid_with_nonempty_reason(
            verify_bundle(&non_canonical_signed, &keystore),
            "definite-length signed bundle",
        )?;
        assert!(
            reason.contains("violates RFC 9171 canonical CBOR"),
            "expected canonical CBOR error message, got: {reason}"
        );

        // 3. Unexpected CBOR tag (0xC0) wrapping the primary block inside an indefinite-length array.
        let mut tagged_primary = Vec::with_capacity(binbundle.len() + 1);
        tagged_primary.push(0x9F);
        tagged_primary.push(0xC0);
        tagged_primary.extend_from_slice(&binbundle[1..]);

        let reason = assert_invalid_with_nonempty_reason(
            verify_bundle(&tagged_primary, &keystore),
            "tagged primary block",
        )?;
        assert!(
            reason.contains("violates RFC 9171 canonical CBOR"),
            "expected canonical CBOR error message, got: {reason}"
        );

        Ok(())
    }

    #[test]
    fn test_verify_malformed_cbor_returns_invalid() -> Result<()> {
        let (binbundle, signed_bytes, keystore) = build_signed_test_fixture()?;
        let empty_keystore = KeyStore::empty();

        let mut trailing_garbage = binbundle;
        trailing_garbage.push(0x00);

        let truncated_signed = &signed_bytes[..signed_bytes.len() / 2];

        let malformed_cases: [(&str, &[u8]); 6] = [
            ("empty slice", &[]),
            ("raw non-bundle text", b"not a cbor bundle"),
            ("possible BPv6 first byte", &[0x06, 0x00]),
            (
                "non-array CBOR item where primary block array is expected",
                &[0x9F, 0x63, b'f', b'o', b'o', 0xFF],
            ),
            ("truncated signed bundle", truncated_signed),
            ("trailing data after CBOR break byte", &trailing_garbage),
        ];

        for (case, bytes) in malformed_cases {
            for (ks_label, ks) in [
                ("populated keystore", &keystore),
                ("empty keystore", &empty_keystore),
            ] {
                let _reason = assert_invalid_with_nonempty_reason(
                    verify_bundle(bytes, ks),
                    &format!("{case} ({ks_label})"),
                )?;
            }
        }

        Ok(())
    }

    #[test]
    fn test_verify_bundle_rejects_bib_not_targeting_payload() -> Result<()> {
        let secret = "my-secret-hamradio-key";
        let source = "dtn://alice/svc".parse::<Eid>()?;
        let destination = "dtn://bob/svc".parse::<Eid>()?;

        let (orig_bundle, binbundle) = Builder::new(source.clone(), destination)
            .with_payload(b"original payload".to_vec().into())
            .with_lifetime(Duration::from_secs(3600))
            .build(CreationTimestamp::now())
            .map_err(|e| anyhow!("Failed to build bundle: {e}"))?;

        let key = Key {
            key_type: Type::octet_sequence(secret.as_bytes()),
            key_algorithm: Some(KeyAlgorithm::HS256),
            operations: Some([Operation::Sign].into_iter().collect()),
            ..Default::default()
        };

        // Sign ONLY block #0 (primary block), leaving payload block #1 unsigned.
        let signed_bytes = Signer::new(&orig_bundle, &binbundle)
            .sign_block(
                0,
                SignerContext::HMAC_SHA2(ScopeFlags::default()),
                source,
                &key,
            )
            .map_err(|(_, e)| anyhow!("Failed to sign primary block: {e}"))?
            .rebuild()
            .map_err(|e| anyhow!("Failed to rebuild bundle: {e}"))?
            .into_vec();

        // Tamper with payload block #1 bytes (same length so CBOR framing remains intact).
        let mut tampered = signed_bytes.clone();
        let needle = b"original payload";
        let pos = tampered
            .windows(needle.len())
            .position(|w| w == needle)
            .ok_or_else(|| anyhow!("Expected payload bytes in rebuilt bundle"))?;
        tampered[pos..pos + needle.len()].copy_from_slice(b"tampered payload");

        let mut keystore = KeyStore::empty();
        keystore.add_key("dtn://alice/*", secret.as_bytes());

        // Both untampered and tampered bundles whose BIB does not cover payload #1 must be Invalid.
        let _reason_untampered = assert_invalid_with_nonempty_reason(
            verify_bundle(&signed_bytes, &keystore),
            "BIB targeting only block #0 (untampered payload)",
        )?;
        let _reason_tampered = assert_invalid_with_nonempty_reason(
            verify_bundle(&tampered, &keystore),
            "BIB targeting only block #0 (tampered payload)",
        )?;

        Ok(())
    }

    #[test]
    fn test_verify_bundle_rejects_security_source_mismatch() -> Result<()> {
        let bob_secret = "bob-shared-secret-key-32-bytes!!";
        let bob_key = load_key(Some(bob_secret), None)?;

        let alice_source = "dtn://alice/svc".parse::<Eid>()?;
        let bob_sec_source = "dtn://bob/svc".parse::<Eid>()?;
        let destination = "dtn://charlie/svc".parse::<Eid>()?;

        let (_orig_bundle, binbundle) = Builder::new(alice_source, destination)
            .with_payload(b"spoofed from alice".to_vec().into())
            .with_lifetime(Duration::from_secs(3600))
            .build(CreationTimestamp::now())
            .map_err(|e| anyhow!("Failed to build bundle: {e}"))?;

        // Sign bundle claiming primary.id.source = dtn://alice/svc using Bob's security_source and key.
        let (_signed, signed_bytes) = sign_bundle(&binbundle, &bob_key, Some(bob_sec_source))?;

        let mut keystore = KeyStore::empty();
        keystore.add_key("dtn://bob/*", bob_secret.as_bytes());

        let _reason = assert_invalid_with_nonempty_reason(
            verify_bundle(&signed_bytes, &keystore),
            "primary source alice signed by security_source bob",
        )?;

        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn test_keystore_and_load_key_reject_symlinks() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let real_key = dir.path().join("real.key");
        std::fs::write(&real_key, b"super-secret-key-material")?;
        let key_link = dir.path().join("link.key");
        std::os::unix::fs::symlink(&real_key, &key_link)?;

        let key_err = load_key(None, Some(&key_link.to_string_lossy()));
        assert!(key_err.is_err(), "load_key must reject symlink key files");

        let real_ks = dir.path().join("keystore.toml");
        std::fs::write(
            &real_ks,
            "[[keys]]\neid = \"dtn://alice/*\"\nkey = \"super-secret-key-material\"\n",
        )?;
        let ks_link = dir.path().join("keystore-link.toml");
        std::os::unix::fs::symlink(&real_ks, &ks_link)?;

        let ks_err = KeyStore::load_file(&ks_link);
        assert!(
            ks_err.is_err(),
            "KeyStore::load_file must reject symlink keystore files"
        );

        Ok(())
    }
}
