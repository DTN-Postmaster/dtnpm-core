//! Hardened secret-file I/O and CLI bearer-token resolution backed by [`secrecy`].
//!
//! Protects credential ingestion against symlink traversal, blocking on FIFOs/device nodes,
//! unbounded reads, overly permissive file permissions, and accidental secret disclosure in debug
//! logs or unzeroized heap buffers.

use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

use anyhow::Context;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

/// Default maximum size (in bytes) permitted when reading a secret or bearer-token file.
pub const DEFAULT_MAX_TOKEN_FILE_BYTES: u64 = 4096;

/// Opens `path` for reading without following symbolic links or blocking on FIFOs, then verifies
/// on the open file descriptor that the target is a regular file.
///
/// On Unix, uses `O_NOFOLLOW | O_NONBLOCK` so symlinks fail atomically (`ELOOP`) and named pipes
/// (FIFOs) never block before `file.metadata()?.file_type().is_file()` rejects them without a
/// TOCTOU race.
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("'{}' is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }

    #[cfg(not(unix))]
    {
        let symlink_meta = std::fs::symlink_metadata(path)?;
        if symlink_meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("'{}' is a symbolic link", path.display()),
            ));
        }
        let file = OpenOptions::new().read(true).open(path)?;
        let metadata = file.metadata()?;
        if !metadata.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("'{}' is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }
}

/// Emits a `tracing::warn!` if `path` has group or other permission bits set (`mode & 0o077 != 0`)
/// on Unix.
///
/// On non-Unix platforms this function is a no-op.
pub fn warn_if_permissive_mode(path: &Path, label: &str) {
    #[cfg(unix)]
    {
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            warn_if_permissive_metadata(&meta, path, label);
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (path, label);
    }
}

#[cfg(unix)]
fn warn_if_permissive_metadata(meta: &std::fs::Metadata, path: &Path, label: &str) {
    use std::os::unix::fs::PermissionsExt;

    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        tracing::warn!(
            path = %path.display(),
            mode = format_args!("{mode:04o}"),
            "{label} has overly permissive permissions (mode {mode:04o}); recommend chmod 0600"
        );
    }
}

/// Reads a UTF-8 secret from a regular, non-symlink file up to `max_bytes`, trims surrounding
/// whitespace, rejects empty files, warns on overly permissive Unix modes, and returns a
/// [`SecretString`].
///
/// Intermediate byte buffers are wrapped in [`Zeroizing`] so raw secret bytes are wiped on drop
/// across both success and error paths. Error messages never include the secret contents.
pub fn read_secret_file(path: &Path, max_bytes: u64) -> anyhow::Result<SecretString> {
    let file = open_regular_nofollow(path)
        .with_context(|| format!("Failed to open secret file '{}'", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("Failed to inspect metadata for '{}'", path.display()))?;

    #[cfg(unix)]
    warn_if_permissive_metadata(&meta, path, "Secret file");

    if meta.len() > max_bytes {
        anyhow::bail!(
            "Secret file '{}' exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        );
    }

    let mut buf = Zeroizing::new(Vec::new());
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .with_context(|| format!("Failed to read secret file '{}'", path.display()))?;

    if (buf.len() as u64) > max_bytes {
        anyhow::bail!(
            "Secret file '{}' exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        );
    }

    let raw_str = std::str::from_utf8(&buf).with_context(|| {
        format!(
            "Secret file '{}' does not contain valid UTF-8",
            path.display()
        )
    })?;
    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        anyhow::bail!("Secret file '{}' is empty", path.display());
    }

    Ok(SecretString::from(trimmed.to_owned()))
}

/// Resolves an optional CLI/environment bearer token from `--token-file` or an inline secret.
///
/// Precedence:
/// 1. If `token_file` is provided, delegates to [`read_secret_file`].
/// 2. Otherwise, if `token` is provided and non-empty after trimming, emits a `tracing::warn!`
///    advising operators to prefer `--token-file` or a local Unix Domain Socket, and returns the
///    trimmed [`SecretString`].
/// 3. Otherwise returns `Ok(None)`.
pub fn resolve_cli_token(
    token: Option<SecretString>,
    token_file: Option<&Path>,
    max_bytes: u64,
) -> anyhow::Result<Option<SecretString>> {
    if let Some(path) = token_file {
        return read_secret_file(path, max_bytes).map(Some);
    }

    if let Some(inline) = token {
        let trimmed = inline.expose_secret().trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        tracing::warn!(
            "Inline bearer token supplied without --token-file; prefer --token-file (0600) or a local Unix Domain Socket to avoid exposing secrets in process listings"
        );
        if trimmed.len() == inline.expose_secret().len() {
            return Ok(Some(inline));
        }
        return Ok(Some(SecretString::from(trimmed.to_owned())));
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log_buffer::{LogBuffer, LogBufferLayer};
    use secrecy::SecretBox;
    use std::fs;
    use std::time::{Duration, Instant};
    use tracing_subscriber::layer::SubscriberExt;

    #[test]
    fn test_read_secret_file_valid_and_debug_redaction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secret_path = dir.path().join("token.txt");
        let secret_value = "super-sensitive-bearer-token-9f8e7d";
        fs::write(&secret_path, format!("  {secret_value}\n")).expect("write secret");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
        }

        let secret =
            read_secret_file(&secret_path, DEFAULT_MAX_TOKEN_FILE_BYTES).expect("read secret");
        assert_eq!(secret.expose_secret(), secret_value);

        // Debug representation of SecretString and SecretBox must never leak the plaintext.
        let dbg_str = format!("{secret:?}");
        assert!(!dbg_str.contains(secret_value));
        assert!(dbg_str.contains("REDACTED"));

        let boxed = SecretBox::new(Box::new(secret_value.to_string()));
        let dbg_box = format!("{boxed:?}");
        assert!(!dbg_box.contains(secret_value));
        assert!(dbg_box.contains("REDACTED"));
    }

    #[test]
    fn test_read_secret_file_rejects_empty_and_whitespace() {
        let dir = tempfile::tempdir().expect("tempdir");

        let empty_path = dir.path().join("empty.txt");
        fs::write(&empty_path, b"").expect("write empty");
        let err = read_secret_file(&empty_path, DEFAULT_MAX_TOKEN_FILE_BYTES)
            .expect_err("empty file must fail");
        assert!(err.to_string().contains("empty"));

        let ws_path = dir.path().join("whitespace.txt");
        fs::write(&ws_path, b"   \r\n\t  ").expect("write whitespace");
        let err = read_secret_file(&ws_path, DEFAULT_MAX_TOKEN_FILE_BYTES)
            .expect_err("whitespace-only file must fail");
        assert!(err.to_string().contains("empty"));
    }

    #[test]
    fn test_read_secret_file_rejects_oversized_and_allows_exact_bound() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exact_path = dir.path().join("exact.txt");
        let exact_payload = "a".repeat(32);
        fs::write(&exact_path, &exact_payload).expect("write exact");

        let ok = read_secret_file(&exact_path, 32).expect("exact bound must succeed");
        assert_eq!(ok.expose_secret(), exact_payload);

        let oversized_path = dir.path().join("oversized.txt");
        let oversized_payload = "SECRET_NEVER_LEAK_".to_string() + &"x".repeat(32);
        fs::write(&oversized_path, &oversized_payload).expect("write oversized");

        let err = read_secret_file(&oversized_path, 32).expect_err("oversized file must fail");
        let msg = err.to_string();
        assert!(msg.contains("exceeds maximum allowed size"));
        assert!(!msg.contains("SECRET_NEVER_LEAK_"));
    }

    #[test]
    fn test_read_secret_file_rejects_invalid_utf8() {
        let dir = tempfile::tempdir().expect("tempdir");
        let bin_path = dir.path().join("binary.bin");
        fs::write(&bin_path, [0xff, 0xfe, 0x00, 0x80]).expect("write binary");

        let err = read_secret_file(&bin_path, DEFAULT_MAX_TOKEN_FILE_BYTES)
            .expect_err("non-utf8 file must fail");
        assert!(err.to_string().contains("UTF-8"));
    }

    #[test]
    fn test_open_regular_nofollow_rejects_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = open_regular_nofollow(dir.path()).expect_err("directory must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[cfg(unix)]
    #[test]
    fn test_open_regular_nofollow_rejects_symlink() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target_path = dir.path().join("real.txt");
        let link_path = dir.path().join("link.txt");
        fs::write(&target_path, "valid-token\n").expect("write target");
        std::os::unix::fs::symlink(&target_path, &link_path).expect("create symlink");

        let err = open_regular_nofollow(&link_path).expect_err("symlink must be rejected");
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));

        let read_err = read_secret_file(&link_path, DEFAULT_MAX_TOKEN_FILE_BYTES)
            .expect_err("read_secret_file must reject symlink");
        assert!(read_err.to_string().contains("Failed to open secret file"));
    }

    #[cfg(unix)]
    #[test]
    fn test_open_regular_nofollow_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fifo_path = dir.path().join("secret.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed");

        let start = Instant::now();
        let err = open_regular_nofollow(&fifo_path).expect_err("FIFO must be rejected");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "open_regular_nofollow blocked on FIFO"
        );
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let start_read = Instant::now();
        let read_err = read_secret_file(&fifo_path, DEFAULT_MAX_TOKEN_FILE_BYTES)
            .expect_err("read_secret_file must reject FIFO");
        assert!(
            start_read.elapsed() < Duration::from_secs(2),
            "read_secret_file blocked on FIFO"
        );
        assert!(read_err.to_string().contains("Failed to open secret file"));
    }

    #[cfg(unix)]
    #[test]
    fn test_warn_if_permissive_mode_emits_only_when_permissive() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let strict_path = dir.path().join("strict.token");
        let loose_path = dir.path().join("loose.token");
        fs::write(&strict_path, "secret-1\n").expect("write strict");
        fs::write(&loose_path, "secret-2\n").expect("write loose");
        fs::set_permissions(&strict_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        fs::set_permissions(&loose_path, fs::Permissions::from_mode(0o644)).expect("chmod 644");

        let log_buf = LogBuffer::new(32);
        let subscriber = tracing_subscriber::registry().with(LogBufferLayer::new(log_buf.clone()));
        tracing::subscriber::with_default(subscriber, || {
            warn_if_permissive_mode(&strict_path, "Strict token file");
            assert!(
                log_buf.list_entries().is_empty(),
                "0600 file must not emit warning"
            );

            warn_if_permissive_mode(&loose_path, "Loose token file");
            let entries = log_buf.list_entries();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].level, "WARN");
            assert!(entries[0].message.contains("Loose token file"));
            assert!(entries[0].message.contains("0644"));
        });
    }

    #[test]
    fn test_resolve_cli_token_precedence_and_inline_warning() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_path = dir.path().join("cli.token");
        fs::write(&file_path, "file-secret-value\n").expect("write token file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&file_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        // Neither provided -> Ok(None)
        let none =
            resolve_cli_token(None, None, DEFAULT_MAX_TOKEN_FILE_BYTES).expect("none resolves");
        assert!(none.is_none());

        // Whitespace-only inline -> Ok(None) without warning
        let log_buf = LogBuffer::new(32);
        let subscriber = tracing_subscriber::registry().with(LogBufferLayer::new(log_buf.clone()));
        tracing::subscriber::with_default(subscriber, || {
            let empty_inline = resolve_cli_token(
                Some(SecretString::from("   \n ")),
                None,
                DEFAULT_MAX_TOKEN_FILE_BYTES,
            )
            .expect("empty inline");
            assert!(empty_inline.is_none());
            assert!(log_buf.list_entries().is_empty());

            // Inline without token_file -> warns and never logs the secret
            let inline_secret = "inline-secret-do-not-log";
            let resolved = resolve_cli_token(
                Some(SecretString::from(format!(" {inline_secret} "))),
                None,
                DEFAULT_MAX_TOKEN_FILE_BYTES,
            )
            .expect("inline resolves")
            .expect("some token");
            assert_eq!(resolved.expose_secret(), inline_secret);

            let entries = log_buf.list_entries();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].level, "WARN");
            assert!(entries[0].message.contains("--token-file"));
            assert!(!entries[0].message.contains(inline_secret));
        });

        // token_file takes precedence over inline token and does not emit inline warning
        let log_buf2 = LogBuffer::new(32);
        let subscriber2 =
            tracing_subscriber::registry().with(LogBufferLayer::new(log_buf2.clone()));
        tracing::subscriber::with_default(subscriber2, || {
            let resolved = resolve_cli_token(
                Some(SecretString::from("ignored-inline")),
                Some(&file_path),
                DEFAULT_MAX_TOKEN_FILE_BYTES,
            )
            .expect("file resolves")
            .expect("some token");
            assert_eq!(resolved.expose_secret(), "file-secret-value");
            assert!(log_buf2.list_entries().is_empty());
        });
    }
}
