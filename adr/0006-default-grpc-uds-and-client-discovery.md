# ADR 0006: Default gRPC Unix Domain Socket Resolution and Client Auto-Discovery

- **Status**: Accepted
- **Scope**: `dtnpm-core` (`src/iam/grpc_guard.rs`, `src/lib.rs`) and `dtnpm` (`src/server.rs`)

## Context

[ADR 0005](0005-iam-grpc-security-gateway-and-pbac.md) defaulted `[grpc].address` to `127.0.0.1:50051` and `[grpc.auth].enabled = true` (fail-closed TCP), while leaving `[grpc.auth].socket-path = None` and requiring explicit `--socket` or `DTN_HDY_SOCKET` on CLI tools (`dtnping`, `dtnsend`, `dtnprint`, etc.). Consequently, local desktop operators had no Unix Domain Socket (UDS) bound or logged at startup, and local CLI invocations against the default loopback endpoint failed with `Unauthenticated` unless manually configured with a socket path or Bearer token.

## Decision

Introduce zero-config, OS-permission-protected default UDS resolution on Unix platforms alongside hardened socket lifecycle hygiene and bounded client-side loopback auto-discovery:

1. **Server Default UDS (`#[cfg(unix)]`)**:
   - When `[grpc].enabled = true`, `[grpc.auth].enabled = true`, `storage.in_memory = false`, `[grpc].address.port() == 50051`, and `[grpc.auth].socket-path` is unset (`None`), `HamServer` automatically resolves and binds a default UDS via `default_grpc_socket_path(Some(&data_dir))`:
     - **Priority 1**: `$XDG_RUNTIME_DIR/dtnpm/dtnpm.sock` (when `XDG_RUNTIME_DIR` is set, non-empty, and absolute, and the resulting path length is `<= 100` bytes).
     - **Priority 2**: `/run/dtnpm/dtnpm.sock` (when `/run/dtnpm` exists and is writable, e.g., systemd `RuntimeDirectory=dtnpm`).
     - **Priority 3**: `<data_dir>/dtnpm.sock` (when total byte length is `<= 100` bytes for `sockaddr_un.sun_path` safety; skip UDS binding if too long rather than falling back to world-writable `/tmp`).
   - Missing parent directories are created with mode `0700` on Unix without altering the permissions of an already existing directory (such as a systemd-managed `/run/dtnpm`).
   - Socket permissions default to `0600` for auto-defaulted user-private sockets (when `socket-group` is `None` and the resolved path is not `/run/dtnpm/dtnpm.sock`), or the configured `socket-mode` (default `0660`) when `socket-path`, `socket-group`, or `/run/dtnpm/dtnpm.sock` is used.
   - **Explicit opt-out**: Setting `[grpc.auth].socket-path = ""` disables automatic UDS binding.
   - **Stale socket hygiene**: Before unlinking an existing path, inspect it with `symlink_metadata` to confirm it is a Unix socket (`file_type().is_socket()` — never unlink regular files, directories, or symlinks) and probe it with `UnixStream::connect`; if connectable (or unverifiable), fail with a clear error instead of hijacking a live daemon's socket, and only unlink when confirmed stale (`ConnectionRefused`).
   - **Startup visibility**: Log the bound UDS path clearly at `INFO` level (`gRPC Unix Domain Socket listening on <path>`).

2. **Client Auto-Discovery (`prepare_grpc_endpoint`, `#[cfg(unix)]`)**:
   - Transport and authentication precedence: `--socket` > `DTN_HDY_SOCKET` > explicit Bearer token (`--token` / `--token-file` / `DTN_HDY_TOKEN` over TCP) > automatic UDS discovery.
   - Auto-discovery triggers **only** when neither a socket nor a token was supplied **and** `raw_endpoint` targets loopback (`127.0.0.1`, `localhost`, or `[::1]`) on default gRPC port `50051` (preserving multi-node and test isolation on non-default ports such as `-p 41234`, explicit `https://` endpoints, and remote hosts).
   - Probes candidates in order:
     1. `$XDG_RUNTIME_DIR/dtnpm/dtnpm.sock`
     2. `/run/dtnpm/dtnpm.sock`
     3. `$XDG_DATA_HOME/dtnpm/dtnpm.sock` (or `$HOME/.local/share/dtnpm/dtnpm.sock`)
   - Selects the first existing non-symlink Unix socket that accepts a live `UnixStream::connect` probe (skipping missing entries, non-sockets, symlinks, and stale dead sockets); otherwise falls back cleanly to TCP `raw_endpoint`.

## Consequences

- Provides zero-config, CRA-compliant, OS-permission-protected local CLI ergonomics on Unix desktops and systemd hosts while TCP `127.0.0.1:50051` remains fail-closed.
- Preserves strict isolation for remote hosts, non-default ports, and in-memory multi-node integration tests without requiring environment overrides.
- Prevents accidental deletion of non-socket files, symlink tampering, or hijacking of a live daemon's socket during restarts.
