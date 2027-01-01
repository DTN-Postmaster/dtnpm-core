# ADR 0007: Bounded Resource Primitives, `secrecy` Secret Filesystem Helpers, and CI Hardening

- **Status**: Accepted
- **Scope**: `dtnpm-core` (`src/bounded.rs`, `src/secure_fs.rs`, `src/lib.rs`, `Cargo.toml`, `scripts/check-security.sh`, `.github/workflows/ci.yml`)

## Context

Across the `dtn-postmaster` ecosystem, three recurring application-security hardening needs span `dtnpm-core`, CLAs, and CLI/WebUI binaries:

1. **Unbounded in-memory growth**: Ad-hoc `VecDeque` and `HashSet`/`BTreeSet` queues or deduplication caches exposed to radio or network peers risk memory exhaustion (DoS) when capacity caps or eviction policies are omitted or inconsistently implemented.
2. **Secret-file and CLI token ingestion**: Reading bearer tokens or key material directly via `std::fs::read_to_string` into raw `String` values exposes callers to symlink traversal, blocking indefinitely on FIFOs or device nodes, unbounded file reads, overly permissive file modes (`0644`), accidental disclosure in `Debug` output, and unzeroized heap copies.
3. **CI workflow and supply-chain hygiene**: Downloading external CI binaries (`protoc`, `gitleaks`, `zizmor`) without SHA-256 verification, retaining checkout git credentials on disk, running unguarded egress, and omitting static GitHub Actions auditing weaken supply-chain defenses under CRA and OWASP guidelines.

## Decision

1. **Shared Bounded Collections (`src/bounded.rs`)**:
   - Export `BoundedVecDeque<T>` and `BoundedSet<T: Ord + Clone>` with a panic-free minimum capacity invariant (`capacity >= 1`, clamping `0` to `1`) and lazy allocation.
   - Provide explicit backpressure semantics: drop-newest (`push_back_or_drop`, `try_insert`) and deterministic FIFO eviction (`push_back_evicting_oldest`, `insert_evicting`).

2. **Hardened Secret Filesystem & `secrecy` Integration (`src/secure_fs.rs`, `src/lib.rs`, `Cargo.toml`)**:
   - Depend on `secrecy = "0.10"` (sharing `zeroize` 1.x across the workspace) and re-export `ExposeSecret`, `SecretBox`, and `SecretString` from `dtnpm-core` so secrets are automatically redacted in `Debug` output and zeroized on drop.
   - Add Unix-only `libc = "0.2"` to implement `open_regular_nofollow` with safe `OpenOptionsExt::custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)` followed by `file.metadata()?.file_type().is_file()` on the open descriptor, rejecting symlinks, FIFOs, directories, and device nodes without TOCTOU races or blocking.
   - Provide `warn_if_permissive_mode` (emitting `tracing::warn!` on Unix `mode & 0o077 != 0`), bounded `read_secret_file` (default `DEFAULT_MAX_TOKEN_FILE_BYTES = 4096`, `Zeroizing` intermediate buffer, rejecting oversized/empty/non-UTF-8 files without leaking secret bytes in errors), and `resolve_cli_token` (preferring `--token-file` and emitting `tracing::warn!` when an inline token is supplied without `--token-file`).
   - Maintain strict production safety: zero `unsafe`, `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, or `unimplemented!()` in `src/`.

3. **CI & Security-Gate Hardening (`scripts/check-security.sh`, `.github/workflows/ci.yml`)**:
   - Add a `zizmor --offline .github/workflows` check to `scripts/check-security.sh` (failing under `--strict` in CI or full strict runs when `zizmor` is absent or reports findings; emitting `[WARN]` locally in non-CI `--staged-only` pre-commit or non-strict runs if absent).
   - Harden `.github/workflows/ci.yml` with workflow `concurrency` (`cancel-in-progress: true`), `permissions: {}` at workflow level with `contents: read` per job, `persist-credentials: false` on every `actions/checkout`, `step-security/harden-runner` (`egress-policy: audit`) pinned by full commit SHA as the first step of every job, and SHA-256 verification plus caching for `protoc`, `gitleaks`, and `zizmor`.

## Consequences

- Downstream `dtn-postmaster` crates gain reusable, panic-free bounded containers and hardened `SecretString` file/CLI helpers without duplicating platform-specific filesystem logic.
- Secret-file reads reject symlinks, FIFOs, and oversized inputs deterministically while guaranteeing `Debug` redaction and memory zeroization.
- GitHub Actions CI enforces static workflow auditing (`zizmor`), verified tool archive checksums, minimal token scopes, and runtime egress auditing.
