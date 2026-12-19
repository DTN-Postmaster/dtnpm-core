# ADR 0004: Contact Plan Scheduling, Coordinator Backoff, and Pure-Rust `yaml_serde`

- **Status**: Accepted (Amended by `dtnpm/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md`)
- **Scope**: `dtnpm-core` (`src/coordinator/mod.rs`, `src/routing.rs`, `Cargo.toml`)

> [!IMPORTANT]
> **Amended by `dtnpm/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md`**:
> - The fixed 1-second failure cooldown in Decision 1 is superseded by **exponential backoff with jitter** (reset on successful connect and on pause/disable, optional `max_retries`, hard stop on window expiry).
> - Runtime TOML configuration mutations must use `toml_edit` in-place patching (never `toml::Value` re-serialization) to preserve comments and formatting; `config.toml` is canonical, while `.yaml` hot-writes via `yaml_serde` are legacy best-effort with a `warn!`.

## Context
The scheduled contact coordinator drives radio links (`start_contact` / `end_contact`), and the router/coordinator parse operator contact plans and static route files (YAML and TOML). Three risks were identified:
1. Tight spin-loop CPU exhaustion when waking slightly early before `next_start` or immediately retrying a failing `start_contact`.
2. Supply-chain exposure to unmaintained C bindings via `serde_yaml` -> `unsafe-libyaml` (`RUSTSEC-2024-0449`).

## Decision
1. Add an explicit early-wakeup guard (`current_now < next_start`) and a 1-second failure cooldown backoff inside `Coordinator` (`src/coordinator/mod.rs`). *(Superseded by `dtnpm/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md`: use exponential backoff with jitter, reset on connect or pause/disable, optional `max_retries`, and stop on window expiry.)*
2. Replace `serde_yaml` with `yaml_serde = "0.10"` (pure-Rust `libyaml-rs`) across `dtnpm-core`, and support native `.toml` route persistence in `RouteManager` (`src/routing.rs`). *(Clarified by `dtnpm/adr/0026-cla-lifecycle-invariants-and-lossless-config-persistence.md`: runtime `.toml` mutations must use `toml_edit` to preserve comments/formatting; `.yaml` hot-writes are legacy best-effort with a `warn!`.)*

## Consequences
- Eliminates `unsafe-libyaml` and `RUSTSEC-2024-0449` completely from the dependency graph.
- Prevents CPU saturation on embedded hardware when a radio CLA is temporarily unavailable.
