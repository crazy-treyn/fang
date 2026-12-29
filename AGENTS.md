# Working in the fang repository

- Target toolchain: **Blood 0.0.26+** (lockstep tags `vX.Y.Z` across all `pkg/*` subpackages).
- Keep pure codec packages (`pkg/core`, `pkg/tds`) strictly `caps: []` with zero FFI and zero network/filesystem/env dependencies in production code.
- Never leak application-specific concepts (`AORTA_*` env vars, catalog schemas, release updaters, product-specific limits) into `fang`. Limits must be caller-configurable with safe defaults.
- All TLS/transport paths fail closed by default: verified certificate chain + SAN hostname + SNI, TLS 1.2+, explicit opt-in only for local test endpoints/CAs, and zero secrets/tokens in error strings.
- Do not duplicate official Blood packages (`pkg/sql`, `pkg/pg`, `pkg/pool`, `pkg/bsqlite`) or `bloody-duck`.
- Verify changes with `blood check`, `blood test --all-reaching`, `blood lint`, and clean external-consumer integration checks.
