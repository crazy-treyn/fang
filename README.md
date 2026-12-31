# fang

Pure-Blood database and cloud warehouse drivers — selectively pulled by subpackage path, lockstep-tagged, and built for Blood `0.0.28+`.

## Packages

| Path | Package | Caps / FFI | Role |
|---|---|---|---|
| `pkg/core` | `fang.core` | `caps: []` | Shared redacted error kinds, retryability, limits, and column/dialect descriptors (complements official `pkg/sql`). |
| `pkg/tls` | `fang.tls` | `caps: [.Clock, .Net]` + static AWS-LC FFI | Cross-platform verified TLS 1.3/1.2 transport (pinned static AWS-LC with X25519MLKEM768 hybrid PQ, ECDHE+AEAD-only TLS 1.2, TLS-first ALPN `tds/8.0`, TLS-after-PRELOGIN for TDS 7.4, HTTPS `http/1.1`, RS256/SHA-256; zero system OpenSSL). |
| `pkg/tds` | `fang.tds` | `caps: []` | Pure-Blood TDS 7.4 & 8.0 wire codecs (packet framing, PRELOGIN, SQL-auth & Entra FEDAUTH LOGIN7, routing tokens, SQLBatch, structured ERROR/INFO & typed results). |
| `pkg/mssql` | `fang.mssql` | `caps: [.Clock, .Net]` | SQL Server TDS 7.4 / 8.0 driver and shared TDS session/routing engine. |
| `pkg/fabric` | `fang.fabric` | `caps: [.Clock, .Net]` | Microsoft Fabric Warehouse driver layered over `fang.mssql`/`fang.tds` — fail-closed verified TLS 1.2+ (`Auto` TDS 8.0 strict with safe pre-auth TDS 7.4 mandatory STARTTLS fallback, or explicit `StrictTds8`/`MandatoryTds74`), Entra-only FEDAUTH, gateway routing redirects, `24556`/`24706` snapshot-conflict classification, and Fabric metadata/`AS CLONE OF` helpers. |
| `pkg/bigquery` | `fang.bigquery` | `caps: [.Clock, .Net]` | Pure-Blood Google BigQuery REST v2 JSON + OAuth2/RS256 JWT client. |
| `pkg/snowflake` | `fang.snowflake` | `caps: [.Clock, .Net]` | Pure-Blood Snowflake SQL API v2 + internal session protocol + RS256 JWT/PAT/OAuth client. |

## Design Principles

- **Selective subpackage pulling:** Consumers pull only the driver they need via `.Git { url: "https://github.com/crazy-treyn/fang", tag: "vX.Y.Z", path: "pkg/<driver>" }`. Pure codec packages (`fang.core`, `fang.tds`) require zero host capabilities and zero FFI.
- **Complement, never duplicate:** Official Blood packages (`pkg/sql`, `pkg/pg`, `pkg/pool`, `pkg/bsqlite`) and [Bloody Duck](https://github.com/crazy-treyn/bloody-duck) (`pkg/duckdb`) own PostgreSQL, SQLite, pooling, and DuckDB. `fang` owns the transports and warehouse protocols Blood doesn't ship.
- **Fail-closed security:** Verified TLS certificates, strict SAN/SNI hostname checks, redacted diagnostics, and explicit auth policies by default.
