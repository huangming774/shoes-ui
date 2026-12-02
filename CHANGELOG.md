# Changelog

All notable changes to `shoes-ui` (`shoes-panel`) are documented in this file.

## [0.1.11] - 2026-12-02

### Security
- Prevented 2FA overwrite bypass when TOTP is already enabled and revoked all other active sessions on 2FA enable/disable.
- Redacted server-only private cryptographic material (`reality.private_key`, `reality.mldsa65_seed`, `wg_server_private_key`, `vless_decryption`, `client_ca_certs`) from read-only `/api/cluster/export`.
- Blocked SSRF and stored-secret exfiltration on cluster node testing and Telegram backup/notification testing when overriding target URLs; disabled cross-host HTTP redirects and rejected link-local/cloud metadata hosts (`169.254.0.0/16`, `fe80::/10`, `metadata.google.internal`).
- Upgraded `LoginGuard` to per-IP bucketing (eliminating global unauthenticated login lockout DoS), moved Argon2 verification onto `spawn_blocking`, added password length caps and dummy verification to mitigate timing enumeration, and removed modulo bias in token generation using `OsRng`.
- Added CSRF `Origin`/`Referer` verification on cookie-authenticated mutations, reverse-proxy `X-Forwarded-Proto: https` cookie `Secure` flag support, global HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store` on `/api/*`), and `0600` Unix permissions on `panel.db`.
- Enforced strict SHA-256 verification on one-click panel/`shoes` upgrades and initial `install.sh` downloads, and validated `--lifetime` CLI arguments on VLESS encryption keygen.

### Fixed
- Fixed UTF-8 multi-byte corruption in PostgreSQL placeholder rewriting (`rewrite_placeholders_for_pg`) and added SQL comment skipping.
- Fixed PostgreSQL schema probing (`to_regclass('users')` / `to_regclass('settings')`) and guarded JSONB casts for `port_range`.
- Fixed 3x-ui JSON importer silently dropping credentials for `hysteria2`, `tuic`, and `anytls` inbounds.
- Fixed per-client quota and expiry editing (`update_client`) and enforcement (`enforce_quotas_at_detailed`), plus automatic re-enabling of quota-disabled non-expired inbounds upon monthly traffic reset.
- Fixed sing-box 1.11+/1.12+ subscription compatibility by replacing deprecated `block` outbound with route `action: "reject"` and adding `dns.servers`.
- Exported TUIC `port_range` (`mport`/`ports`/`server_ports`) and `zero_rtt_handshake`, NaiveProxy `padding` flag, AnyTLS `padding_scheme`, Trojan/AnyTLS ML-DSA-65 `pqv`, and RFC-compliant `base64:` UTF-8 `profile-title` headers.
- Embedded TLS/ACME certificate assets (`certs/`, `acme/`, `acme-ip/`) inside portable `.db` backup snapshots and synchronized Telegram, Cluster, and Panel HTTPS state after restore.
- Added graceful `SIGTERM` handling for both `shoes-panel` and child `shoes` processes, exponential backoff in the process watchdog, and Telegram failure alerts for automatic IP SSL certificate renewal.

### Frontend
- Replaced eager full Ant Design Vue + 10-locale monolithic `2.47 MB` bundle with `unplugin-vue-components` tree-shaking, lazy-loaded views, lazy-loaded locales & Antd locale packs, and clean Rollup vendor chunking (entry chunk down to ~59 KB).
- Fixed broken standard-port 80/443 redirect URL (`https://host:/`), `<html lang>` overwrite for non-zh/en locales, 10-locale `formatDuration`, 401 stale `localStorage` token cleanup, and Persian (`fa`) RTL drawer placement & logical CSS properties.
- Added URL hash navigation (`#dashboard`..`#settings`), Page Visibility polling pause, incremental `since` log polling with auto-scroll & `.log` export, sortable tables, responsive modal grids, and unified WCAG AA semantic color tokens.
- Exposed previously hidden backend settings in UI: Outbound Group `default_member` & `url-test` probe parameters, DNS server timeouts/retries/cache, uTLS `fingerprint`, ShadowTLS v3 mTLS, WS `early_data_header_name`, Sudoku `custom_tables`, per-client quota/expiry, and manual Telegram backup toggle.

### DevOps & CI
- Added `.dockerignore`, `/health` endpoint + Docker `HEALTHCHECK`, optional `postgres` profile in `docker-compose.yml`, recursive `build.rs` asset tracking, and systemd sandboxing directives.
- Upgraded CI to run `bash -n install.sh`, 10-locale `npm run check:i18n`, `cargo clippy --all-targets -- -D warnings`, real `cfal/shoes` `shoes check` tests, and PostgreSQL 16 `postgres_full_suite`.
- Hardened `release.yml` with pre-release test/version-tag gates, per-job permissions, `cross` glibc compatibility for `x86_64-linux-gnu`, clean macOS archives, and prerelease `:latest` protection.

## [0.1.10] - 2026-11-30
- Hardened PostgreSQL migration, locked atomic restore, multi-instance 2FA replay guard, Telegram admin user ID isolation, and streaming backups.

## [0.1.9] - 2026-11-30
- Added 2FA (RFC 6238 TOTP) with recovery codes, Telegram proactive alerts & interactive bot, and dual SQLite/PostgreSQL storage engine.

## [0.1.8] - 2026-11-27
- Improved cluster token auth performance, SQLite error propagation, and `Arc` snapshot sharing.

## [0.1.7] - 2026-11-27
- Added lightweight multi-node cluster federation, regional aggregated subscriptions, and animated login artwork.

## [0.1.6] - 2026-11-26
- Added VPS egress quality and streaming/AI unlock diagnostics with 1-click routing rule creation.

## [0.1.5] - 2026-11-26
- Added single-port 443 multi-SNI mux, WireGuard VPN server, REALITY probe picker, subscription templates, batch/3x-ui migration, PQ-KX/mTLS/Sudoku, and 10-language i18n with RTL.
