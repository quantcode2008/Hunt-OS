# Hunt OS Vendored Browser Crate Checksums

**Status**: `PENDING ONLINE VENDOR RUN` — `tools/vendor_browser_deps.sh` has been prepared but **not executed** because this environment is offline.

When outbound network access is available:
1. Run `./tools/vendor_browser_deps.sh` to resolve `rustls`, `rustls-webpki`, `arti-client` (`onion-service-client`), `tokio`, `png`, `jpeg-decoder`, and `gif` into `.cargo-cache/vendor`, pin exact versions in `Cargo.lock`, enforce **minimum release age >= 14 days**, and populate the verified SHA-256 checksum table below.
2. Run `./tools/vendor_browser_deps.sh --verify` in CI and local builds to fail closed if any vendored crate differs from its recorded SHA-256 checksum.

| Crate | Version | Tree SHA-256 | Published At |
|---|---|---|---|
| *(pending online vendoring run)* | — | — | — |
