# Hunt Tor Browser (`tor_browser.happ`) Architecture & Status

## 1. Upstream Arti `.onion` Client (`onion-service-client`) Status

Checked upstream Tor Project Arti status:
- **Feature flag**: `arti-client` (`0.49` series) provides `.onion` client routing behind `features = ["onion-service-client"]`.
- **Opt-in requirement**: Even with `onion-service-client` compiled in, Arti refuses `.onion` addresses by default unless enabled per stream (`StreamPrefs::connect_to_onion_services(BoolOrAuto::Explicit(true))`) or in config (`[address_filter] allow_onion_addrs = true`).
- **Known caveats**: Tor Project still documents anonymity-equivalence and side-channel security caveats relative to C Tor, and `arti-client` + `rustls` require full Rust `std`, an async reactor (`tokio` / `async-std`), threads, timers, and TCP streams.

## 2. Implementation Status Matrix

| Component | Status | Implementation Location & Details |
|---|---|---|
| **Signed Ring 3 `.happ` shell** | **IMPLEMENTED** | `userland/tor_browser` packaged & Ed25519-signed onto `target/apps_disk.img` (`HNTHAPP2`), `net_policy = 1`, `Network(Tor)` + `File(RW)` + `Endpoint(R)` caps only (`Camera`/`Mic` denied `-13 EACCES`). |
| **`Transport` trait boundary** | **IMPLEMENTED** | `userland/hunt_browser/src/transport.rs`: `connect`, `write`, `read`, `close`, `circuit_info`, `new_identity`, `is_available`. |
| **Shipped network transport** | **UNAVAILABLE (No Fake Transport)** | `tor_browser.happ` compiles **only** `UnavailableTransport`; always reports `"Network: not available"` and `CircuitInfo::Unavailable`. `MockTransport` is gated strictly behind `#[cfg(any(test, feature = "mock-transport"))]` and excluded from `tor_browser.happ`. |
| **HTTP/1.1 framer & cookies** | **IMPLEMENTED** | `userland/hunt_browser/src/http.rs`: fixed Tor-Browser-like `User-Agent`, `Accept-Language: en-US,en;q=0.5`, `Content-Length`, `Transfer-Encoding: chunked` decoder, session-only `CookieJar` (cleared on `"New Identity"`), port 53 & `javascript:`/`file:` schemes rejected. |
| **HTML5 & CSS subset + layout** | **IMPLEMENTED** | `userland/hunt_browser/src/html_css.rs`, `layout.rs`: DOM/CSS parser with hard limits (`512` nodes, `32` depth, `128` rules), blocks, inline, `#RGB`/`#RRGGBB`/named colors, links, `ul`/`ol`/`li` lists, `img`, `flex` (`row`/`column`/`gap`/`justify-content`). Zero `<script>`/`on*`/`<iframe>`/`<object>`/`<embed>`, zero plugins. |
| **Image decode & metadata scrub** | **IMPLEMENTED** | `userland/hunt_browser/src/image.rs`: PNG (reuses `kernel/src/gui/png_dec.rs` RFC 1951 DEFLATE), GIF87a/89a LZW, JPEG `SOF0` baseline MCU/IDCT; strips PNG `tEXt`/`iTXt`/`zTXt`/`eXIf`/`tIME`, JPEG `APP1..APP15`/`COM`, and GIF comment extensions (`21 FE`). |
| **Tabs & window buckets** | **IMPLEMENTED** | `BrowserShell`: up to `8` isolated tabs (`tab_id` stream isolation tag passed to `Transport::connect`), address bar, fixed window size buckets (`1000x800`, `1200x900`, `1400x1000`), `"New Identity"` reset. |
| **Fuzzing (`fuzz_browser_parsers`)** | **IMPLEMENTED** | `fuzz/fuzz_targets/fuzz_browser_parsers.rs`: wired into `tests/fuzz_parsers.sh` and `.github/workflows/soak.yml` (`3600s` default 1h CI target; local smoke run passed with 0 crashes). |
| **Live TLS (`rustls`), Arti & `.onion` fetch** | **WAITING FOR NETWORK / VENDORING** | Requires running `tools/vendor_browser_deps.sh` once online, passing the minimal link-proof `.happ` (`arti-client` + `rustls` over `hunt_std`), and implementing `ArtiRustlsTransport: Transport`. |

## 3. Limits vs Real Tor Browser

Even once `arti-client` and `rustls` are linked into `ArtiRustlsTransport`, `tor_browser.happ` has explicit scope and hardening boundaries compared to upstream Tor Browser (Firefox ESR + C Tor):

1. **Rendering Engine & Web Compatibility**:
   - **Hunt Tor Browser**: Static HTML5 subset + CSS subset (`block`/`inline`/`flex`, limited selectors). Complex SPAs, CSS Grid, SVG-in-HTML, WebFonts, forms/POST, and rich tables will not render with full fidelity.
   - **Real Tor Browser**: Full Gecko layout, full CSS, WebFonts, HTML5 media.
2. **JavaScript & Active Content**:
   - **Hunt Tor Browser**: Zero JavaScript engine, zero JIT, zero WASM, zero plugins, `<script>` and `on*` attributes dropped at parse time. Eliminates JIT/Spectre/Canvas2D/WebAudio/WebRTC JS fingerprinting surfaces entirely, at the cost of breaking JS-required sites.
   - **Real Tor Browser**: Full SpiderMonkey JS with Safest/Safer/Standard security slider and NoScript.
3. **Process Isolation**:
   - **Hunt Tor Browser**: Single Ring 3 `.happ` process inside Hunt OS's `12 MiB` isolated user arena (kernel enforces `Camera`/`Mic` denial, no host filesystem exposure, scrubbed vault writes, and syscall-level `KernelKillSwitch`).
   - **Real Tor Browser**: Multi-process content sandboxes (site isolation / Fission).
4. **Protocol & Network Layer**:
   - **Hunt Tor Browser**: HTTP/1.1 only (no HTTP/2 HPACK/multiplexing or HTTP/3 QUIC); no Onion-Location header automation or Tor Circuit Display UI until Arti is wired; traffic-analysis resistance relies on Arti stream isolation and kernel kill switch rather than Tor Browser's full circuit-padding ecosystem.
   - **Real Tor Browser**: HTTP/1.1, HTTP/2, HTTP/3 (over Tor exit policies where applicable), C Tor / Arti Vanguards, mature TorButton/NoScript integration.
5. **First-Step Verification When Network Returns**:
   - Before wiring `arti-client` + `rustls` into `tor_browser.happ`:
     1) Run `tools/vendor_browser_deps.sh` (enforces `>= 14` day release age and locks SHA-256 checksums into `docs/VENDOR_HASHES.md`).
     2) Build a minimal link-proof `.happ` linking `arti-client` + `rustls` against `userland/hunt_std` (`std` PAL gaps check), bootstrap Arti in QEMU, fetch one live HTTPS page, and report any remaining missing `std`/OS syscalls before integrating `ArtiRustlsTransport`.
