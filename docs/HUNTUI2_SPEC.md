# HuntUI v2 Design Specification (`docs/HUNTUI2_SPEC.md`)

**Status:** UI2 Design & Architecture Target Specification  
**Design Sources:**
- Image 1 — Glass Mode (`1600 × 900` 16:9 reference): [glass.png](file:///home/smileyface/Desktop/Hunt-OS/docs/design/glass.png)
- Image 2 — Pixel Console Mode (`1448 × 1086` upscaled 4:3 render of `640 × 480` / `80 × 60` logical grid): [pixel.png](file:///home/smileyface/Desktop/Hunt-OS/docs/design/pixel.png)

**Design Invariants (from UI2 Rules):**
- Compositor (`compositor_svc.happ`) and all apps execute in Ring 3 (`CPL=3`), one process per app, strictly confined to `.happ` Ed25519 manifest capabilities.
- Kernel (`U=0`) owns the top **Trusted Bar** strip and renders only verified kernel state.
- **Pixel Console Mode** (`640 × 480`, 16 colors, purple frames, `8 × 8` font, F-key bar) is always reachable via `Ctrl+Alt+F1` and is the automatic fallback if the compositor dies twice within 60 seconds.
- **Adaptive Quality:** If any Glass frame render exceeds `16 ms`, blur/glow effects automatically degrade to flat fills.
- **Zero JS / Zero Telemetry / Tor-VPN Only:** No JavaScript runtime, no outbound telemetry, no clearnet bypass outside Tor/WireGuard routes.
- **Honesty Policy:** Unimplemented hardware/services must be hidden or explicitly labeled `"Not available"` (never faked).

---

## 1. Extracted Design Tokens

### 1.1 Color Tokens — Glass Mode (`glass.png`)

Sampled directly from the `1600 × 900` target mockup (converted to composited/alpha tokens for the Ring 3 compositor):

| Token Name | Hex / RGBA Value | Usage & Visual Role | Contrast / Rule |
| :--- | :--- | :--- | :--- |
| `glass.canvas.base` | `#050507` | Underlying desktop canvas / deep shadow | Base fallback when wallpaper disabled |
| `glass.surface.topbar` | `#060608` (`alpha 0.90`) | Top Kernel Trusted Bar fill (`y = 0..48` @ 1600×900) | Kernel-owned `U=0` |
| `glass.surface.rail` | `#09090B` (`alpha 0.88`) | Left vertical icon navigation rail | Right edge subtle crimson hair-glow |
| `glass.surface.card` | `#0B0B0D` (`alpha 0.78`) | Translucent dark glass window & sidebar card fill | Drops blur to flat `#0B0B0D` at `> 16 ms` |
| `glass.surface.elevated` | `#121215` (`alpha 0.85`) | Tab strip, inner buttons (`Privacy`, `Security`, `Docs`), launcher tiles | Flat fill fallback supported |
| `glass.surface.input` | `#16161A` (`alpha 0.90`) | Browser URL field, launcher search bar | High-contrast text container |
| `glass.surface.dock` | `#09090C` (`alpha 0.88`) | Bottom centered launcher dock capsule | Chamfered capsule |
| `glass.border.crimson` | `#C5191B` | Primary `1 px` sharp outer frame stroke around active windows/cards/dock | Persona-tinted (`Work-WG` cyan, etc.) |
| `glass.glow.crimson` | `rgba(225, 29, 36, 0.35)` | `2–3 px` soft neon bloom surrounding card borders | **Dropped cleanly to `0 px` if frame `> 16 ms`** |
| `glass.border.subtle` | `#2E1618` / `#2A2A2E` | Internal card rules (`1 px`), button outlines, topbar separators (`#551A20`) | Non-text divider |
| `glass.accent.brandRed` | `#E11D24` / `#FF262D` | Hunt OS Fox wireframe emblem, active Rail indicator fill (`#390303` BG, `#C5191B` border) | Signature brand accent |
| `glass.accent.activeItem` | `#8A0700` | Launcher active category row (`All Applications`) & `New Identity` button (`#B91C1C` / `#D15659` edge) | Action fill (`#F8FAFC` text) |
| `glass.status.okGreenBg` | `#09280B` / `#15803D` | `TRUSTED PATH ACTIVE`, `TOR ON`, `VPN UP` badge fill | Pair with `glass.status.okGreenFg` |
| `glass.status.okGreenFg` | `#4ADE80` / `#22C55E` | Healthy status text, `Kill switch: ACTIVE`, `Stream isolated`, `Circuit: 3 hops`, `Online` | WCAG AA+ on dark fill |
| `glass.status.denyRedBg` | `#3A0808` / `#5C0B0A` | `CAM OFF`, `MIC OFF` badge fill | Hardware deny indicator |
| `glass.status.denyRedFg` | `#FF6B6B` | `Denied: CAM, MIC, HW` text & red padlock glyphs | High visibility alert text |
| `glass.status.personaBg` | `#3B0D49` (edge `#C026D3`) | `Anon-Tor` Trusted Bar persona pill (`#E329EF` border/glow) | `Anon-Tor` Violet-Magenta |
| `glass.text.primary` | `#F4F4F5` | Titles, nav labels, `HUNT NEWS`, primary body text | Primary readable ink |
| `glass.text.secondary` | `#A1A1AA` | Subtitle metadata, inactive tabs, launcher categories, clock/footer | Secondary captions |
| `glass.text.linkRed` | `#EF4444` | Action links (`revoke \| inspect`), terminal prompt highlight | Interactive danger/inspect links |

### 1.2 Color Tokens — Pixel Console Mode (`pixel.png` + `HUNT_PALETTE_RGB`)

`pixel.png` (`1448 × 1086`, exact `2.2625×` upscale of `640 × 480`) uses a strict **16-color indexed palette (`4-bpp`, `0..15`)** pairing high-contrast terminal colors with vivid purple (`#B442F2`) single/double box-drawing frames:

| Index | Pixel Console Role (`pixel.png`) | Sampled Hex (`pixel.png`) | Existing Kernel Palette (`HUNT_PALETTE_RGB`) | Element Usage |
| :--- | :--- | :--- | :--- | :--- |
| `0` | Void Black | `#000000` | `#070A10` (Obsidian) | Primary client background, Trusted Bar canvas |
| `1` | Deep Indigo/Midnight | `#00024A` | `#0E141F` (Midnight) | `Quick Settings` icon well / Onion shadow accents |
| `2` | Slate Footer Gray | `#454444` | `#182234` (SlateSurface) | Bottom F-key strip fill (`F1..F5`, `Audit log: OK`) |
| `3` | Frame Dim Purple / Steel | `#501B71` | `#334155` (SteelBorder) | Dimmed separators / inactive rules |
| `4` | Muted Ash Gray | `#919191` | `#94A3B8` (MutedAsh) | `[ OFF ]` indicators (e.g., Bluetooth), dim metadata |
| `5` | Soft White / Silver | `#D2D3D2` | `#E2E8F0` (CloudText) | Standard body copy, button bracket text |
| `6` | Pure White | `#FAFAF9` | `#F8FAFC` (PureSnow) | Panel titles (`TOR BROWSER`, `HUNT NEWS`), F-key labels |
| `7` | Dark Crimson | `#6B0A0D` | `#B91C1C` (DeepCrimson) | Error background pill |
| `8` | Bright Alert Red | `#F90607` | `#FF6B6B` (AlertRed) | `CAM:OFF`, `MIC:OFF`, `LOCKED`, `Denied: CAM MIC HW` |
| `9` | Deep Forest Green | `#116B14` | `#15803D` (ForestGreen) | Active tunnel fill (`Packets` bar base) |
| `10` | Neon Mint / Matrix Green | `#11F704` | `#4ADE80` (MintGreen) | `TRUSTED`, `TOR:ON`, `VPN:ON`, `Circuit: 3 hops`, `Origin:`, `OK` |
| `11` | Dark Amber | `#7A4206` | `#B45309` (DeepAmber) | Fingerprint badge / caution contrast |
| `12` | Bright Focus Yellow | `#FDF805` | `#FBBF24` (BrightAmber) | Focused button box (`[ New Identity ]`), focused App box (`TERMINAL`), `FILES` folder icon |
| `13` | Deep Royal Purple | `#37094C` | `#4338CA` (DeepIndigo) | Onion sprite shading, badge backdrop |
| `14` | Neon Cyan | `#09F5F9` | `#38BDF8` (SkyCyan) | Clickable HuntDoc links (`Privacy`, `Security`, `Docs`, `Forum`, `revoke`, `inspect`, `close`), `HEX` icon |
| `15` | Vivid Frame Purple | `#B442F2` | `#C084FC` (VioletGlow) | **Canonical Pixel Console purple single/double borders**, `PERSONA: Anon-Tor`, Onion body, `DISASM` icon |

---

### 1.3 Corner Radii Tokens

| Surface Tier | `1600 × 900` Ref | `1920 × 1080` (`1.2×`) | `1280 × 720` (`0.8×`) | Pixel Console (`640 × 480`) |
| :--- | :--- | :--- | :--- | :--- |
| Top-level Windows & Glass Cards | `10 px` | `12 px` | `8 px` | `0 px` (square cell corner `╔═╗`) |
| Inner Cards (`Privacy`/`Security`/`Docs`), Search Inputs, Active Rail Pill | `6 px` | `8 px` | `5 px` | `0 px` |
| Status Pills (`TRUSTED PATH ACTIVE`, `TOR ON`, `VPN UP`, `Anon-Tor`, `New Identity`) | `4 px` | `5 px` | `3 px` | `0 px` (bracketed or cell-aligned block) |
| Window Chrome Tabs | Top `6 px`, Bottom `0 px` | Top `7 px`, Bottom `0 px` | Top `5 px`, Bottom `0 px` | N/A |
| Bottom Dock Trapezoid Capsule | `16 px` 45° chamfered corners (`6 px` tip blend) | `19 px` chamfer | `13 px` chamfer | N/A |

---

### 1.4 Spacing Grid Tokens

- **Glass Mode Spatial Grid:** **`4 px` base micro-unit / `8 px` structural rhythm** (normalized at `1600 × 900`; scales proportionally by `1.2×` at `1920 × 1080` and `0.8×` at `1280 × 720`):
  - **Edge Gutter (Rail -> Center Column, Right Column outer margin):** `26 px` @ 1600×900 -> **`32 px`** @ 1920×1080 -> **`20 px`** @ 1280×720.
  - **Vertical Card Stack Gap:** `16 px` @ 1600×900 -> **`20 px`** @ 1920×1080 -> **`12 px`** @ 1280×720.
  - **TopBar Clearance Below Rule:** `26 px` @ 1600×900 -> **`31 px`** @ 1920×1080 -> **`21 px`** @ 1280×720.
  - **Card Internal Padding:** `14–16 px` @ 1600×900 -> **`18 px`** @ 1920×1080 -> **`12 px`** @ 1280×720.
  - **TopBar Badge Gap:** `8–12 px` @ 1600×900 -> **`10–14 px`** @ 1920×1080 -> **`6–10 px`** @ 1280×720.
- **Pixel Console Spatial Grid:** Strict **integer `8 × 8 px` character-cell grid** (`80 columns × 60 rows` = `640 × 480` logical pixels):
  - **Column Divider Margin:** `1` cell (`8 px`) between left Tor Browser (`cols 0..46`) and right column (`cols 47..79`).
  - **Internal Cell Padding:** `1`–`2` columns horizontally (`8–16 px`), `1` row vertically (`8 px`).

---

### 1.5 Border Width & Stroke Tokens

| Element | Glass Mode (`1600 × 900`) | Glass (`1920 × 1080`) | Glass (`1280 × 720`) | Pixel Console (`640 × 480` Logical) |
| :--- | :--- | :--- | :--- | :--- |
| Active Window / Panel Frame | `1.5 px` core `#C5191B` + `2 px` bloom (`3.5 px` footprint) | `2 px` core + `2 px` bloom | `1 px` core + `2 px` bloom | Double-line `╔═╗` (`1 px` + `1 px` gap + `1 px` = `3 px` inside `8×8` cell) |
| Secondary / Unfocused Frame or Sub-divider | `1 px` `#2E1618` / `#551A20` | `1 px` | `1 px` | Single-line `┌─┐` (`1 px` centered at bit `3..4` of `8×8` cell) |
| Focus / Selection Ring | `1.5 px` solid crimson (`Home` rail) or `#8A0700` fill (Launcher) | `2 px` | `1 px` | `1 px`–`2 px` solid Bright Yellow (`#FDF805`) outer rect around `[ New Identity ]` and `TERMINAL` |
| Status Pill Border | `1 px` subtle matching hue (`#22C55E` / `#EF4444` / `#E329EF`) | `1 px` | `1 px` | Cell boundary / no hairline border (fill block or bracketed) |

---

### 1.6 Font Roles & Typographic Scale

All measured glyph cap-heights / pixel cell sizes:

| Role | Font Family | `1600 × 900` Ref | `1920 × 1080` (`1.2×`) | `1280 × 720` (`0.8×`) | Pixel Console (`640 × 480` Logical) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `font.display.hero` | UI Geometric Sans (`HUNT NEWS`) | `30 px` cap (`36 px` box), tracked `+4 px` | `36 px` | `24 px` | `24 × 24 px` / `3×3` block-pixel bitmap (`HUNT NEWS`) |
| `font.title.window` | UI Sans Medium (Window/Card headers) | `14–16 px` | `17–19 px` | `11–13 px` | `8 × 8` Hunt Sans Mono uppercase (`TOR BROWSER`, `QUICK SETTINGS`, `APPS`) |
| `font.ui.topbar` | UI Sans Medium (Trusted Bar, clock, status pills) | `12–13 px` | `14–16 px` | `10–11 px` | `8 × 8` Hunt Sans Mono (rows `0..2`) |
| `font.mono.body` | Hunt Mono (`Privacy first...`, terminal, sysmon values, cap card) | `13–14 px` (`22 px` line-height) | `16–17 px` (`26 px` lh) | `10–11 px` (`18 px` lh) | `8 × 8` Hunt Sans Mono (`8 px` or `12 px` row stride) |
| `font.ui.caption` | UI Sans Regular (Rail labels, launcher items, tabs, footer) | `11–12 px` | `13–14 px` | `9–10 px` | `8 × 8` Hunt Sans Mono (row 59 `F1..F5` bar) |

---

### 1.7 Icon Size Tokens

| Icon Slot | `1600 × 900` Ref | `1920 × 1080` (`1.2×`) | `1280 × 720` (`0.8×`) | Pixel Console (`640 × 480` Logical) |
| :--- | :--- | :--- | :--- | :--- |
| Top Bar System Icons (`Monitor`, `Wi-Fi`, `BT`, `Audio`, `Battery`, `AppGrid`) | `20 × 20` – `26 × 20 px` | `24 × 24` – `31 × 24 px` | `16 × 16` – `21 × 16 px` | `16 × 16 px` (`2 × 2` cells: 4×4 Boot Fingerprint Grid, power square) |
| Brand Fox Emblem (Top Bar Left) | `34 × 32 px` | `40 × 38 px` | `27 × 26 px` | `16 × 16` Shield (`SPRITE_SHIELD_16X16`) |
| Left Rail Nav Icons (`Home`, `Trash`, `Terminal`, `Browser`, `Files`, `Settings`) | `36 × 36` – `42 × 42 px` | `43 × 43` – `50 × 50 px` | `29 × 29` – `34 × 34 px` | N/A (Dockless 2-column Tiling Console) |
| App Launcher Grid Icons (12-app matrix) | `42 × 42 px` | `50 × 50 px` | `34 × 34 px` | `24 × 24 px` (`3 × 3` cells in `APPS` tile; backed by `16 × 16` `sprites.rs` or scaled glyphs) |
| Window / Card Inline & Traffic-Light Glyphs | `14 × 14` – `18 × 18 px` | `17 × 17` – `22 × 22 px` | `11 × 11` – `14 × 14 px` | `8 × 8` inline bitmap glyph |
| Hero Emblem (`Fox` in Browser / Terminal, `Onion` in Pixel Browser) | `88 × 90 px` (Browser), `72 × 72 px` (Terminal) | `106 × 108 px`, `86 × 86 px` | `70 × 72 px`, `58 × 58 px` | `40 × 48 px` (`5 × 6` cells pixel Onion sprite) |
| Bottom Dock Icons (7 centered icons) | `30 × 26` – `38 × 38 px` | `36 × 31` – `46 × 46 px` | `24 × 21` – `30 × 30 px` | N/A |
| Mouse Pointer Cursor Sprite | `16 × 16 px` | `20 × 20 px` (`2×` crisp) | `16 × 16 px` | `12 × 16 px` pixel arrow (`CURSOR_ARROW_12X16`) |

---

## 2. Exact Layout Rectangles (`(x, y, w, h)`)

### 2.1 Glass Mode Layout Rectangles (`glass.png`)

Direct proportional mapping from `1600 × 900` (`1.2×` -> `1920 × 1080`, `0.8×` -> `1280 × 720`). Regions `1` belong strictly to the Kernel `U=0` Trusted Bar; regions `2..10` render inside the Ring 3 compositor area (`y >= trusted_bar_h`).

| # | UI Element / Window | `1600 × 900` (Source) | `1920 × 1080` (`1.2×`) | `1280 × 720` (`0.8×`) |
| :-: | :--- | :--- | :--- | :--- |
| 1 | **Top Kernel Trusted Bar (`U=0`)** | `(0, 0, 1600, 48)` | `(0, 0, 1920, 58)` | `(0, 0, 1280, 38)` |
| 2 | **Left Navigation Rail** | `(0, 48, 94, 804)` | `(0, 58, 113, 965)` | `(0, 38, 75, 643)` |
| 2a | Active Rail Pill (`Home`) | `(4, 86, 88, 84)` | `(5, 103, 106, 101)` | `(3, 69, 70, 67)` |
| 3 | **Hunt Tor Browser (Arti)** | `(120, 74, 704, 466)` | `(144, 89, 845, 559)` | `(96, 59, 563, 373)` |
| 3a | Browser Titlebar | `(120, 74, 704, 38)` | `(144, 89, 845, 46)` | `(96, 59, 563, 30)` |
| 3b | Browser Tabs + URL Strip | `(120, 112, 704, 84)` | `(144, 134, 845, 101)` | `(96, 90, 563, 67)` |
| 3c | Browser Status Footer (`Kill switch` / `New ID`) | `(120, 496, 704, 44)` | `(144, 595, 845, 53)` | `(96, 397, 563, 35)` |
| 4 | **App Launcher Drawer** | `(120, 558, 589, 269)` | `(144, 670, 707, 323)` | `(96, 446, 471, 215)` |
| 4a | Launcher Search + Left Categories | `(120, 558, 182, 228)` | `(144, 670, 218, 274)` | `(96, 446, 146, 182)` |
| 4b | Launcher App Matrix (4×3 grid) | `(302, 558, 407, 228)` | `(362, 670, 488, 274)` | `(242, 446, 326, 182)` |
| 4c | Launcher Bottom User / Power Strip | `(120, 786, 589, 41)` | `(144, 943, 707, 49)` | `(96, 629, 471, 33)` |
| 5 | **Right Card 1: Hunt-Terminal** | `(1308, 75, 279, 176)` | `(1570, 90, 335, 211)` | `(1046, 60, 223, 141)` |
| 6 | **Right Card 2: System Monitor** | `(1308, 267, 279, 196)` | `(1570, 320, 335, 235)` | `(1046, 214, 223, 157)` |
| 7 | **Right Card 3: Capability Card (`tor-browser`)** | `(1308, 476, 280, 162)` | `(1570, 571, 336, 194)` | `(1046, 381, 224, 130)` |
| 8 | **Right Card 4: Now Playing** | `(1308, 653, 278, 132)` | `(1570, 784, 334, 158)` | `(1046, 522, 222, 106)` |
| 9 | **Bottom Status Footer** | `(0, 852, 1600, 48)` | `(0, 1022, 1920, 58)` | `(0, 682, 1280, 38)` |
| 10 | **Bottom Center Dock Capsule** | `(483, 838, 632, 60)` | `(580, 1006, 758, 72)` | `(386, 670, 506, 48)` |

---

### 2.2 Pixel Console Mode Layout Rectangles (`pixel.png` — `640 × 480` Logical / `80 × 60` Grid)

Pixel Console renders strictly to a `640 × 480` (`80 × 60` `8×8` cell) backing surface mapped via nearest-neighbor integer scaling inside both `1920 × 1080` (`scale = 2`, viewport `(320, 60, 1280, 960)`) and `1280 × 720` (`scale = 1`, viewport `(320, 120, 640, 480)`):

| # | UI Element / Tile | Cell Rect `(c, r, cols, rows)` | Logical `640 × 480` `(x, y, w, h)` | `1920 × 1080` Physical (`scale=2`, `+320,+60`) | `1280 × 720` Physical (`scale=1`, `+320,+120`) |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | **Kernel Trusted Bar (`U=0`)** | `(0, 0, 80, 3)` | `(0, 0, 640, 24)` | `(320, 60, 1280, 48)` *(top rows `0..108` `U=0`)* | `(320, 120, 640, 24)` *(top rows `0..144` `U=0`)* |
| 2 | **Left Master Tile: `TOR BROWSER (Arti)`** | `(0, 4, 47, 51)` | `(0, 32, 376, 408)` | `(320, 124, 752, 816)` | `(320, 152, 376, 408)` |
| 2a | URL Input Box | `(2, 7, 43, 3)` | `(16, 56, 344, 24)` | `(352, 172, 688, 48)` | `(336, 176, 344, 24)` |
| 2b | Header Banner (`Onion` + `HUNT NEWS` + Links) | `(1, 17, 45, 17)` | `(8, 136, 360, 136)` | `(336, 332, 720, 272)` | `(328, 256, 360, 136)` |
| 2c | Page Copy + Buttons (`[Back][New Identity][Reload]`) | `(1, 35, 45, 19)` | `(8, 280, 360, 152)` | `(336, 620, 720, 304)` | `(328, 400, 360, 152)` |
| 3 | **Right Stack 1: `QUICK SETTINGS`** | `(47, 4, 32, 19)` | `(376, 32, 256, 152)` | `(1072, 124, 512, 304)` | `(696, 152, 256, 152)` |
| 4 | **Right Stack 2: `APPS` (2×3 Grid)** | `(47, 23, 32, 18)` | `(376, 184, 256, 144)` | `(1072, 428, 512, 288)` | `(696, 304, 256, 144)` |
| 5 | **Right Stack 3: `CAPABILITY CARD`** | `(47, 41, 32, 14)` | `(376, 328, 256, 112)` | `(1072, 716, 512, 224)` | `(696, 448, 256, 112)` |
| 6 | **Bottom Function Strip (`F1..F5` + `Audit log: OK`)** | `(0, 56, 80, 4)` | `(0, 448, 640, 32)` | `(320, 956, 1280, 64)` | `(320, 568, 640, 32)` |

---

## 3. Scaling Policy for Other UEFI GOP & Bochs VBE Modes

HuntUI v2 defines separate deterministic rules for **Pixel Console Mode** (`Ctrl+Alt+F1` / 2-crash fallback) and **Glass Mode** (desktop compositor mode):

### 3.1 Pixel Console Integer-Scaling Rule (`pixel.png`)
To guarantee crisp `8 × 8` fonts and zero blurry interpolation on every display:
- `scale = max(1, min(floor(gop_w / 640), floor(gop_h / 480)))`
- `view_w = 640 * scale`, `view_h = 480 * scale`
- `pad_x = floor((gop_w - view_w) / 2)`, `pad_y = floor((gop_h - view_h) / 2)`
- Everything outside `[pad_x .. pad_x + view_w) × [pad_y .. pad_y + view_h)` is filled with Palette `0` (`#000000` / `#070A10`).
- Scanlines `[0 .. pad_y + TRUSTED_BAR_PX * scale)` remain **Kernel-Owned (`U=0`)** so Ring 3 can never overwrite the Trusted Bar.
- If `gop_w < 640` or `gop_h < 480` (or `fb.base == 0`), kernel immediately drops to **VGA 80×25 + COM1 Serial Text Console Fallback** (`Framebuffer::disable_vbe_to_text_mode`).

### 3.2 Glass Mode Adaptive Layout Rule (`glass.png`)
Glass Mode renders to native GOP resolution `(gop_w, gop_h)` using a responsive breakpoint & DPI factor (`s = min(gop_w / 1600, gop_h / 900)` clamped cleanly across breakpoints), preserving exact `1:1` vector sharpness without blurry bitmap upscaling:

| Native GOP / VBE Mode | Pixel Console `scale` (`view_w × view_h`, `(pad_x, pad_y)`) | Glass Mode Behavior & Breakpoint Policy |
| :--- | :--- | :--- |
| **`640 × 480`** (VGA safe) | `1×` (`640×480`, `(0, 0)`) | **Forced Pixel Console Mode** (`gop_w < 1024`: Glass rail + 3-column desktop too narrow). |
| **`800 × 600`** (SVGA) | `1×` (`640×480`, `(80, 60)`) | **Forced Pixel Console Mode** (clean centered box; preserves readability). |
| **`1024 × 768`** (QEMU Bochs default) | `1×` (`640×480`, `(192, 144)`) | **Compact Glass** (`s = 0.64`) OR **Pixel Console**: TopBar `36 px`, LeftRail `64 px`, RightSidebar collapsed/toggled drawer, central tile area (`940 × 692 px`) so zero text shrinks below `10 px`. |
| **`1280 × 720`** (720p HD) | `1×` (`640×480`, `(320, 120)`) | **Glass Full 3-Column (`0.8×` table in Section 2.1)**: TopBar `38 px`, LeftRail `75 px`, RightSidebar `224 px`. |
| **`1280 × 960` / `1280 × 1024`** | `2×` (`1280×960`, `(0, 0 / 32)`) | Full-width `2×` Pixel Console; in Glass (`0.8×` horizontal widths, expanded vertical Browser/Launcher height `+240/+304 px`). |
| **`1366 × 768`** (Laptop HD) | `1×` (`640×480`, `(363, 144)`) | **Glass `0.85×`**: TopBar `40 px`, LeftRail `80 px`, RightSidebar `240 px`, remainder allocated dynamically to Center Browser / App Launcher. |
| **`1600 × 900`** (Design Ref) | `1×` (`640×480`, `(480, 210)`) | **Glass Native `1.0×` Reference** (`glass.png` exact coordinates). |
| **`1920 × 1080`** (Full HD) | `2×` (`1280×960`, `(320, 60)`) | **Glass Full HD `1.2×`** (table in Section 2.1). Center desktop gap between columns expands cleanly when ultrawide (`>16:9`). |
| **`2560 × 1440`** (QHD) | `3×` (`1920×1440`, `(320, 0)`) | **Glass HiDPI `1.6×`**: scales UI tokens cleanly (`TopBar 76 px`, `LeftRail 150 px`, `RightSidebar 446 px`), integer-snapped `1–2 px` crisp borders. |
| **`3840 × 2160`** (4K UHD) | `4×` (`2560×1920`, `(640, 120)`) | **Glass HiDPI `2.4×`** (or `2.0×` UI scale so extra workspace opens cleanly between Tor Browser and Right Sidebar). **Adaptive Quality guard (`>16 ms`)** drops blur/glow first on high pixel-fill modes. |
| **`< 640 × 480` / `-vga none`** | Text Fallback (`VGA 80×25` + COM1) | **Text Console Fallback** (`Framebuffer::disable_vbe_to_text_mode` + serial log). |

---

## 4. Complete Element Inventory & Kernel/Driver Backing Matrix

Status Legend:
- **BACKED (`Module`)**: Genuine kernel/driver/Ring 3 implementation exists in Hunt OS today.
- **PARTIAL (`Module`)**: Core logic/protocol primitive exists in kernel/boot tests, missing live GUI app, daemon, or interactive wiring.
- **`NOT AVAILABLE YET`**: No backing driver, daemon, or subsystem exists yet (must be hidden or shown honestly as `"Not available"` per UI2 rules).

### 4.1 Image 1 Elements (`docs/design/glass.png`)

#### A. Top Kernel Trusted Bar (`U=0`)

| Element in `glass.png` | Kernel / Driver Feature Backing | Gap / Status |
| :--- | :--- | :--- |
| Red Hunt Fox Brand Icon + `"Hunt-OS"` | Kernel identity & original pixel/sprite bank (`kernel/src/gui/sprites.rs`, `kernel/src/gui/display.rs`) | Vector Fox SVG/alpha path **`NOT AVAILABLE YET`** (bitmap/sprite exists) |
| Clock & Date (`"Tue, Dec 29 21:53"`) | CMOS RTC hardware driver (`kernel/src/drivers/rtc.rs`), `persona.rs::persona_coarse_clock_ms`, `syscall.rs SYS_TIME` | Live `Day, Month Date` calendar formatting in Trusted Bar **`NOT AVAILABLE YET`** |
| App Switcher Grid Icon (`3×3` colored grid) | Launcher / App focus toggle (`kernel/src/gui/wm.rs`) | Standalone visual App Drawer toggle **`NOT AVAILABLE YET`** |
| Green Pill: `"TRUSTED PATH ACTIVE"` | Kernel Hardware SAS (`Ctrl+Alt+Home` in `kernel/src/gui/trusted_input.rs`) | **BACKED** (real SAS gate in `trusted_input.rs`) |
| Display / Monitor Icon | Bochs VBE & GOP `Framebuffer` (`kernel/src/drivers/framebuffer.rs`, `kernel/src/gui/display.rs`) | **BACKED** (LFB/GOP init; dynamic resolution switcher **`NOT AVAILABLE YET`**) |
| Wi-Fi Signal Icon | Deferred `iwlwifi` firmware verify stub behind `--features deferred-wifi` (`kernel/src/drivers/net/iwlwifi.rs`) | **`NOT AVAILABLE YET`** (no live 802.11 MAC/WPA2/TX-RX driver; UI displays `"Not available"`) |
| Bluetooth Icon | Only `QuickSettingsState.bluetooth_on` bool (`kernel/src/persona.rs`) | **`NOT AVAILABLE YET`** (zero HCI/USB-BT driver; UI displays `"Not available"`) |
| Speaker / Volume Icon | Audio output / mixer (`acoustic_qr.rs` is only an offline BFSK test behind `deferred-acoustic-qr`) | **`NOT AVAILABLE YET`** (no HDA / AC97 / VirtIO-Sound audio driver) |
| Battery Charge Icon | ACPI power / battery driver (`BootInfo.acpi_rsdp` unused for `_BST`/`_STA`) | **`NOT AVAILABLE YET`** |
| Green Pill: `"TOR ON"` | `ArtiTorController` + `PersonaManager.killswitch.tor_up` (`kernel/src/net/arti_tor.rs`, `persona.rs`, `gui/mod.rs`) | **PARTIAL** (kernel Trusted Bar reflects real `tor_up` toggle state; live userland `arti` daemon **`NOT AVAILABLE YET`**) |
| Green Pill: `"VPN UP"` | `net/wireguard.rs` (Noise_IKpsk2 + ChaChaPoly + BLAKE2s) + `killswitch.rs` + `persona.rs` | **PARTIAL** (Noise vectors & kernel kill switch verified at boot; persistent background VPN daemon **`NOT AVAILABLE YET`**) |
| Red Pill: `"CAM OFF"` | `PrivacyController` (`kernel/src/drivers/privacy.rs`), `usb/firewall.rs`, `syscall.rs SYS_SENSOR_OPEN(1)` | **BACKED** (default hardware deny + UVC block + `EACCES` proved in Ring 3) |
| Red Pill: `"MIC OFF"` | `PrivacyController` (`kernel/src/drivers/privacy.rs`), `usb/firewall.rs`, `syscall.rs SYS_SENSOR_OPEN(2)` | **BACKED** (default hardware deny + USB Audio block + `EACCES` proved in Ring 3) |
| Violet Pill: `"Anon-Tor"` | `PersonaManager` (`kernel/src/persona.rs`, `Anon-Tor` / `Work-WG` / `Research`) | **BACKED** (real persona profile, route policy, clock offset & VFS root switch) |

#### B. Left Vertical Navigation Rail

| Element in `glass.png` | Kernel / Driver Feature Backing | Gap / Status |
| :--- | :--- | :--- |
| `Home` (Active crimson tile) | Tiling WM focus (`kernel/src/gui/wm.rs`, `trusted_input.rs`) | **BACKED** as overview/workspace concept (rail widget itself **`NOT AVAILABLE YET`**) |
| `Trash` | Ephemeral wipe & secure delete (`kernel/src/fs/ephemeral.rs`, `fs/scrub.rs`) | **`NOT AVAILABLE YET`** (no GUI Trash bin or restore queue) |
| `Terminal` | Hunt Shell `hsh` (`kernel/src/shell/mod.rs`) + Ring 3 compositor pane (`compositor_svc`) | **BACKED** |
| `Browser` | `ArtiTorController` (`kernel/src/net/arti_tor.rs`) | **`NOT AVAILABLE YET`** (no HTTP/Tor browser application) |
| `Files` | `fs/vfs.rs`, `fs/lfs.rs`, `fs/ext2.rs`, `fs/ephemeral.rs`, `drivers/storage/{ahci,nvme,ata_pio}.rs` | **PARTIAL** (capability VFS + LFS + Ext2 exist; GUI file manager app **`NOT AVAILABLE YET`**) |
| `Settings` | `QuickSettings` (`kernel/src/persona.rs`, `trusted_input.rs`, `huntdoc_views.rs`) | **BACKED** (Quick Settings pane exists; full multi-page Settings app **`NOT AVAILABLE YET`**) |

#### C. Window 1: `"Hunt Tor Browser (Arti)"`

| Element in `glass.png` | Kernel / Driver Feature Backing | Gap / Status |
| :--- | :--- | :--- |
| Window chrome (`_`, `□`, `X`), Tab strip (`Hunt News`, `New Tab`, `+`) | `GridWmState` (`kernel/src/gui/wm.rs`) handles fixed 3-tile layout | Floating/tabbed window manager & close/maximize chrome **`NOT AVAILABLE YET`** |
| Navigation (`←`, `→`, `↻`), Lock + URL bar (`hunt-news.onion`) | `HuntDoc` history/link navigation (`kernel/src/gui/huntdoc.rs`) | HTTP/HTTPS/Tor SOCKS5 browser engine & URL bar **`NOT AVAILABLE YET`** |
| Green Badge: `"Circuit: 3 hops"` | `ArtiTorController` (`kernel/src/net/arti_tor.rs`) | **`NOT AVAILABLE YET`** (currently tracks `circuit_epoch` & stream token, not 3-hop Tor onion circuits) |
| Hero (`Fox` + `"HUNT NEWS"`), `"Privacy first..."`, `[Privacy] [Security] [Docs]` buttons | `HuntDoc` links/buttons & in-OS manual pages (`kernel/src/gui/huntdoc.rs`, `huntdoc_views.rs`) | **PARTIAL** (`HuntDoc` renders links/buttons locally; rendered as HTML page inside Tor Browser **`NOT AVAILABLE YET`**) |
| Footer: `"Kill switch: ACTIVE"`, `"Stream isolated"`, `[New Identity]` button | `KernelKillSwitch::check_egress` (`net/killswitch.rs`), `ArtiTorController::allocate_isolated_stream` + `toggle()` (`net/arti_tor.rs`) | **BACKED** (kill switch & stream-isolation epoch rotation verified in kernel; GUI browser button hookup **`NOT AVAILABLE YET`**) |

#### D. Floating Drawer: `App Launcher`

| Element in `glass.png` | Kernel / Driver Feature Backing | Gap / Status |
| :--- | :--- | :--- |
| Search bar (`"Search anything... (Ctrl + Space)"`) | Shell tab completion (`kernel/src/shell/mod.rs`) | Global App Launcher & `Ctrl+Space` search hotkey **`NOT AVAILABLE YET`** |
| Category Sidebar (`All Applications`..`Power`) | App metadata manifests (`userland/*/manifest.json`) | **`NOT AVAILABLE YET`** |
| App: `Terminal` | `kernel/src/shell/mod.rs` + `userland/compositor_svc` | **BACKED** |
| App: `Tor Browser` | `kernel/src/net/arti_tor.rs` | **`NOT AVAILABLE YET`** (awaits full `std`/Arti daemon & browser UI) |
| App: `Hunt-VPN` | `kernel/src/net/wireguard.rs` + `net/smol_stack.rs` | **PARTIAL** (Noise handshake + NIC TX verified; standalone GUI VPN app **`NOT AVAILABLE YET`**) |
| App: `Packet Viewer` | `LivePacketViewer` (`kernel/src/net/telemetry.rs`) | **PARTIAL** (kernel ring buffer of observed packets exists; standalone GUI viewer window **`NOT AVAILABLE YET`**) |
| App: `Hex Editor` | `HexWorkspace` (`kernel/src/tools.rs`, `huntdoc_views.rs`) | **BACKED** (via `hsh hex` / HuntDoc view; standalone `.happ` app **`NOT AVAILABLE YET`**) |
| App: `Disassembler` | `disasm_bytes` x86_64 decoder (`kernel/src/tools.rs`, `huntdoc_views.rs`) | **BACKED** (via `hsh disasm` / HuntDoc view; standalone `.happ` app **`NOT AVAILABLE YET`**) |
| App: `Files` | `fs/vfs.rs`, `fs/lfs.rs`, `fs/ext2.rs` | **PARTIAL** (FS engine backed; standalone GUI file browser **`NOT AVAILABLE YET`**) |
| App: `Notes` | Encrypted storage primitives only | **`NOT AVAILABLE YET`** |
| App: `Persona Switcher` | `PersonaManager` (`kernel/src/persona.rs`, `huntdoc_views.rs`) | **BACKED** (`F3` / `persona` switch works end-to-end) |
| App: `Media Player` | Audio & video decode stack | **`NOT AVAILABLE YET`** |
| App: `Chat` | Encrypted messaging client | **`NOT AVAILABLE YET`** |
| App: `Settings` | `QuickSettings` (`kernel/src/persona.rs`, `trusted_input.rs`) | **BACKED** (`F2` / Quick Settings tile) |
| Footer (`Hunt User - Online`, Lock, Reboot, Shutdown) | `deadman.rs` (panic key RAM scrub), PS/2 reset (`0x64` / triple-fault) | Lock-screen UI & ACPI S5 power-off **`NOT AVAILABLE YET`** |

#### E. Right Sidebar Cards, Desktop Backdrop & Bottom Chrome

| Element in `glass.png` | Kernel / Driver Feature Backing | Gap / Status |
| :--- | :--- | :--- |
| **`Hunt-Terminal`** (`hunt@anon-tor:~$ _`, tagline, Fox sprite) | `shell/mod.rs` (`hsh`), `userland/compositor_svc`, `sprites.rs` | **BACKED** (Ring 3 terminal tile + PS/2 input via `trusted_input.rs`) |
| **`System Monitor`** (`CPU 8%`, `RAM 29%`, `Disk 12%`, `Network up/down MB/s`, sparklines) | Static `E820` map (`main.rs`), APIC ticks (`apic.rs`), `e1000`/`smol_stack` | **`NOT AVAILABLE YET`** (no live CPU% scheduler profiler, live RAM allocator usage %, disk throughput %, or NIC bitrate graph) |
| **`Capability Card: tor-browser`** (`Origin: Signed app (Ed25519)`, `Caps`, `Denied`, `revoke \| inspect`) | `app_loader.rs` (Ed25519 verify), `capability.rs` (`revoke_subtree`), `tools.rs` (`why`), `huntdoc_views.rs` (`CapCard`) | **BACKED** (works on Ring 3 apps `hello_app`, `compositor_svc`, `anomaly_service`; `tor-browser` target **`NOT AVAILABLE YET`**) |
| **`Now Playing`** (`Void - Hunt-OS Beats`, progress, media controls) | None | **`NOT AVAILABLE YET`** (no audio/DSP hardware driver or player service) |
| Desktop Wallpaper + Backdrop Gaussian Blur + Neon Crimson Bloom | `compositor_svc` renders dithered glow (`FLAG_FLAT_FILLS = 0x40` drops at `>16 ms`) | **PARTIAL** (glow vs adaptive flat fill works in Ring 3 `compositor_svc`; JPEG/PNG wallpaper decode & real Gaussian backdrop blur **`NOT AVAILABLE YET`**) |
| Bottom Chamfered Dock (7 icons) | None (`wm.rs` uses tiling panes, no dock) | **`NOT AVAILABLE YET`** |
| Bottom Status Footer (`Hunt-OS v2.0 \| The Next Era of Freedom`, `21:53, Tue, Dec 29`) | `rtc.rs` / `persona.rs` / `syscall.rs SYS_TIME` | Date/time string formatting in bottom bar & Glass footer strip **`NOT AVAILABLE YET`** |

---

### 4.2 Image 2 Elements (`docs/design/pixel.png` — Pixel Console Target)

| Element in `pixel.png` | Kernel / Driver Feature Backing | Gap / Status |
| :--- | :--- | :--- |
| **Top Kernel Bar (`U=0`)**: `"HUNT OS"`, `4×4` Boot Color Grid | `kernel/src/main.rs` (`render_fingerprint`), `gui/display.rs` (`draw_trusted_bar_logical`) | **BACKED** (live kernel SHA-256 `4×4` tamper-evident grid mapped `U=0`) |
| **Top Kernel Bar**: `"TRUSTED"` | `kernel/src/gui/trusted_input.rs` (`sas_armed` on `Ctrl+Alt+Home`) | **BACKED** |
| **Top Kernel Bar**: `"PERSONA: Anon-Tor"` | `kernel/src/persona.rs` (`PersonaManager::active`) | **BACKED** |
| **Top Kernel Bar**: `"TOR:ON"`, `"VPN:ON"` | `PersonaManager.killswitch.tor_up` & `wireguard_up` (`gui/mod.rs::stamp_and_present_trusted_bar`) | **BACKED** *(reports kernel tunnel-gate booleans; live `arti`/`wg` daemon sockets **`NOT AVAILABLE YET`**)* |
| **Top Kernel Bar**: `"CAM:OFF"`, `"MIC:OFF"` + green/status indicator block | `PrivacyController` (`drivers/privacy.rs`) + `usb/firewall.rs` | **BACKED** (hardware-locked OFF by default) |
| **Left Double-Framed Tile (`╔═╗` Purple)**: `"TOR BROWSER (Arti)"` | Frame/focus/scroll/input rendered via `wm.rs`, `text_cell.rs`, `huntdoc.rs` | Tile & HuntDoc engine **BACKED**; live `Arti` browser/network page fetch **`NOT AVAILABLE YET`** |
| Browser URL Box (`hunt-news.onion/home`) + `"Circuit: 3 hops \| Stream isolated"` | `ArtiTorController::allocate_isolated_stream` (`net/arti_tor.rs`) | URL text input widget & 3-hop Tor daemon circuit **`NOT AVAILABLE YET`** |
| Pixel Onion Sprite + `"HUNT NEWS"` + cyan `[link]`s (`Privacy Security Docs Forum`) | `huntdoc.rs` (`[link]`, `[sprite]`), `sprites.rs` (`SPRITE_ONION_16X16`), `huntdoc_views.rs` (5-page manual) | **BACKED** (sprite sizes differ: `sprites.rs` is `16×16` vs `40×48` hero art in mockup) |
| Yellow-Focused Action Buttons (`[ Back ]`, `[ New Identity ]`, `[ Reload ]`) + Arrow Cursor | `huntdoc.rs` (`[button]`, click hit-testing), `trusted_input.rs` (`CursorArrow` `12×16`), `arti_tor.rs` (`toggle`) | **BACKED** (navigation/`New Identity` epoch rotation & click hit-test work; live HTTP reload **`NOT AVAILABLE YET`**) |
| **Right Top Tile**: `"QUICK SETTINGS"` — `Tor / Arti [ON]`, `WireGuard [UP]` | `persona.rs`, `trusted_input.rs`, `huntdoc_views.rs` | **BACKED** (requires `Ctrl+Alt+Home` SAS) |
| `QUICK SETTINGS` — `Wi-Fi` & `Bluetooth` | `iwlwifi.rs` (`deferred-wifi` stub only); `bluetooth_on` bool only | **`NOT AVAILABLE YET`** *(UI2 honesty rule displays `"Not available"` instead of `"ON"`/`"OFF"`)* |
| `QUICK SETTINGS` — `Camera [LOCKED]`, `Microphone [LOCKED]`, `Persona [Anon-Tor]` | `drivers/privacy.rs`, `persona.rs` | **BACKED** |
| **Right Middle Tile**: `"APPS"` — `TERMINAL` (yellow focus), `FILES`, `HEX`, `DISASM`, `NOTES`, `PACKETS` | `shell/mod.rs` (`TERMINAL`), `fs/vfs.rs` (`FILES`), `tools.rs` (`HEX`, `DISASM`), `telemetry.rs` (`PACKETS`) | `TERMINAL`, `HEX`, `DISASM`, `PACKETS` **PARTIAL/BACKED** in kernel; standalone Ring 3 `.happ` app bundles for `FILES`/`HEX`/`DISASM`/`PACKETS` and **`NOTES`** **`NOT AVAILABLE YET`** |
| **Right Bottom Tile**: `"CAPABILITY CARD: tor-browser"` (`Origin`, `Caps`, `Denied`, `Kill switch`, `revoke inspect close`) | `app_loader.rs`, `capability.rs`, `killswitch.rs`, `huntdoc_views.rs` (`CapCard`) | **BACKED** (`hello_app`/`compositor_svc`/`anomaly_service` provenance real; `tor-browser` target **`NOT AVAILABLE YET`**) |
| **Bottom Strip**: `F1 Help`, `F2 Settings`, `F3 Persona`, `F4 Why`, `F5 Run` | `trusted_input.rs` (`0x3B..0x3F`), `huntdoc_views.rs`, `huntscript.rs`, `gui/mod.rs::render_pixel_console_logical` | **BACKED** |
| **Bottom Right**: `"Audit log: OK"` | `HashChainedAuditLog::verify_chain` (`kernel/src/audit_log.rs`, verified every boot) | **BACKED** *(wire `verify_chain` status directly into Pixel Console row 59 readout)* |

---

## 5. Summary of True System Gaps (`NOT AVAILABLE YET`)

To maintain strict UI2 honesty ("never fake a state or output; if a feature isn't built, hide it or show `Not available`"), every Glass/Pixel component below MUST remain hidden or labeled `"Not available"` until its kernel/userland subsystem lands:

1. **802.11 Wi-Fi live stack** (beyond `--features deferred-wifi` firmware verification) -> label `"Not available"`.
2. **Bluetooth HCI / stack** -> label `"Not available"`.
3. **Hardware Audio (`AC97`/`HDA`/`VirtIO-Sound`) & `Now Playing` player** -> hide / `"Not available"`.
4. **ACPI Battery (`_BST`/`_STA`) & ACPI S5 Power-off** -> hide / `"Not available"`.
5. **Userland `arti` daemon, Tor 3-hop onion router, and graphical `Tor Browser` HTML engine** -> browser tile marks `"Not available"` for live `.onion` browsing (while kernel `ArtiTorController` epoch isolation and `HuntDoc` local docs remain active).
6. **Persistent userland `WireGuard` tunnel interface & background socket daemon** -> kernel Noise handshake/kill switch exists; live peer socket daemon `"Not available"`.
7. **Live `System Monitor` (`CPU %`, live `RAM %`, live disk/network `MB/s` sparklines)** -> hide metrics or mark `"Not available"`.
8. **Graphical `Notes`, `Chat`, `Trash`, `App Launcher` (`Ctrl+Space`), `Wallpaper JPEG/PNG` decoder, and `Bottom Dock`** -> `"Not available"`.
9. **TrueType/vector font & rounded-alpha compositor rasterizer** (required to graduate from bitmap `8×8` Pixel Console look to `glass.png` crisp sans-serif typography, vector curves, and hardware-accelerated backdrop blur within the `<= 16 ms` adaptive budget).
