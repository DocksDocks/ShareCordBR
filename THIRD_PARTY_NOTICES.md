# Third-Party Notices

**ShareCordBR** (its Rust application code, UI, and scripts) is distributed under the terms of the **MIT License**. See [`LICENSE`](LICENSE) for the complete license text.

The separate child binary `sing-box.exe` (and its embedded `wintun.dll` driver) remains under its own upstream license listed below. In standalone single-file builds (`--features embed-runtime`), `sing-box.exe`, `singbox-manifest.json`, and `SINGBOX_LICENSE` are embedded compressed and extracted/SHA-256-verified into `%LOCALAPPDATA%\ShareCordBR\bin\`.

This project builds upon and interacts with the following third-party open-source projects:

---

## Bundled Runtime Binary (Downloaded at Build / Release Time)

### sing-box (`v1.14.10`)
- **Project**: [SagerNet/sing-box](https://github.com/SagerNet/sing-box)
- **License**: GNU General Public License v3.0 or later (`GPL-3.0-or-later`) with exception notices included in upstream `LICENSE` (extracted as `SINGBOX_LICENSE` in `%LOCALAPPDATA%\ShareCordBR\bin\` and validated against [`vendor/singbox-manifest.json`](vendor/singbox-manifest.json)).
- **Role**: Provides the WireGuard outbound, process-based routing (`auto_route`, `process_path`, `process_name`), IPv6 leak blocking, and TUN interface setup via embedded `wintun.dll`.

### Wintun Driver (`wintun.dll`, embedded by `sing-tun`)
- **Project**: [WireGuard / Wintun](https://www.wintun.net/) (WireGuard LLC)
- **License**: GPLv2 / upstream prebuilt signed driver terms as redistributed inside upstream `sing-box` Windows binaries.
- **Role**: Layer-3 Windows TUN virtual network adapter (`ShareCordBR`) created only while the tunnel daemon is active.

---

## Core Rust Dependencies

### Rune UI Framework
- **Project**: [anomalyco/rune](https://github.com/anomalyco/rune) (pinned rev `4ce0eb7800e05c5a57cb05ca5437dd4ec06706e5`)
- **License**: Apache-2.0 / MIT (per upstream repository metadata)
- **Role**: Native GPU-accelerated Rust UI toolkit, system tray integration, file picker dialogs, and headless snapshot rendering.

### Standard Ecosystem & Cryptography Crates (`crates/golive-core` & `crates/golive-app`)
- **`proton-srp`** ([ProtonMail/proton-crypto-rs](https://github.com/ProtonMail/proton-crypto-rs), rev `3f28b875d94da5e27743d53bab5978fec6e59239`) — MIT (Proton SRP-6a authentication protocol & signed modulus verification)
- **`ed25519-dalek`** ([dalek-cryptography/curve25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek)) — BSD-3-Clause
- **`base64`**, **`getrandom`**, **`zeroize`**, **`serde` / `serde_json`**, **`sha2`**, **`windows-sys`**, **`windows`**, **`windows-core`**, **`webview2-com` / `webview2-com-sys`** — MIT OR Apache-2.0
- **`winresource`** — MIT (Windows PE `.ico` and version metadata compilation)
- **Lucide Icons (`settings`)** ([lucide-icons/lucide](https://github.com/lucide-icons/lucide)) — ISC (`settings` cogwheel SVG path geometry rendered in `crates/golive-app/src/ui.rs`)
- **Microsoft Edge WebView2 Loader (`WebView2Loader.dll`)** — Microsoft WebView2 SDK redistributable loader used dynamically on Windows GNU builds when launching Proton human verification inside the native WebView2 container (see Microsoft WebView2 Runtime/SDK license terms)

---

## Prior Art & Open-Source Inspiration

Architectural design in ShareCordBR v1.0.0 incorporates lessons and comparative analysis from community open-source projects addressing Discord Go Live blocks in Brazil:

- **`bezumiya/GoLiveBypass`** (GPL-3.0) — Process-scoped split-tunnel concept and Discord Go Live domain/route curation.
- **`thomassolcia/DiscordGoLiveBypass`** (GPL-3.0) — Real-time log tailing approach to inject dynamic `/32` stream server routes while keeping voice traffic low-latency (`Voz Direta BR`).
- **`noriskk7/ANPDies`** (GPL-3.0) — Wintun-based split-tunnel validation for Windows.
- **`maiki74/GoLiveBypass-Sunbird`** (GPL-3.0) — Discovery patterns for Discord Phoenix / Sunbird / `DiscordDevelopment` executables and log locations.
