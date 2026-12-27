# Antigravity in Chrome

A security-first Chrome Manifest V3 extension, hardened local CDP Hub, Native Messaging Host, and token-efficient MCP plugin for **Google Antigravity** (CLI, App, and IDE) — built for **Linux** and **macOS**.

## Install as an Antigravity Plugin

Install the bundled Antigravity plugin (security rules `AGENTS.md`, compact browsing skill `/antigravity-chrome`, and Local Hub sidecar) directly from GitHub:

```bash
agy plugin install https://github.com/blu3hunt3r/antigravity-in-chrome
```

> **Note:** Because Chrome Manifest V3 extensions and the local Python Hub run on your workstation, clone this repository to load `extension/` unpacked in Chrome and run the Hub locally (see Quickstart below). Installed plugins in `~/.gemini/config/plugins/` are replaced on plugin updates, so keep your Hub `.venv` in your cloned checkout.

## Highlights & Architecture

- **Chrome MV3 Extension (`extension/`)**: Side Panel chat UI, `chrome.debugger` CDP controller (Linux `Control` + macOS `Meta`/`Alt` editing chords, press-and-hold gestures, isolated-world Accessibility Tree `ref_1` + Shadow DOM + same-origin iframe + optional CDP AXTree), console/network ring buffers (origin-isolated across navigations), page watchers, enterprise `managed_schema.json` policy controls, and local `ExtensionPolicy` guardrails. Pre-built bundles in `extension/dist/` are committed so **Load unpacked** works with zero Node/build steps.
- **Secured Local Hub (`hub/server.py`)**: Binds strictly to `127.0.0.1`, blocks Cross-Site WebSocket Hijacking via strict `chrome-extension://<id>` Origin checks, enforces single-use HMAC-SHA256 challenge-response auth (`0600` 256-bit secret), runs defense-in-depth policy + prompt-injection nonce fencing + secret redaction, and serves both:
  - **Streamable HTTP MCP** (`/mcp/compact` 27-tool default for low token overhead, or `/mcp` full 44-tool catalog) with Bearer token auth (`0600`).
  - **Unix Domain Socket / stdio MCP (`hub/mcp_server.py`)** over a `0600` local socket fallback.
- **Token-Efficient Browser Toolkit (27 Compact / 44 Full Tools)**:
  - Compact snapshots (`interactive_only=True, viewport_only=True, snapshot_mode="auto"` diffs + `action_delta` post-action receipts).
  - Multi-action single-turn `browser_batch` (2–12 steps with native screenshots) and `browser_form_input` (batch React/Vue setter).
  - Zero-network silent-read Code Mode sandbox (`browser_run_script`), WebMCP page tools (`browser_page_tools`), undoable bookmarks/tabs context (`browser_user_context`), structured extraction (`tables|links|headings|metadata|google_workspace|youtube_transcript`), visual zoom crops (`browser_take_screenshot`, `browser_zoom_screenshot`), and `browser_recording` (GIF/MP4/WebM/HTML).
- **Side Panel Agent Runner (`hub/agent_runner.py`)**: Drives your authenticated `agy` CLI in a least-privilege sandbox (`command(*)`, `write_file(*)`, and Linux/macOS browser profiles, keyrings, keychains, SSH keys, and system dirs denied by default; allows only `antigravity-chrome` MCP tools plus `agy`'s own schema/skill/session spool dirs).
- **Side Panel Power Features (`extension/sidepanel.*`)**: Pre-warmed `agy` session, Past Chats resume, offline local Whisper voice dictation, `@tab` context mentions, Workflows & Schedules (`⚡`) with password-redacted recording, live plan checklist, tab-group isolation with gliding cursor & viewport frame, persisted hands-free mode, diagnostics & audit trail, and instant `STOP` kill switch.
- **Antigravity Plugin (`.antigravity-plugin/plugin.json` & `.agents/plugins/antigravity-chrome/`)**: Validated with `agy plugin validate --strict`, bundling `rules/AGENTS.md`, `skills/antigravity-chrome/SKILL.md`, and the `antigravity-chrome-hub` sidecar.

## Quickstart (Linux & macOS)

Clone the repository first:

```bash
git clone https://github.com/blu3hunt3r/antigravity-in-chrome.git
cd antigravity-in-chrome
```

### Fast Automated Setup (`scripts/setup.sh`)

Run the cross-platform setup script (auto-detects Linux or macOS; use `--dry-run` first to inspect every command):

```bash
./scripts/setup.sh --dry-run
./scripts/setup.sh --model base.en   # or medium, small.en, none (skip Whisper download)
```

- **Linux (`scripts/setup_linux.sh`)**: Checks for `uv` and `ffmpeg` (prints distro `apt`/`dnf`/`pacman`/`zypper` hint without calling `sudo`), creates `.venv`, installs `[dev,voice]` (with automatic fallback to `[dev]`), supports `--browser chrome|chromium|chrome-beta|chrome-canary|brave|vivaldi|edge`, `--register-mcp` (`--transport http --profile compact` by default), and `--service` (`systemd --user`).
- **macOS (`scripts/setup_mac.sh`)**: Fetches missing `uv`/`ffmpeg` via Homebrew, creates `.venv`, installs packages & Whisper model, registers native host, MCP config, and `launchd` service. See also `MAC_SETUP_PROMPT.md` to let `agy` run the macOS setup interactively.

After loading the unpacked Chrome extension (Step 2 below), finish pairing, MCP registration, and background service installation in one command:

```bash
# Linux (Chrome; pass --browser chromium|brave|vivaldi|edge if needed)
./scripts/setup_linux.sh --model none --extension-id <32_CHAR_ID> --register-mcp --service

# macOS
./scripts/setup_mac.sh --model none --extension-id <32_CHAR_ID> --register-mcp --service
```

---

### Manual Step-by-Step Setup

### 1. Start the Local Hub (Manual or Background Service)

```bash
./start_hub.sh
```

On first run `start_hub.sh` creates `.venv` with `uv` and installs the Hub with its `dev` and `voice` extras. If `faster-whisper` cannot be installed, the Hub still starts cleanly without voice dictation. When no Whisper model is cached yet, the Side Panel asks before downloading a model. Idle models unload automatically (`AGY_CHROME_WHISPER_IDLE_UNLOAD_S`, default `300` seconds; `0` keeps it loaded).

Or run the Hub as a hardened user background service:

- **Linux (`systemd --user`, `UMask=0077`, `NoNewPrivileges=true`):**
  ```bash
  .venv/bin/python scripts/install_service.py --install
  systemctl --user status antigravity-chrome-hub.service
  journalctl --user -u antigravity-chrome-hub.service -f
  ```
- **macOS (`launchd`, `Umask=0077`):**
  ```bash
  .venv/bin/python scripts/install_service.py --install
  launchctl print gui/$(id -u)/com.antigravity.chrome-hub | head
  launchctl bootout gui/$(id -u)/com.antigravity.chrome-hub   # stop and unload
  ```

The Hub prints a 256-bit pairing token stored at `~/.config/antigravity-chrome/hub_token` (`chmod 0600`).

### 2. Load the Chrome Extension

1. Open `chrome://extensions` in Chrome, Chromium, Brave, Vivaldi, or Edge.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `<repo>/extension` (the `extension/` folder inside your clone).
4. Click the **Antigravity in Chrome** toolbar icon to open the Side Panel.
5. Open **Settings**, paste the pairing token from `~/.config/antigravity-chrome/hub_token` (or use Step 3 for zero copy-paste auto-pairing), and click **Save & Connect**.

### 3. Optional: Native Messaging Auto-Pairing (Zero Copy-Paste)

Copy the 32-character extension ID from `chrome://extensions`, then preview and install the Native Messaging Host manifest (supports `chrome`, `chromium`, `chrome-beta`, `chrome-canary`, `brave`, `vivaldi`, `edge` on Linux and macOS, plus `arc` on macOS):

```bash
.venv/bin/python scripts/install_native_host.py --browser chrome --extension-id <32_CHAR_ID>
.venv/bin/python scripts/install_native_host.py --browser chrome --extension-id <32_CHAR_ID> --install
```

This writes the per-user `NativeMessagingHosts/com.antigravity.chrome_bridge.json` manifest (`0600`) and pins `allowed_extension_ids` in `~/.config/antigravity-chrome/hub_config.json`.

### 4. Required: Register the Browser Tools with `agy` (Side Panel Agent, CLI, IDE, App)

The Side Panel agent and `agy` sessions discover the `antigravity-chrome` browser tools from `~/.gemini/config/mcp_config.json`.

**Recommended (Streamable HTTP, compact 27-tool catalog for lowest token usage):**

```bash
.venv/bin/python scripts/register_mcp.py --transport http --profile compact --apply
.venv/bin/python scripts/register_mcp.py --transport http --check
```

Pass `--profile full` if you want all 44 tools exposed directly over `/mcp`.

**Legacy stdio fallback (Unix domain socket):**

```bash
.venv/bin/python scripts/register_mcp.py
.venv/bin/python scripts/register_mcp.py --apply
.venv/bin/python scripts/register_mcp.py --check
```

Existing `mcp_config.json` files are always backed up before editing. Restart the Hub after `--apply` so the Side Panel agent reloads with the tools.

If you also want the plugin rules, `/antigravity-chrome` skill, and Hub sidecar installed globally in Antigravity:

```bash
agy plugin install ./.agents/plugins/antigravity-chrome
# or directly from GitHub:
agy plugin install https://github.com/blu3hunt3r/antigravity-in-chrome
```

### Linux Notes

- **Supported browsers:** Chrome (`~/.config/google-chrome`), Chromium (`~/.config/chromium`), Chrome Beta/Unstable, Brave, Vivaldi, and Edge (or pass `--target-dir` to `scripts/install_native_host.py` for Snap/Flatpak/custom profiles).
- **Voice dictation & MP4/WebM recording:** Install `ffmpeg` via your package manager (`sudo apt install ffmpeg`, `sudo dnf install ffmpeg`, or `sudo pacman -S ffmpeg`).
- **Ubuntu / AppArmor user namespaces:** On Linux distros with `kernel.apparmor_restrict_unprivileged_userns=1`, `agy --sandbox` may log `Terminal sandbox unavailable`. The Hub surfaces this warning while keeping shell commands, file writes, and sensitive browser/keyring/SSH read paths (`~/.config/google-chrome`, `~/.mozilla`, Snap/Flatpak profiles, GNOME `keyrings`, KDE `kwalletd`, `~/.ssh`, `/etc`) blocked by its deny rules.
- **Containers / WSL without systemd:** Run `./start_hub.sh` directly instead of `scripts/install_service.py`.

### macOS Notes

- Quick setup via `scripts/setup_mac.sh` or interactively with `MAC_SETUP_PROMPT.md`:
  ```bash
  scripts/setup_mac.sh --dry-run
  scripts/setup_mac.sh --model medium            # or small.en, base.en, none
  scripts/setup_mac.sh --model none --extension-id <32_CHAR_ID> --register-mcp --service
  ```
- Avoid cloning into macOS TCC-protected folders (`~/Downloads`, `~/Desktop`, `~/Documents`) if you plan to run the `launchd` background service; clone to `~/src/antigravity-in-chrome` or `~/antigravity-in-chrome` instead.

## Security Controls

| Layer | Threat Mitigated | Mechanism |
| --- | --- | --- |
| Loopback + Origin Check | Cross-Site WebSocket Hijacking | Strictly `127.0.0.1` + rejects any non-`chrome-extension://` Origin with `4403` |
| HMAC Challenge-Response | Token sniff / replay | Single-use 15s nonce + `HMAC-SHA256(token, nonce:client_id)` via WebCrypto |
| Isolated Content World | Malicious page forging `ref_1` | `__agyRefMap` lives only in Chrome's `ISOLATED` world, invisible to page JS |
| Untrusted Data Fencing | Indirect prompt injection | Nonce-tagged `<untrusted_web_content>` tags + closing-tag neutralization |
| Secret Redaction & Exfil Guard | Credential leakage to LLM / exfil URLs | Strips `Authorization`/`Cookie` headers, JWTs, API keys, `<input type="password">`, and blocks harvested secrets in outbound URLs |
| Least-Privilege `agy` | RCE / secret exfil via prompt injection | Temporary `0600` `--settings` denies `command(*)`, `write_file(*)`, and sensitive Linux/macOS profiles, keyrings/keychains, SSH keys, and `/etc` |
| Zero-Network Code Mode | Arbitrary mutation/exfil via JS | `browser_run_script` freezes network/DOM mutation APIs and enforces strict read-only execution |
| Human-in-the-Loop + STOP | Unintended clicks / purchases | `Strict` default mode, sensitive domain locks, `evaluate_js` off by default, enterprise `managed_schema.json`, instant STOP |

## Development, Build & Tests

```bash
# Extension TypeScript checks, esbuild bundle, contract parity & architecture invariants
npm ci
npm run check:contracts
npm run typecheck
npm run build
npm run test:invariants
node --test tests/*.mjs

# Python unit, contract & integration suite
.venv/bin/pytest -q tests/ -m "not live_chrome"

# Antigravity plugin strict validation
agy plugin validate --strict .
agy plugin validate --strict .agents/plugins/antigravity-chrome

# Hub diagnostics & structured logs
.venv/bin/python scripts/inspect_logs.py
.venv/bin/python scripts/inspect_logs.py --errors
.venv/bin/python scripts/inspect_logs.py --tail
```

## License

[MIT](LICENSE)
