# Prompt for agy on the Mac

Unzip the project (for example to `~/antigravity-in-chrome`), open Terminal in that folder, start
`agy`, and paste everything between the two lines below.

---

Set up the Antigravity in Chrome Hub on this Mac (Apple Silicon). The project is in the current
folder: it contains MAC_SETUP_PROMPT.md, README.md and scripts/setup_mac.sh. It is a code-only copy;
scripts/setup_mac.sh fetches everything else (uv, ffmpeg, the Python packages and the Whisper model).

Rules for this task:
- Do not use sudo. Do not edit or delete any project file. Do not change anything outside the steps
  below without asking me first.
- If a step fails, stop, show me the exact error text, and wait for me.
- If your terminal sandbox or a permission prompt blocks a command (Homebrew, a download, launchctl),
  do not work around it. Give me the exact command so I can run it myself in Terminal.
- Keep me informed after each step with one or two plain sentences.

Steps:
1. Read the "macOS (Apple Silicon)" section of README.md and scripts/setup_mac.sh, so you know what
   the script does.
2. Run `scripts/setup_mac.sh --dry-run` and show me the commands it would run.
3. Run `scripts/setup_mac.sh --model medium`. This installs uv and ffmpeg with Homebrew if they are
   missing, creates .venv with the Hub's packages, and downloads the Whisper medium model (about
   1.5 GB). If it says Homebrew is missing, stop and tell me to install it from https://brew.sh.
4. Ask me to load the extension, then wait for my answer:
   open chrome://extensions in Chrome, turn on Developer mode, click "Load unpacked", choose the
   `extension` folder inside this project, and paste the 32-letter extension ID here.
5. Run `scripts/setup_mac.sh --model none --extension-id <the ID I gave you> --register-mcp --service`.
   This registers the native host and pins the Hub to that ID, adds the browser tools to
   ~/.gemini/config/mcp_config.json (it backs the file up first), and starts the Hub as a launchd agent.
6. Check that it works and show me the output of each:
   - `curl -s http://127.0.0.1:18765/health` (expect "status":"ok")
   - `launchctl print gui/$(id -u)/com.antigravity.chrome-hub | head -20`
   - `tail -40 ~/Library/Logs/antigravity-chrome-hub.log`
   - `.venv/bin/python scripts/register_mcp.py --check`
7. Ask me to reload the extension at chrome://extensions and open its side panel. Then run the health
   check again and confirm "extension_connected":true.
8. Run the unit tests and report any failures with their error text. The project was written on Linux,
   so failures here are useful to fix:
   `PYTHONPATH=. .venv/bin/pytest -q -p no:cacheprovider -m "not live_chrome"`
9. Finish with a short report: each step and its result, `sw_vers -productVersion`,
   `.venv/bin/python --version`, `agy --version`, and every error you saw, word for word.

Note: this agy session does not get the browser tools from step 5. Start a new agy session to use them.

---
