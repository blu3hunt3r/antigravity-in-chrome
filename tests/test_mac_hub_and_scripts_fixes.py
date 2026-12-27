"""Regression tests for macOS Hub, IPC, Pillow 13, Voice, Agent Runner, WS, and setup script fixes."""

from __future__ import annotations

import asyncio
import base64
import importlib.machinery
import io
import json
import math
import os
import plistlib
import shutil
import stat
import subprocess
import sys
import threading
import time
import types
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import websockets

import hub.agent_runner as agent_runner_mod
import hub.mcp_server as mcp_mod
import hub.voice as voice_mod
from hub.agy_environment import (
    _strip_jsonc,
    agy_data_dir,
    detect_terminal_sandbox,
    global_mcp_registration,
    load_mcp_config_text,
)
from hub.config import HubConfig, MAX_UNIX_SOCKET_PATH_BYTES, resolve_connect_socket_path, resolve_unix_socket_path
from hub.protocol import PolicyUpdateMsg, ToolInvokeRequest
from hub.recorder import SessionRecorder
from hub.server import HubState, create_app
from hub.telemetry import SessionTelemetryLogger
from hub.tool_dispatcher import remap_crop_coordinates
from hub.voice import LocalVoiceTranscriber
from scripts import install_native_host, install_service
from tests._helpers import free_port, wait_until
from tests.test_control_auth import EXT_ID, _extension, _hub, _new_key, _open, _recv_until
from tests.test_setup_mac import _run as _run_setup_mac, _setup as _setup_mac_env

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. macOS 104-byte AF_UNIX sun_path limit & long-path bind/connect/cleanup
# ---------------------------------------------------------------------------


@pytest.mark.integration
async def test_long_unix_socket_path_binds_connects_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    deep_runtime = tmp_path / ("very_long_macos_tmpdir_segment_" * 4) / "run"
    requested = deep_runtime / "hub.sock"
    assert len(str(requested).encode("utf-8")) > 110

    resolved = resolve_unix_socket_path(requested)
    assert resolved != requested
    assert len(str(resolved).encode("utf-8")) <= MAX_UNIX_SOCKET_PATH_BYTES
    assert resolved == resolve_unix_socket_path(requested)  # deterministic

    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=deep_runtime,
        agy_binary="nonexistent-agy",
    )
    assert cfg.socket_path == resolved
    assert cfg.unix_socket_path == resolved

    _, state = create_app(cfg)
    await state.start_unix_ipc()
    try:
        assert resolved.exists()
        assert stat.S_IMODE(resolved.stat().st_mode) == 0o600
        assert stat.S_IMODE(resolved.parent.stat().st_mode) == 0o700
        assert not resolved.parent.is_symlink()
        # Convenience symlink at requested path also exists and dereferences cleanly
        assert requested.is_symlink() and requested.exists()
        assert resolve_connect_socket_path(requested) == resolved

        # Connect directly via cfg.socket_path
        reader, writer = await asyncio.open_unix_connection(str(cfg.socket_path))
        try:
            writer.write((json.dumps({"action": "status", "token": cfg.load_token()}) + "\n").encode("utf-8"))
            await writer.drain()
            reply = json.loads((await asyncio.wait_for(reader.readline(), timeout=3.0)).decode("utf-8"))
            assert reply["ok"] is True
        finally:
            writer.close()
            await writer.wait_closed()

        # Connect via HubIpcClient even if AGY_CHROME_SOCKET points at the long symlink path
        monkeypatch.setenv("AGY_CHROME_SOCKET", str(requested))
        ipc = mcp_mod.HubIpcClient(cfg)
        try:
            res = await ipc.call_tool("browser_update_plan", {"steps": [{"step": "s1", "status": "done"}]})
            assert res["ok"] is True
        finally:
            await ipc._close_conn()
    finally:
        await state.stop_unix_ipc()

    assert not resolved.exists()
    assert not requested.exists() and not requested.is_symlink()
    assert not resolved.parent.exists()


# ---------------------------------------------------------------------------
# 2. Python 3.12 Hub shutdown with an active persistent IPC client (no hang)
# ---------------------------------------------------------------------------


@pytest.mark.integration
async def test_python312_shutdown_does_not_hang_with_active_ipc_client(tmp_path: Path) -> None:
    cfg = HubConfig(
        host="127.0.0.1",
        port=free_port(),
        config_dir=tmp_path / "conf",
        runtime_dir=tmp_path / "run",
        agy_binary="nonexistent-agy",
    )
    app, state = create_app(cfg)
    server = uvicorn.Server(uvicorn.Config(app, host=cfg.host, port=cfg.port, log_level="warning"))
    server_task = asyncio.create_task(server.serve())
    await wait_until(lambda: server.started, timeout=5.0, desc="hub started")

    # Open a persistent IPC client and deliberately keep it open during Hub shutdown
    reader, writer = await asyncio.open_unix_connection(str(cfg.socket_path))
    try:
        writer.write((json.dumps({"action": "status", "token": cfg.load_token()}) + "\n").encode("utf-8"))
        await writer.drain()
        first = json.loads((await asyncio.wait_for(reader.readline(), timeout=3.0)).decode("utf-8"))
        assert first["ok"] is True

        started = time.monotonic()
        server.should_exit = True
        await asyncio.wait_for(server_task, timeout=2.0)
        elapsed = time.monotonic() - started
        assert elapsed < 2.0, f"Hub shutdown hung for {elapsed:.2f}s with active IPC client"
        assert not cfg.socket_path.exists()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 3. Pillow 13 mixed-dimension GIF export & RAM buffer cap
# ---------------------------------------------------------------------------


def _jpeg_b64(size: tuple[int, int], color: tuple[int, int, int]) -> str:
    from PIL import Image

    buf = io.BytesIO()
    Image.new("RGB", size, color=color).save(buf, format="JPEG", quality=80)
    return base64.b64encode(buf.getvalue()).decode("ascii")


@pytest.mark.unit
@pytest.mark.parametrize("annotate", [True, False])
def test_recorder_mixed_dimension_gif_export_succeeds(tmp_path: Path, annotate: bool) -> None:
    from PIL import Image

    rec = SessionRecorder(recordings_dir=tmp_path / "recs")
    rec.start()
    rec.add_frame(
        action="browser_take_screenshot",
        url="https://example.com/",
        image_base64=_jpeg_b64((800, 600), (30, 80, 160)),
        label="Full viewport screenshot",
        click_point=(400, 300),
        viewport=(800, 600),
    )
    rec.add_frame(
        action="browser_zoom_screenshot",
        url="https://example.com/",
        image_base64=_jpeg_b64((240, 180), (200, 90, 40)),
        label="Zoom crop",
        drag_from=(20, 20),
        drag_to=(200, 150),
        viewport=(240, 180),
    )
    exp = rec.export(filename_prefix="mixed", annotate=annotate)
    assert exp["ok"] is True, exp
    assert exp["format"] == "gif"
    assert exp["frame_count"] == 2
    out = Path(exp["path"])
    assert out.exists() and out.read_bytes().startswith(b"GIF89a")
    with Image.open(out) as gif:
        assert getattr(gif, "n_frames", 1) == 2
        assert gif.size == (800, 600)


@pytest.mark.unit
def test_recorder_enforces_ram_byte_cap(tmp_path: Path) -> None:
    rec = SessionRecorder(recordings_dir=tmp_path / "recs", max_frames=50, max_buffer_bytes=1024)
    rec.start()
    for i in range(6):
        rec.add_frame(action=f"step_{i}", url="https://example.com/", image_base64="A" * 400)
    total = sum(len(f.image_base64) for f in rec.frames)
    assert total <= 1024
    assert [f.action for f in rec.frames] == ["step_4", "step_5"]


# ---------------------------------------------------------------------------
# 4. voice.py: large-v3-turbo, HF_HOME, partial snapshots, local_only, timeout race
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_voice_detects_large_v3_turbo_via_mobiuslabs_and_hf_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGY_CHROME_WHISPER_MODEL", raising=False)
    monkeypatch.delenv("HF_HUB_CACHE", raising=False)
    hf_home = tmp_path / "hf_home"
    snap = hf_home / "hub" / "models--mobiuslabsgmbh--faster-whisper-large-v3-turbo" / "snapshots" / "rev1"
    snap.mkdir(parents=True)
    (snap / "model.bin").write_bytes(b"weights")
    monkeypatch.setenv("HF_HOME", str(hf_home))

    assert voice_mod._model_repo("large-v3-turbo") == "mobiuslabsgmbh/faster-whisper-large-v3-turbo"
    tr = LocalVoiceTranscriber(runtime_dir=tmp_path / "run")
    assert tr.model_name == "large-v3-turbo"
    assert tr._local_only is True
    assert tr.needs_download_consent is False


@pytest.mark.unit
def test_voice_rejects_partial_and_incomplete_snapshots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGY_CHROME_WHISPER_MODEL", raising=False)
    monkeypatch.delenv("HF_HOME", raising=False)
    cache = tmp_path / "hf_cache"

    # Case 1: snapshot has config.json but no model.bin
    partial_repo = cache / "models--Systran--faster-whisper-medium"
    partial_snap = partial_repo / "snapshots" / "abc123"
    partial_snap.mkdir(parents=True)
    (partial_snap / "config.json").write_text("{}", encoding="utf-8")

    # Case 2: repo has an active .incomplete blob alongside a snapshot
    incomp_repo = cache / "models--Systran--faster-whisper-small"
    (incomp_repo / "blobs").mkdir(parents=True)
    (incomp_repo / "blobs" / "deadbeef.incomplete").write_bytes(b"part")
    incomp_snap = incomp_repo / "snapshots" / "def456"
    incomp_snap.mkdir(parents=True)
    (incomp_snap / "model.bin").write_bytes(b"partial")

    monkeypatch.setenv("HF_HUB_CACHE", str(cache))
    name, local_only = voice_mod._detect_local_whisper_model()
    assert name == "base.en" and local_only is False


@pytest.mark.unit
async def test_voice_sets_local_only_after_consented_download_and_shields_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake = types.ModuleType("faster_whisper")
    fake.__spec__ = importlib.machinery.ModuleSpec("faster_whisper", None)
    fake.WhisperModel = lambda *a, **k: object()  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "faster_whisper", fake)
    monkeypatch.setenv("HF_HUB_CACHE", str(tmp_path / "empty_hf"))
    monkeypatch.delenv("AGY_CHROME_WHISPER_MODEL", raising=False)

    tr = LocalVoiceTranscriber(runtime_dir=tmp_path / "run", idle_unload_s=0)
    assert tr._local_only is False
    res = await tr.download_model()
    assert res == {"ok": True, "model": "base.en"}
    assert tr._local_only is True

    # Simulate slow transcription thread that outlives caller wait_for timeout
    started_evt = threading.Event()
    release_evt = threading.Event()
    observed_exists_at_end: list[bool] = []

    def _slow_sync(_model: Any, audio_path: Path, *, partial: bool = False) -> dict[str, Any]:
        started_evt.set()
        release_evt.wait(timeout=5.0)
        observed_exists_at_end.append(audio_path.exists())
        return {"text": "done", "audio_secs": 1.0, "peak": 0.5, "rms": 0.1, "vad_secs": 1.0, "silent_input": False}

    tr._transcribe_file_sync = _slow_sync  # type: ignore[method-assign]
    audio_b64 = base64.b64encode(b"A" * 512).decode("ascii")
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(tr.transcribe_base64(audio_b64), timeout=0.15)
    assert started_evt.wait(timeout=2.0)
    # While background thread still runs, semaphore stays locked and active_calls > 0
    assert tr._transcribe_sem.locked() is True
    assert tr._active_calls == 1
    release_evt.set()
    await wait_until(lambda: not tr._transcribe_sem.locked() and tr._active_calls == 0, timeout=3.0, desc="job cleanup")
    assert observed_exists_at_end == [True], "tmp_path must remain intact until worker thread finishes"
    assert list((tmp_path / "run" / "voice_tmp").iterdir()) == []


# ---------------------------------------------------------------------------
# 5. agy_environment.py & agent_runner.py fixes
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_strip_jsonc_handles_trailing_comma_before_comment_and_close() -> None:
    sample = '{\n  "mcpServers": {\n    "a": 1, // inline comment\n  }, /* block */\n}\n'
    parsed = load_mcp_config_text(sample)
    assert parsed == {"mcpServers": {"a": 1}}
    assert json.loads(_strip_jsonc('{"arr": [1, 2, // trailing\n]}')) == {"arr": [1, 2]}


@pytest.mark.unit
def test_agy_environment_command_required_models_log_ignored_and_data_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    cfg = home / ".gemini" / "config" / "mcp_config.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"mcpServers": {"antigravity-chrome": {"args": ["-m", "hub.mcp_server"]}}}), encoding="utf-8")
    reg = global_mcp_registration(home)
    assert reg["registered"] is False and reg["problem"] == "command_missing"

    # A non-sandboxed `agy models` log must NOT make detect_terminal_sandbox report available=True
    log_dir = home / ".gemini" / "antigravity-cli" / "log"
    log_dir.mkdir(parents=True)
    models_log = log_dir / "cli-models.log"
    models_log.write_text("I1205 10:00:00 main.go:1] Fetching models...\n", encoding="utf-8")
    old = time.time() - 120
    os.utime(models_log, (old, old))
    proc = tmp_path / "proc"
    aa = proc / "sys" / "kernel" / "apparmor_restrict_unprivileged_userns"
    aa.parent.mkdir(parents=True)
    aa.write_text("1\n", encoding="utf-8")
    sb = detect_terminal_sandbox(home=home, proc_root=proc)
    assert sb["available"] is False and sb["source"] == "kernel"

    custom_data = tmp_path / "custom_agy_data"
    monkeypatch.setenv("AGY_DATA_DIR", str(custom_data))
    assert agy_data_dir() == custom_data
    assert agy_data_dir(home=home) == home / ".gemini" / "antigravity-cli"


@pytest.mark.unit
async def test_find_agy_binary_fallback_and_discover_models_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fb = tmp_path / "fallback_bin"
    fb.mkdir()
    fake_agy = fb / "agy"
    fake_agy.write_text(
        f"#!{sys.executable}\nimport sys\n"
        "if sys.argv[1:] == ['models'] or (len(sys.argv) >= 3 and sys.argv[1].startswith('--app_data_dir=') and sys.argv[2] == 'models'):\n"
        "  print('gemini-4-neon-low\\tGemini 4 Neon (Low)')\n"
        "  print('--bad-flag\\tInjected Flag')\n"
        "  print('../escape\\tPath Traversal')\n"
        "  sys.exit(0)\n",
        encoding="utf-8",
    )
    fake_agy.chmod(0o755)
    monkeypatch.setattr(agent_runner_mod.shutil, "which", lambda _name: None)
    monkeypatch.setattr(agent_runner_mod, "AGY_FALLBACK_DIRS", (str(fb),))
    assert agent_runner_mod._find_agy_binary("agy") == str(fake_agy)

    models = await agent_runner_mod.discover_agy_models("agy")
    assert models == [{"id": "gemini-4-neon-low", "label": "Gemini 4 Neon (Low)"}]

    # Non-zero exit falls back to DEFAULT_MODELS
    bad_agy = tmp_path / "bad_agy"
    bad_agy.write_text(f"#!{sys.executable}\nimport sys\nprint('ok-model\\tOk')\nsys.exit(2)\n", encoding="utf-8")
    bad_agy.chmod(0o755)
    monkeypatch.setattr(agent_runner_mod.shutil, "which", lambda name: str(bad_agy) if name == str(bad_agy) else None)
    assert await agent_runner_mod.discover_agy_models(str(bad_agy)) == list(agent_runner_mod.DEFAULT_MODELS)


# ---------------------------------------------------------------------------
# 6. Protocol, dispatcher, policy reset, WS client restriction, MCP & telemetry
# ---------------------------------------------------------------------------


@pytest.mark.unit
async def test_dispatcher_and_protocol_and_mcp_hardening(tmp_path: Path) -> None:
    req = ToolInvokeRequest(request_id="r1", tool="browser_click_ref", expected_origin="https://example.com")
    assert req.model_dump()["expected_origin"] == "https://example.com"

    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run", agy_binary="nonexistent-agy")
    state = HubState(cfg)
    state._zoom_crops["c1"] = {"x0": 0.0, "y0": 0.0, "x1": 500.0, "y1": 500.0, "tab_id": 1, "url": "https://a.test/"}
    for bad_x, bad_y in ((math.nan, 10), (math.inf, 10), ("abc", 10), (True, 10)):
        _, err = remap_crop_coordinates(state, {"crop_id": "c1", "x": bad_x, "y": bad_y, "tab_id": 1})
        assert err and "finite numeric" in err

    # browser_recording(action="capture") when inactive returns clear error
    cap_res = await state.invoke_browser_tool("browser_recording", {"action": "capture"})
    assert cap_res["ok"] is False and cap_res["result"]["recorded"] is False

    # reset_policy_for_new_control_key resets allow_evaluate_js and preserves DEFAULT_SENSITIVE_DOMAINS
    state.apply_policy_update(PolicyUpdateMsg(allow_evaluate_js=True, sensitive_domains=["custom.internal"]))
    assert state.policy.allow_evaluate_js is True
    assert "mail.google.com" in state.policy.sensitive_domains
    assert "custom.internal" in state.policy.sensitive_domains
    reset_snap = state.reset_policy_for_new_control_key()
    assert reset_snap is not None
    assert reset_snap["allow_evaluate_js"] is False
    assert "mail.google.com" in reset_snap["sensitive_domains"]

    # Telemetry start_turn honors explicit turn_id
    tel = SessionTelemetryLogger(logs_dir=tmp_path / "logs")
    tid = tel.start_turn(prompt="hi", model="m", policy_mode="strict", turn_id="turn_custom123")
    assert tid == "turn_custom123"

    # MCP -> str tools are registered unstructured (no output_schema wrapping)
    tools = {t.name: t for t in await mcp_mod.mcp.list_tools()}
    assert tools["browser_read_page"].output_schema is None
    assert tools["browser_wait"].output_schema is None


@pytest.mark.integration
async def test_ws_role_client_blocked_from_chat_and_voice_download_when_extension_connected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with _hub(tmp_path, monkeypatch) as (cfg, state, ws_url):
        token = cfg.load_token()
        ext, _ = await _extension(ws_url, token, _new_key())
        rogue, rogue_ok, _ = await _open(ws_url, token, "rogue:local")
        assert rogue_ok["control_status"] == "none"
        try:
            for payload in (
                {"type": "chat_send", "prompt": "hijack"},
                {"type": "clear_chat"},
                {"type": "delete_chat", "chatId": "c1"},
                {"type": "chat_cancel"},
                {"type": "voice_model_download"},
            ):
                await rogue.send(json.dumps(payload))
                err = await _recv_until(rogue, lambda f: f.get("type") == "error")
                assert err["code"] == "control_rejected"
                assert err["rejected_type"] == payload["type"]
        finally:
            await rogue.close()
            await ext.close()


# ---------------------------------------------------------------------------
# 7. macOS scripts: install_service.py, setup_mac.sh, install_native_host.py
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_install_service_launchctl_order_tcc_warning_env_and_uninstall(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    home = tmp_path / "home"
    proj = home / "Downloads" / "antigravity-in-chrome"
    py = proj / ".venv" / "bin" / "python"
    py.parent.mkdir(parents=True)
    py.write_text("#!/bin/sh\n", encoding="utf-8")
    py.chmod(0o755)

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AGY_CHROME_EXTENSION_IDS", EXT_ID)
    monkeypatch.setenv("AGY_CHROME_STRICT_EXT_ID", "1")
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(install_service, "PROJECT_ROOT", proj)
    monkeypatch.setattr(install_service, "is_healthy_hub_running", lambda _cfg: False)

    calls: list[list[str]] = []

    def _fake_run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        # Simulate bootout finding nothing loaded (rc=3)
        rc = 3 if cmd[:2] == ["launchctl", "bootout"] else 0
        return subprocess.CompletedProcess(cmd, rc, "", "")

    monkeypatch.setattr(install_service.subprocess, "run", _fake_run)
    monkeypatch.setattr(sys, "argv", ["install_service.py", "--install"])
    install_service.main()

    captured = capsys.readouterr()
    assert "privacy-protected folder" in captured.err
    plist_path = home / "Library" / "LaunchAgents" / "com.antigravity.chrome-hub.plist"
    assert plist_path.exists()
    plist = plistlib.loads(plist_path.read_bytes())
    env_vars = plist["EnvironmentVariables"]
    assert "/usr/sbin" in env_vars["PATH"] and "/opt/homebrew/sbin" in env_vars["PATH"]
    assert env_vars["AGY_CHROME_EXTENSION_IDS"] == EXT_ID
    assert env_vars["AGY_CHROME_STRICT_EXT_ID"] == "1"

    target = f"gui/{os.getuid()}/com.antigravity.chrome-hub"
    assert calls == [
        ["launchctl", "bootout", target],
        ["launchctl", "enable", target],
        ["launchctl", "bootstrap", f"gui/{os.getuid()}", str(plist_path)],
    ]

    # --uninstall unloads and removes the plist
    calls.clear()
    monkeypatch.setattr(sys, "argv", ["install_service.py", "--uninstall"])
    install_service.main()
    assert calls == [["launchctl", "bootout", target]]
    assert not plist_path.exists()


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")
@pytest.mark.unit
def test_setup_mac_voice_fallback_default_model_no_brew_needed_and_uppercase_ext_id(tmp_path: Path) -> None:
    # 1. Voice install failure with default --model medium must skip Step 3 cleanly (no crash!)
    proj, log, env = _setup_mac_env(tmp_path / "t1", brew=False, uv=True, ffmpeg=True, voice_fails=True)
    res = _run_setup_mac(proj, env)
    assert res.returncode == 0, res.stdout + res.stderr
    calls = log.read_text().splitlines()
    assert not any("download_model" in c for c in calls)
    assert "Skipped: voice extra (faster-whisper) was not installed." in res.stdout

    # 2. --model large-v3-turbo and uppercase --extension-id are accepted and normalized
    proj2, log2, env2 = _setup_mac_env(tmp_path / "t2", brew=False, uv=True, ffmpeg=True)
    res2 = _run_setup_mac(proj2, env2, "--dry-run", "--model", "large-v3-turbo", "--extension-id", EXT_ID.upper())
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert f"download_model('large-v3-turbo')" in res2.stdout
    assert f"--extension-id {EXT_ID} --install" in res2.stdout
    assert log2.read_text() == ""


@pytest.mark.unit
def test_install_native_host_mac_browsers_and_origin_merging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    assert install_native_host.native_hosts_dir("brave", "darwin", home) == (
        home / "Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts"
    )
    assert install_native_host.native_hosts_dir("arc", "darwin", home) == (
        home / "Library/Application Support/Arc/User Data/NativeMessagingHosts"
    )
    assert install_native_host.native_hosts_dir("edge", "darwin", home) == (
        home / "Library/Application Support/Microsoft Edge/NativeMessagingHosts"
    )

    proj = tmp_path / "proj"
    scripts_dir = proj / "scripts"
    scripts_dir.mkdir(parents=True)
    os.chmod(scripts_dir, 0o755)
    custom_target = tmp_path / "custom_nmh"

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("AGY_CHROME_CONFIG_DIR", str(tmp_path / "conf"))
    monkeypatch.setenv("AGY_CHROME_PORT", "19999")
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(install_native_host, "PROJECT_ROOT", proj)

    id1 = "a" * 32
    id2 = "b" * 32
    monkeypatch.setattr(sys, "argv", ["install_native_host.py", "--extension-id", id1, "--target-dir", str(custom_target), "--install"])
    install_native_host.main()
    monkeypatch.setattr(sys, "argv", ["install_native_host.py", "--extension-id", id2, "--target-dir", str(custom_target), "--install"])
    install_native_host.main()

    manifest = json.loads((custom_target / f"{install_native_host.HOST_NAME}.json").read_text(encoding="utf-8"))
    assert manifest["allowed_origins"] == [f"chrome-extension://{id1}/", f"chrome-extension://{id2}/"]
    # scripts/ dir permissions were not clobbered to 0700
    assert stat.S_IMODE(scripts_dir.stat().st_mode) == 0o755
    wrapper_text = (scripts_dir / "run_native_host.sh").read_text(encoding="utf-8")
    assert "AGY_CHROME_PORT=19999" in wrapper_text
