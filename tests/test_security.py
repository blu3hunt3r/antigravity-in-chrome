"""Security unit tests: Origin validation, HMAC challenge-response, replay, rate limiting, token perms."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from hub.config import HubConfig, load_or_create_token
from hub.security import (
    ChallengeStore,
    SlidingWindowRateLimiter,
    compute_hmac_proof,
    validate_extension_origin,
)

VALID_EXT_ID = "abcdefghijklmnopabcdefghijklmnop"
OTHER_EXT_ID = "ponmlkjihgfedcbaponmlkjihgfedcba"
pytestmark = pytest.mark.unit


def test_refuses_non_loopback_host(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="non-loopback"):
        HubConfig(host="0.0.0.0", config_dir=tmp_path, runtime_dir=tmp_path)


def test_token_created_with_0600_permissions(tmp_path: Path) -> None:
    token_path = tmp_path / "conf" / "hub_token"
    tok1 = load_or_create_token(token_path)
    assert len(tok1) >= 32
    mode = stat.S_IMODE(os.stat(token_path).st_mode)
    assert mode == 0o600
    dir_mode = stat.S_IMODE(os.stat(token_path.parent).st_mode)
    assert dir_mode == 0o700
    # Second call reloads identical token
    assert load_or_create_token(token_path) == tok1


@pytest.mark.parametrize(
    "bad_origin",
    [
        None,
        "",
        "http://127.0.0.1:18765",
        "https://evil.com",
        "chrome-extension://not-a-valid-id",
        "chrome-extension://zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",  # outside [a-p]
        f"chrome-extension://{VALID_EXT_ID}/extra",
        f"https://chrome-extension://{VALID_EXT_ID}",
    ],
)
def test_origin_validation_blocks_web_and_malformed_origins(bad_origin: str | None) -> None:
    ok, _reason, ext_id = validate_extension_origin(bad_origin)
    assert ok is False
    assert ext_id is None


def test_origin_validation_pinning() -> None:
    origin = f"chrome-extension://{VALID_EXT_ID}"
    ok, _, ext_id = validate_extension_origin(origin, allowed_extension_ids=(VALID_EXT_ID,))
    assert ok is True
    assert ext_id == VALID_EXT_ID

    ok2, _, _ = validate_extension_origin(
        f"chrome-extension://{OTHER_EXT_ID}",
        allowed_extension_ids=(VALID_EXT_ID,),
    )
    assert ok2 is False

    ok3, _, _ = validate_extension_origin(
        origin,
        allowed_extension_ids=(),
        allow_any_chrome_extension=False,
    )
    assert ok3 is False


def test_hmac_challenge_verify_and_anti_replay() -> None:
    store = ChallengeStore(ttl_seconds=10.0)
    token = "super-secret-256-bit-token-value-123456"
    client_id = "bg:client-1"
    ch = store.issue()

    # Wrong proof burns nonce (cannot brute-force same nonce)
    ok_bad, _ = store.verify(token, ch.nonce, client_id, "00" * 32)
    assert ok_bad is False
    proof_after_burn = compute_hmac_proof(token, ch.nonce, client_id)
    ok_after_burn, _ = store.verify(token, ch.nonce, client_id, proof_after_burn)
    assert ok_after_burn is False

    # Valid proof succeeds once, then replay is rejected
    ch2 = store.issue()
    good_proof = compute_hmac_proof(token, ch2.nonce, client_id)
    ok_good, _ = store.verify(token, ch2.nonce, client_id, good_proof)
    assert ok_good is True
    ok_replay, _ = store.verify(token, ch2.nonce, client_id, good_proof)
    assert ok_replay is False


def test_sliding_window_rate_limiter() -> None:
    limiter = SlidingWindowRateLimiter(max_events=3, window_seconds=10.0)
    assert limiter.allow("mcp", now=100.0) == (True, 2)
    assert limiter.allow("mcp", now=101.0) == (True, 1)
    assert limiter.allow("mcp", now=102.0) == (True, 0)
    assert limiter.allow("mcp", now=103.0) == (False, 0)
    # After window slides past 100.0 (cutoff=100.5), one slot opens
    assert limiter.allow("mcp", now=110.5) == (True, 0)
    # After cutoff passes 101.0 and 102.0, two slots are free
    assert limiter.allow("mcp", now=113.0) == (True, 1)


def test_hub_config_loads_pinned_extension_ids_from_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGY_CHROME_EXTENSION_IDS", raising=False)
    monkeypatch.delenv("AGY_CHROME_STRICT_EXT_ID", raising=False)
    cfg_dir = tmp_path / "conf"
    cfg_dir.mkdir()
    (cfg_dir / "hub_config.json").write_text(
        '{"allowed_extension_ids":["jedjankgnnhcpgjheagjpdmckclcehkp"],"allow_unpacked_extension_origin":false}\n',
        encoding="utf-8",
    )
    cfg = HubConfig(config_dir=cfg_dir, runtime_dir=tmp_path / "run")
    assert cfg.allowed_extension_ids == ("jedjankgnnhcpgjheagjpdmckclcehkp",)
    assert cfg.allow_unpacked_extension_origin is False


def test_native_host_tcp_probe_handles_closed_and_open_ports() -> None:
    import socket
    from hub.native_host import is_hub_tcp_listening

    # Ephemeral open port -> True
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = srv.getsockname()[1]
        assert is_hub_tcp_listening("127.0.0.1", open_port) is True

    # Closed port -> False cleanly without raising
    assert is_hub_tcp_listening("127.0.0.1", open_port) is False


def test_agent_runner_locked_settings_allows_mcp_schemas_and_blocks_secrets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json
    from hub.agent_runner import AgyStreamRunner

    fake_home = tmp_path / "home"
    (fake_home / ".gemini" / "antigravity-cli" / "conversations").mkdir(parents=True)
    (fake_home / ".gemini" / "antigravity-chrome" / "brain" / "other-chat").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: fake_home))
    monkeypatch.delenv("AGY_DATA_DIR", raising=False)
    monkeypatch.delenv("AGY_CHROME_APP_DATA_DIR", raising=False)

    cfg = HubConfig(config_dir=tmp_path / "conf", runtime_dir=tmp_path / "run")

    async def noop(_ev: dict) -> None:
        pass

    runner = AgyStreamRunner(cfg, noop)
    path = runner._write_locked_settings()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        allow = data["permissions"]["allow"]
        deny = data["permissions"]["deny"]

        # Must NEVER blanket-deny read_file(*) because agy needs MCP schemas, SKILL.md, and spooled outputs
        assert "read_file(*)" not in deny
        assert f"read_file({fake_home / '.gemini' / 'antigravity-chrome' / 'mcp' / 'antigravity-chrome'})" in allow
        assert f"read_file({fake_home / '.gemini' / 'antigravity-chrome' / 'brain'})" in allow
        assert f"read_file({fake_home / '.gemini' / 'antigravity-cli'})" in deny
        assert f"read_file({fake_home / '.gemini' / 'antigravity-chrome' / 'brain' / 'other-chat'})" in deny
        assert any(".agents/plugins/antigravity-chrome" in r for r in allow)

        # Must hard-deny shell commands, writes, and secret/profile directories
        assert "command(*)" in deny
        # W8_RULE: agy 1.5.25 rejects the "unsandboxed" rule kind; command(*) covers every command
        assert not any(r.startswith("unsandboxed(") for r in deny)
        assert "write_file(*)" in deny
        assert any(str(cfg.config_dir) in r for r in deny)
        assert any(".ssh" in r for r in deny)
        assert any("google-chrome" in r for r in deny)
    finally:
        path.unlink(missing_ok=True)
