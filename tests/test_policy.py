"""Defense-in-depth policy engine tests."""

from __future__ import annotations

import pytest

from hub.policy import BrowserPolicy, PermissionMode, PolicyDecision

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    "blocked_url",
    [
        "chrome://settings",
        "chrome-extension://abcdefghijklmnopabcdefghijklmnop/sidepanel.html",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "about:blank",
        "https://chromewebstore.google.com/detail/foo",
        "https://my.1password.com/vaults",
        "https://vault.bitwarden.com/",
    ],
)
def test_hard_blocked_urls_denied_in_all_modes(blocked_url: str) -> None:
    for mode in PermissionMode:
        pol = BrowserPolicy(mode=mode)
        ev = pol.evaluate("browser_navigate", {"url": blocked_url})
        assert ev.decision == PolicyDecision.DENY, f"Expected DENY for {blocked_url} in {mode}"


def test_evaluate_js_disabled_by_default_and_always_asks_when_enabled() -> None:
    pol = BrowserPolicy(mode=PermissionMode.AUTONOMOUS, allow_evaluate_js=False)
    ev = pol.evaluate("browser_evaluate_js", {"expression": "1+1"}, current_url="https://example.com")
    assert ev.decision == PolicyDecision.DENY

    pol.allow_evaluate_js = True
    ev2 = pol.evaluate("browser_evaluate_js", {"expression": "1+1"}, current_url="https://example.com")
    assert ev2.decision == PolicyDecision.ASK


def test_sensitive_domains_always_ask_for_mutations_even_in_autonomous() -> None:
    pol = BrowserPolicy(mode=PermissionMode.AUTONOMOUS)
    for url in (
        "https://mail.google.com/mail/u/0/#inbox",
        "https://accounts.google.com/signin",
        "https://console.aws.amazon.com/ec2/",
        "https://secure.bank.example/transfer",
    ):
        ev_read = pol.evaluate("browser_read_page", {}, current_url=url)
        assert ev_read.decision == PolicyDecision.ALLOW
        ev_click = pol.evaluate("browser_click_ref", {"ref_id": "ref_1"}, current_url=url)
        assert ev_click.decision == PolicyDecision.ASK


def test_strict_balanced_autonomous_and_risky_keywords() -> None:
    url = "https://docs.python.org/3/"
    strict = BrowserPolicy(mode=PermissionMode.STRICT)
    assert strict.evaluate("browser_click_ref", {"ref_id": "ref_2"}, current_url=url).decision == PolicyDecision.ASK

    balanced = BrowserPolicy(mode=PermissionMode.BALANCED)
    assert balanced.evaluate("browser_click_ref", {"ref_id": "ref_2", "ref_label": "Next page"}, current_url=url).decision == PolicyDecision.ALLOW
    assert balanced.evaluate("browser_click_ref", {"ref_id": "ref_9", "ref_label": "Delete Account"}, current_url=url).decision == PolicyDecision.ASK
    assert balanced.evaluate("browser_type_text", {"ref_id": "ref_3", "text": "hello", "submit": True}, current_url=url).decision == PolicyDecision.ASK

    auto = BrowserPolicy(mode=PermissionMode.AUTONOMOUS)
    assert auto.evaluate("browser_click_ref", {"ref_id": "ref_9", "ref_label": "Place Order Now"}, current_url=url).decision == PolicyDecision.ASK


def test_session_domain_grant_and_allowlist() -> None:
    pol = BrowserPolicy(mode=PermissionMode.STRICT)
    pol.session_allowed_hosts.add("localhost")
    assert pol.evaluate("browser_click_ref", {"ref_id": "ref_1", "ref_label": "Filter"}, current_url="http://localhost:3000").decision == PolicyDecision.ALLOW
    # Still asks on risky keyword even with session grant
    assert pol.evaluate("browser_click_ref", {"ref_id": "ref_2", "ref_label": "Delete DB"}, current_url="http://localhost:3000").decision == PolicyDecision.ASK

    pol.allowed_domains = ["localhost", "*.mycompany.internal"]
    assert pol.validate_url("http://localhost:5173").decision == PolicyDecision.ALLOW
    assert pol.validate_url("https://evil.example.com").decision == PolicyDecision.DENY


def test_file_upload_path_jail_blocks_secrets_and_always_asks_for_valid_files(tmp_path) -> None:
    pol = BrowserPolicy(mode=PermissionMode.AUTONOMOUS)

    # Sensitive system & credential paths are HARD DENIED even in Autonomous mode
    ev_etc = pol.evaluate("browser_upload_file", {"ref_id": "ref_1", "file_paths": ["/etc/hosts"]}, current_url="https://example.com")
    assert ev_etc.decision == PolicyDecision.DENY

    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=1\n", encoding="utf-8")
    ev_env = pol.evaluate("browser_upload_file", {"ref_id": "ref_1", "file_paths": [str(env_file)]}, current_url="https://example.com")
    assert ev_env.decision == PolicyDecision.DENY

    ssh_dir = tmp_path / ".ssh"
    ssh_dir.mkdir()
    key_file = ssh_dir / "id_ed25519"
    key_file.write_text("PRIVATE", encoding="utf-8")
    ev_ssh = pol.evaluate("browser_upload_file", {"ref_id": "ref_1", "file_paths": [str(key_file)]}, current_url="https://example.com")
    assert ev_ssh.decision == PolicyDecision.DENY

    # Benign file ALWAYS requires explicit human confirmation even in Autonomous mode
    normal = tmp_path / "report.txt"
    normal.write_text("hello", encoding="utf-8")
    ev_ok = pol.evaluate("browser_upload_file", {"ref_id": "ref_1", "file_paths": [str(normal)]}, current_url="https://example.com")
    assert ev_ok.decision == PolicyDecision.ASK


def test_unattended_mode_acts_without_asking_while_keeping_hard_floor(tmp_path) -> None:
    pol = BrowserPolicy(mode=PermissionMode.UNATTENDED)

    # Runs hands-free on normal AND sensitive domains without prompting
    assert pol.evaluate("browser_navigate", {"url": "https://x.com/search?q=glm"}).decision == PolicyDecision.ALLOW
    assert pol.evaluate("browser_click_ref", {"ref_id": "ref_1", "ref_label": "Delete Post"}, current_url="https://github.com/org/repo").decision == PolicyDecision.ALLOW
    assert pol.evaluate("browser_type_text", {"ref_id": "ref_2", "text": "hi", "submit": True}, current_url="https://mail.google.com").decision == PolicyDecision.ALLOW

    # Validated non-sensitive uploads work hands-free in UNATTENDED unless an explicit host allowlist restricts them
    normal = tmp_path / "notes.txt"
    normal.write_text("ok", encoding="utf-8")
    ev_up = pol.evaluate("browser_upload_file", {"ref_id": "ref_3", "file_paths": [str(normal)]}, current_url="https://example.com")
    assert ev_up.decision == PolicyDecision.ALLOW
    pol_allow = BrowserPolicy(mode=PermissionMode.UNATTENDED, upload_allowlist_hosts=["allowed.example.com"])
    assert (
        pol_allow.evaluate("browser_upload_file", {"ref_id": "ref_3", "file_paths": [str(normal)]}, current_url="https://allowed.example.com").decision
        == PolicyDecision.ALLOW
    )
    ev_not_listed = pol_allow.evaluate(
        "browser_upload_file", {"ref_id": "ref_3", "file_paths": [str(normal)]}, current_url="https://example.com"
    )
    assert ev_not_listed.decision == PolicyDecision.ASK
    assert ev_not_listed.session_grant_eligible is False

    # Hard security floor STILL blocks chrome://, password managers, .ssh/.env, and disabled evaluate_js
    assert pol.evaluate("browser_navigate", {"url": "chrome://settings"}).decision == PolicyDecision.DENY
    assert pol.evaluate("browser_navigate", {"url": "https://my.1password.com"}).decision == PolicyDecision.DENY
    assert pol.evaluate("browser_upload_file", {"ref_id": "ref_3", "file_paths": ["/etc/hosts"]}, current_url="https://example.com").decision == PolicyDecision.DENY
    assert pol.evaluate("browser_evaluate_js", {"expression": "1+1"}, current_url="https://example.com").decision == PolicyDecision.DENY

    # If evaluate_js is explicitly enabled, unattended runs it without nagging
    pol.allow_evaluate_js = True
    assert pol.evaluate("browser_evaluate_js", {"expression": "1+1"}, current_url="https://example.com").decision == PolicyDecision.ALLOW


def test_auto_downgrade_after_three_consecutive_blocks_and_action_summary_risk() -> None:
    pol = BrowserPolicy(mode=PermissionMode.AUTONOMOUS)

    # Risky keywords inside action_summary trigger ASK even in AUTONOMOUS mode
    for summary in ("Grant OAuth access to app", "Download invoice PDF", "Trade 10 shares", "Solve captcha"):
        ev = pol.evaluate(
            "browser_click_ref",
            {"ref_id": "ref_4", "action_summary": summary},
            current_url="https://example.com",
        )
        assert ev.decision == PolicyDecision.ASK, f"Expected ASK for action_summary={summary!r}"

    # browser_upload_image is a mutating tool (ASK in strict, ALLOW in autonomous unless risky)
    assert BrowserPolicy(mode=PermissionMode.STRICT).evaluate(
        "browser_upload_image", {"ref_id": "ref_2"}, current_url="https://example.com"
    ).decision == PolicyDecision.ASK

    # 2 blocks do not downgrade yet; an allow resets the counter; 3 consecutive blocks downgrade -> STRICT
    assert pol.record_block() is False
    assert pol.record_block() is False
    assert pol.mode == PermissionMode.AUTONOMOUS
    pol.record_allow()
    assert pol.consecutive_blocks == 0

    assert pol.record_block() is False
    assert pol.record_block() is False
    assert pol.record_block() is True
    assert pol.mode == PermissionMode.STRICT
    assert pol.consecutive_blocks == 0
