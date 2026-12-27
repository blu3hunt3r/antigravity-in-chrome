"""Zero-trust localhost security primitives for the Antigravity Chrome Hub.

Defends against:
- Cross-Site WebSocket Hijacking (CSWSH) via strict Origin validation
- Token leakage in URL query strings via HMAC-SHA256 challenge-response
- Replay attacks via single-use cryptographic nonces with short TTL
- Runaway agent loops via per-session sliding-window rate limiting
- Approval / mode-change forgery by local processes that can read hub_token, via a
  second "control key" that lives only in memory (chrome.storage.session in the
  extension, process memory in the Hub) and must sign every control message
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Any

# Chrome extension IDs are exactly 32 lowercase characters in [a-p]
CHROME_EXT_ID_RE = re.compile(r"^[a-p]{32}$")
CHROME_EXT_ORIGIN_RE = re.compile(r"^chrome-extension://([a-p]{32})$")
HEX_NONCE_RE = re.compile(r"^[0-9a-f]{32,128}$")
CONTROL_KEY_RE = re.compile(r"^[0-9a-f]{64}$")

# Messages that change what the agent may do. They are only accepted from the key-verified
# extension connection, and only when signed by the side panel with the in-memory control key.
CONTROL_MESSAGE_TYPES = frozenset(
    {"approval_decision", "policy_update", "resume", "save_site_instructions"}
)
CONTROL_PROOF_LABEL = "agy-control-proof:v1"
CONTROL_MSG_LABEL = "agy-control-msg:v1"
CONTROL_MAX_SKEW_MS = 120_000
CONTROL_MAX_BODY_CHARS = 65_536


def validate_nonce_format(nonce: str | None) -> bool:
    """Verify a hex challenge/client nonce has high entropy and no delimiter chars."""
    if not isinstance(nonce, str):
        return False
    return bool(HEX_NONCE_RE.match(nonce.strip().lower()))


def validate_extension_origin(
    origin: str | None,
    allowed_extension_ids: tuple[str, ...] = (),
    allow_any_chrome_extension: bool = True,
) -> tuple[bool, str, str | None]:
    """Verify the HTTP Origin header on WebSocket upgrade.

    Returns (is_valid, reason, extension_id).
    Rejects normal web origins, missing origins, and malformed IDs so websites
    cannot perform Cross-Site WebSocket Hijacking against 127.0.0.1.
    """
    if not origin:
        return False, "Missing Origin header", None

    match = CHROME_EXT_ORIGIN_RE.match(origin.strip())
    if not match:
        return False, f"Forbidden Origin: {origin!r}", None

    ext_id = match.group(1)
    if allowed_extension_ids:
        if ext_id not in allowed_extension_ids:
            return False, f"Extension ID {ext_id!r} is not in allowed_extension_ids", None
        return True, "Allowed pinned extension", ext_id

    if not allow_any_chrome_extension:
        return False, "Strict extension ID pinning enabled but no IDs configured", None

    return True, "Allowed chrome-extension origin (requires HMAC auth)", ext_id


def compute_hmac_proof(token: str, nonce: str, client_id: str) -> str:
    """Compute hex HMAC-SHA256(token, f'{nonce}:{client_id}')."""
    msg = f"{nonce}:{client_id}".encode("utf-8")
    return hmac.new(token.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def compute_server_hmac_proof(
    token: str, nonce: str, client_nonce: str, client_id: str
) -> str:
    """Compute mutual-auth server proof HMAC-SHA256(token, f'server:{nonce}:{client_nonce}:{client_id}')."""
    msg = f"server:{nonce}:{client_nonce}:{client_id}".encode("utf-8")
    return hmac.new(token.encode("utf-8"), msg, hashlib.sha256).hexdigest()


@dataclass
class Challenge:
    """Single-use authentication challenge."""

    nonce: str
    issued_at: float
    ttl_seconds: float = 15.0
    consumed: bool = False

    def is_expired(self, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        return (now - self.issued_at) > self.ttl_seconds


class ChallengeStore:
    """Issues and verifies single-use HMAC challenges."""

    def __init__(self, ttl_seconds: float = 15.0, max_pending: int = 1024) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_pending = max(16, max_pending)
        self._challenges: dict[str, Challenge] = {}

    def issue(self) -> Challenge:
        self._prune()
        if len(self._challenges) >= self.max_pending:
            raise RuntimeError("Too many pending authentication challenges")
        nonce = secrets.token_hex(24)
        challenge = Challenge(
            nonce=nonce,
            issued_at=time.monotonic(),
            ttl_seconds=self.ttl_seconds,
        )
        self._challenges[nonce] = challenge
        return challenge

    def verify(
        self,
        token: str,
        nonce: str,
        client_id: str,
        proof: str,
    ) -> tuple[bool, str]:
        """Verify HMAC response and burn the nonce so it cannot be replayed."""
        self._prune()
        challenge = self._challenges.get(nonce)
        if challenge is None:
            return False, "Unknown or expired challenge nonce"
        if challenge.consumed:
            return False, "Challenge nonce already consumed"
        if challenge.is_expired():
            self._challenges.pop(nonce, None)
            return False, "Challenge nonce expired"

        challenge.consumed = True
        self._challenges.pop(nonce, None)

        if not isinstance(client_id, str) or not client_id or len(client_id) > 128:
            return False, "Invalid client_id"

        if not isinstance(proof, str):
            return False, "Invalid HMAC proof"
        candidate = proof.strip().lower()
        if not CONTROL_KEY_RE.match(candidate):  # 64 ASCII hex chars (HMAC-SHA256); keeps compare_digest ASCII-only
            return False, "Invalid HMAC proof"

        expected = compute_hmac_proof(token, nonce, client_id)
        if not hmac.compare_digest(expected, candidate):
            return False, "Invalid HMAC proof"
        return True, "Authenticated"

    def _prune(self) -> None:
        now = time.monotonic()
        expired = [k for k, v in self._challenges.items() if v.is_expired(now)]
        for k in expired:
            self._challenges.pop(k, None)


class SlidingWindowRateLimiter:
    """Per-key sliding-window rate limiter to stop runaway agent loops."""

    def __init__(self, max_events: int, window_seconds: float = 60.0, max_keys: int = 1024) -> None:
        self.max_events = max_events
        self.window_seconds = window_seconds
        self.max_keys = max(16, max_keys)
        self._events: dict[str, deque[float]] = {}

    def allow(self, key: str, now: float | None = None) -> tuple[bool, int]:
        """Record an event if under limit. Returns (allowed, remaining)."""
        now = time.monotonic() if now is None else now
        cutoff = now - self.window_seconds
        if key not in self._events and len(self._events) >= self.max_keys:
            # Per-key buckets (e.g. one per extension ID) must not grow without bound
            self._prune(cutoff)
            while len(self._events) >= self.max_keys:
                oldest_key = next(iter(self._events))
                del self._events[oldest_key]
        bucket = self._events.setdefault(key, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_events:
            return False, 0
        bucket.append(now)
        return True, self.max_events - len(bucket)

    def _prune(self, cutoff: float) -> None:
        for k in list(self._events):
            bucket = self._events[k]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                del self._events[k]


# --- In-memory control key (approvals, mode changes, resume after STOP) ---


def validate_control_key(key: Any) -> bool:
    """A control key is exactly 32 random bytes written as 64 lowercase hex characters."""
    return isinstance(key, str) and bool(CONTROL_KEY_RE.match(key))


def _control_hmac(control_key_hex: str, message: str) -> str:
    return hmac.new(bytes.fromhex(control_key_hex), message.encode("utf-8"), hashlib.sha256).hexdigest()


def compute_control_proof(control_key_hex: str, nonce: str, client_nonce: str, client_id: str) -> str:
    """Proof that a reconnecting extension still holds the control key it claimed earlier."""
    return _control_hmac(control_key_hex, f"{CONTROL_PROOF_LABEL}:{nonce}:{client_nonce}:{client_id}")


def compute_control_signature(control_key_hex: str, ts_ms: int, nonce: str, body: str) -> str:
    """Signature over one control message body (the exact JSON text the side panel produced)."""
    return _control_hmac(control_key_hex, f"{CONTROL_MSG_LABEL}\n{ts_ms}\n{nonce}\n{body}")


def build_control_envelope(
    control_key_hex: str,
    payload: dict[str, Any],
    *,
    ts_ms: int | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Reference signer, byte-compatible with extension/lib/control_auth.js signControlPayload()."""
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    ts = int(time.time() * 1000) if ts_ms is None else int(ts_ms)
    msg_nonce = nonce or secrets.token_hex(16)
    sig = compute_control_signature(control_key_hex, ts, msg_nonce, body)
    return {
        **payload,
        "control": {"v": 1, "body": body, "ts": ts, "nonce": msg_nonce, "sig": sig},
    }


class ControlKeyAuthority:
    """Holds the extension's control key in Hub process memory only.

    The key is never written to disk, never logged and never sent back to any client.
    A local process that reads hub_token from disk therefore cannot sign approvals or
    mode changes. The extension keeps its copy in chrome.storage.session (memory only).
    """

    def __init__(self, max_skew_ms: int = CONTROL_MAX_SKEW_MS, max_seen_nonces: int = 4096) -> None:
        self.max_skew_ms = int(max_skew_ms)
        self.max_seen_nonces = max(64, int(max_seen_nonces))
        self._key_hex: str | None = None
        self._seen_nonces: OrderedDict[str, int] = OrderedDict()

    @property
    def has_key(self) -> bool:
        return self._key_hex is not None

    def __repr__(self) -> str:  # never reveal the key in logs or tracebacks
        return f"ControlKeyAuthority(has_key={self.has_key})"

    def proof_matches(self, proof: Any, nonce: str, client_nonce: str, client_id: str) -> bool:
        if self._key_hex is None or not isinstance(proof, str) or not proof:
            return False
        candidate = proof.strip().lower()
        if not CONTROL_KEY_RE.match(candidate):  # an HMAC-SHA256 hex digest; keeps compare_digest ASCII-only
            return False
        expected = compute_control_proof(self._key_hex, nonce, client_nonce, client_id)
        return hmac.compare_digest(expected, candidate)

    def install(self, claim_hex: str) -> bool:
        """Install a freshly claimed key. Returns True if it replaced a different key."""
        if not validate_control_key(claim_hex):
            raise ValueError("Invalid control key claim")
        replaced = self._key_hex is not None and not hmac.compare_digest(self._key_hex, claim_hex)
        self._key_hex = claim_hex
        self._seen_nonces.clear()
        return replaced

    def verify_envelope(
        self, outer_type: str, control: Any, *, now_ms: int | None = None
    ) -> tuple[dict[str, Any] | None, str]:
        """Check one signed control message. Returns (signed_body, reason)."""
        if self._key_hex is None:
            return None, "no control key is installed"
        if not isinstance(control, dict):
            return None, "missing side panel signature"
        if control.get("v") != 1:
            return None, "unsupported signature version"
        body = control.get("body")
        ts = control.get("ts")
        nonce = control.get("nonce")
        sig = control.get("sig")
        if not isinstance(body, str) or not body or len(body) > CONTROL_MAX_BODY_CHARS:
            return None, "invalid signed body"
        if isinstance(ts, bool) or not isinstance(ts, int):
            return None, "invalid signature timestamp"
        if not isinstance(nonce, str) or not HEX_NONCE_RE.match(nonce):
            return None, "invalid signature nonce"
        if not isinstance(sig, str) or not sig:
            return None, "missing signature"
        sig = sig.strip().lower()
        if not CONTROL_KEY_RE.match(sig):  # an HMAC-SHA256 hex digest; keeps compare_digest ASCII-only
            return None, "invalid signature"
        now = int(time.time() * 1000) if now_ms is None else int(now_ms)
        if abs(now - ts) > self.max_skew_ms:
            return None, "signature timestamp outside the allowed window"
        expected = compute_control_signature(self._key_hex, ts, nonce, body)
        if not hmac.compare_digest(expected, sig):
            return None, "invalid signature"
        self._prune_nonces(now)
        if nonce in self._seen_nonces:
            return None, "replayed signature nonce"
        self._seen_nonces[nonce] = ts
        while len(self._seen_nonces) > self.max_seen_nonces:
            self._seen_nonces.popitem(last=False)
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            return None, "signed body is not JSON"
        if not isinstance(parsed, dict) or parsed.get("type") != outer_type:
            return None, "signed body type does not match the message type"
        return parsed, "ok"

    def _prune_nonces(self, now_ms: int) -> None:
        cutoff = now_ms - 2 * self.max_skew_ms
        for n in [n for n, ts in self._seen_nonces.items() if ts < cutoff]:
            self._seen_nonces.pop(n, None)
