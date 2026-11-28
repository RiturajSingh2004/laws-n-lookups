"""
Laws N' Lookups — Cryptographic Agent Identity Attribution & Runtime Kill-Switch

Addresses OWASP Agentic Top 10 (ASI03 Identity Abuse, ASI08 Cascading Failures,
ASI10 Rogue Agents), EU AI Act Art. 14(4)(e) Stop Button, and Singapore IMDA
Agentic AI Framework Pillars 1–3.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import threading
import time
from typing import Any

import config


def issue_agent_token(
    agent_id: str,
    allowed_tools: list[str],
    max_risk_tier: str = "limited",
    ttl_seconds: int = 3600,
    secret: str | None = None,
) -> str:
    key = (secret or config.AGENT_IDENTITY_SECRET).encode("utf-8")
    claims = {
        "agent_id": agent_id,
        "allowed_tools": sorted(allowed_tools),
        "max_risk_tier": max_risk_tier,
        "exp": int(time.time()) + ttl_seconds,
    }
    body = base64.urlsafe_b64encode(
        json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    sig = hmac.new(key, body.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_agent_token(
    token: str,
    requested_tool: str | None = None,
    secret: str | None = None,
) -> tuple[bool, dict[str, Any], str]:
    if not token or "." not in token:
        return (False, {}, "malformed_agent_token")
    body, provided_sig = token.rsplit(".", 1)
    key = (secret or config.AGENT_IDENTITY_SECRET).encode("utf-8")
    expected_sig = hmac.new(key, body.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return (False, {}, "invalid_agent_signature")
    try:
        claims = json.loads(base64.urlsafe_b64decode(body.encode("ascii")).decode("utf-8"))
    except Exception:
        return (False, {}, "corrupt_agent_claims")
    if int(claims.get("exp", 0)) < int(time.time()):
        return (False, claims, "expired_agent_token")
    if requested_tool and requested_tool not in claims.get("allowed_tools", []):
        return (False, claims, f"tool_not_authorized_for_agent:{requested_tool}")
    return (True, claims, "verified")


def issue_human_oversight_token(action_summary: str, approver_id: str, secret: str | None = None) -> str:
    key = (secret or config.AGENT_IDENTITY_SECRET).encode("utf-8")
    payload = f"HITL:{approver_id}:{action_summary}"
    sig = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return f"{approver_id}:{sig}"


def verify_human_oversight_token(
    token: str | None, action_summary: str, secret: str | None = None
) -> tuple[bool, str]:
    if not token or ":" not in token:
        return (False, "missing_human_oversight_token")
    approver_id, sig = token.split(":", 1)
    expected = issue_human_oversight_token(action_summary, approver_id, secret=secret).split(":", 1)[1]
    if hmac.compare_digest(sig, expected):
        return (True, approver_id)
    return (False, "invalid_human_oversight_signature")


class KillSwitchRegistry:
    """Immediate operational halt control (EU AI Act Art. 14(4)(e) / IMDA Agentic Pillar 3)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._global_halt = False
        self._halted_agents: dict[str, str] = {}
        self._reason = ""

    def engage(self, reason: str, agent_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            if agent_id:
                self._halted_agents[agent_id] = reason
            else:
                self._global_halt = True
                self._reason = reason
            return self.status()

    def release(self, agent_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            if agent_id:
                self._halted_agents.pop(agent_id, None)
            else:
                self._global_halt = False
                self._reason = ""
                self._halted_agents.clear()
            return self.status()

    def is_halted(self, agent_id: str | None = None) -> tuple[bool, str]:
        with self._lock:
            if self._global_halt:
                return (True, f"global_kill_switch:{self._reason}")
            if agent_id and agent_id in self._halted_agents:
                return (True, f"agent_kill_switch:{self._halted_agents[agent_id]}")
            return (False, "")

    def status(self) -> dict[str, Any]:
        return {
            "global_halt": self._global_halt,
            "reason": self._reason,
            "halted_agents": dict(self._halted_agents),
        }
