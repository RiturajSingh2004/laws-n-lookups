"""
Laws N' Lookups — Policy Decision Point (PDP), PII Minimizer & OPA Input Builder

Evaluates YAML `validate` + `mutate` rules in either `enforce` (fail-closed) or
`audit` (log-only soft rollout) mode, and constructs the exact JSON input contract
consumed by `policies/rego/ai_compliance.rego`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from compliance.agent_identity import (
    KillSwitchRegistry,
    verify_agent_token,
    verify_human_oversight_token,
)
from compliance.knowledge_graph import HighWaterMarkProfile, RegulatoryKnowledgeGraph
from compliance.privacy_ledger import PrivacyConsentLedger
from gcp_compliance.services import GCPCloudDLPRedactor

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}(?!\d)")
SSN_OR_ID_RE = re.compile(r"\b(?:\d{3}-\d{2}-\d{4}|\d{4}\s\d{4}\s\d{4})\b")
API_SECRET_RE = re.compile(r"\b(?:sk-[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._\-]{16,})\b")


def redact_pii(text: str, dlp: GCPCloudDLPRedactor | None = None) -> tuple[str, list[str]]:
    """Scrub raw PII and bearer tokens locally (+ optional GCP Cloud DLP)."""
    redactions: list[str] = []
    out = text
    for label, pat, token in (
        ("secret_token", API_SECRET_RE, "[REDACTED_SECRET]"),
        ("email", EMAIL_RE, "[REDACTED_EMAIL]"),
        ("national_id", SSN_OR_ID_RE, "[REDACTED_GOV_ID]"),
        ("phone", PHONE_RE, "[REDACTED_PHONE]"),
    ):
        if pat.search(out):
            out = pat.sub(token, out)
            redactions.append(label)
    if dlp is not None:
        out, gcp_types = dlp.deidentify_text(out)
        for t in gcp_types:
            if t not in redactions:
                redactions.append(t)
    return out, redactions


@dataclass
class PolicyDecision:
    allowed: bool
    verdict: str
    deny_reasons: list[str]
    mutations_applied: list[str]
    sanitized_prompt: str
    contains_personal_data: bool
    pii_types_detected: list[str]
    profile: HighWaterMarkProfile
    opa_input: dict[str, Any]


class CompliancePolicyGate:
    """Executes high-water-mark policy rules across all selected jurisdictions."""

    def __init__(
        self,
        kg: RegulatoryKnowledgeGraph,
        ledger: PrivacyConsentLedger,
        kill_switch: KillSwitchRegistry,
        dlp: GCPCloudDLPRedactor | None = None,
    ):
        self.kg = kg
        self.ledger = ledger
        self.kill_switch = kill_switch
        self.dlp = dlp or GCPCloudDLPRedactor()

    def build_opa_input_document(
        self,
        *,
        prompt: str,
        active_jurisdictions: tuple[str, ...],
        rollout_mode: str,
        kill_switch_active: bool,
        contains_personal_data: bool,
        consent_valid: bool,
        is_agent_tool_call: bool,
        agent_signature_valid: bool,
        risk_level: str,
        human_approval_valid: bool,
    ) -> dict[str, Any]:
        return {
            "prompt": prompt,
            "active_jurisdictions": list(active_jurisdictions),
            "rollout_mode": rollout_mode,
            "kill_switch_active": kill_switch_active,
            "contains_personal_data": contains_personal_data,
            "consent_valid": consent_valid,
            "is_agent_tool_call": is_agent_tool_call,
            "agent_signature_valid": agent_signature_valid,
            "risk_level": risk_level,
            "human_approval_valid": human_approval_valid,
        }

    def evaluate_request(
        self,
        *,
        prompt: str,
        subject_id: str,
        purpose: str,
        jurisdictions: list[str] | None = None,
        rollout_mode: str = "enforce",
        risk_level: str = "limited",
        requested_tool: str | None = None,
        agent_token: str | None = None,
        human_approval_token: str | None = None,
    ) -> PolicyDecision:
        profile = self.kg.resolve_high_water_mark(jurisdictions)
        sanitized_prompt, pii_types = redact_pii(prompt, dlp=self.dlp)
        has_pii = len(pii_types) > 0

        # Identify agent & check kill-switch
        agent_sig_ok = True
        agent_id = "gateway-default-agent"
        if requested_tool is not None or agent_token is not None:
            agent_sig_ok, claims, _ = verify_agent_token(agent_token or "", requested_tool=requested_tool)
            if claims.get("agent_id"):
                agent_id = str(claims["agent_id"])

        halted, halt_reason = self.kill_switch.is_halted(agent_id=agent_id)

        consent_ok = self.ledger.has_valid_consent(subject_id, purpose)
        hitl_ok, _ = verify_human_oversight_token(human_approval_token, action_summary=purpose)

        opa_input = self.build_opa_input_document(
            prompt=prompt,
            active_jurisdictions=profile.active_jurisdictions,
            rollout_mode=rollout_mode,
            kill_switch_active=halted,
            contains_personal_data=has_pii,
            consent_valid=consent_ok,
            is_agent_tool_call=bool(requested_tool),
            agent_signature_valid=agent_sig_ok,
            risk_level=risk_level,
            human_approval_valid=hitl_ok,
        )

        deny_reasons: list[str] = []
        mutations: list[str] = []

        if halted:
            deny_reasons.append(halt_reason or "kill_switch_engaged")

        lower_prompt = prompt.lower()
        for phrase in self.kg.policy_profiles.get("prohibited_use_keywords", []):
            if phrase.lower() in lower_prompt:
                deny_reasons.append(f"prohibited_ai_practice:{phrase}")

        allowed_purposes = set(self.kg.policy_profiles.get("allowed_purposes", []))
        if purpose not in allowed_purposes:
            deny_reasons.append(f"unregistered_processing_purpose:{purpose}")

        if profile.require_explicit_consent and has_pii and not consent_ok:
            deny_reasons.append("missing_explicit_purpose_consent")

        if requested_tool and not agent_sig_ok:
            deny_reasons.append("unverified_agent_identity")

        if risk_level == "high" and profile.require_human_oversight_high_risk and not hitl_ok:
            deny_reasons.append("missing_human_oversight_for_high_risk")

        if has_pii:
            mutations.append("redact_detected_pii")
        if profile.require_ai_disclosure:
            mutations.append("inject_manifest_ai_disclosure")
        if profile.require_latent_provenance:
            mutations.append("attach_signed_latent_aigc_provenance")

        # Kill-switch ALWAYS blocks even in soft-rollout `audit` mode
        if halted:
            return PolicyDecision(
                allowed=False,
                verdict="KILL_SWITCH",
                deny_reasons=deny_reasons,
                mutations_applied=mutations,
                sanitized_prompt=sanitized_prompt,
                contains_personal_data=has_pii,
                pii_types_detected=pii_types,
                profile=profile,
                opa_input=opa_input,
            )

        if deny_reasons:
            if rollout_mode == "audit":
                return PolicyDecision(
                    allowed=True,
                    verdict="AUDIT_WARN",
                    deny_reasons=deny_reasons,
                    mutations_applied=mutations,
                    sanitized_prompt=sanitized_prompt,
                    contains_personal_data=has_pii,
                    pii_types_detected=pii_types,
                    profile=profile,
                    opa_input=opa_input,
                )
            return PolicyDecision(
                allowed=False,
                verdict="DENY",
                deny_reasons=deny_reasons,
                mutations_applied=[],
                sanitized_prompt=sanitized_prompt,
                contains_personal_data=has_pii,
                pii_types_detected=pii_types,
                profile=profile,
                opa_input=opa_input,
            )

        verdict = "MUTATE" if mutations else "ALLOW"
        return PolicyDecision(
            allowed=True,
            verdict=verdict,
            deny_reasons=[],
            mutations_applied=mutations,
            sanitized_prompt=sanitized_prompt,
            contains_personal_data=has_pii,
            pii_types_detected=pii_types,
            profile=profile,
            opa_input=opa_input,
        )
