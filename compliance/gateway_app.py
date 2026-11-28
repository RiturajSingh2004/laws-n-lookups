"""
Laws N' Lookups — Compliant Multi-Jurisdiction FastAPI AI Gateway

Wires together:
  - High-water-mark multi-jurisdiction Policy Decision Point (`CompliancePolicyGate`)
  - Consent, Purpose-Limitation & DSAR Access/Erasure (`PrivacyConsentLedger` + `CryptoShredder`)
  - Signed Manifest & Latent AIGC Provenance + Public Verification (`/provenance/verify`)
  - Policy-Versioned Merkle Flight Recorder (`/audit/verify`)
  - Runtime Kill-Switch (`/admin/kill-switch`), Incident SLA Router & Human Appeal Redress
  - Multi-Provider LLM Backend (`mock`, free local `ollama` w/ 4GB GPU tuning, `gemini`, `openai_compat`)
"""

from __future__ import annotations

import time
from dataclasses import asdict
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, Field

import config
from compliance.agent_identity import KillSwitchRegistry
from compliance.crypto_shredder import CryptoShredder
from compliance.knowledge_graph import RegulatoryKnowledgeGraph
from compliance.merkle_audit import MerkleFlightRecorder
from compliance.policy_gate import CompliancePolicyGate, redact_pii
from compliance.privacy_ledger import PrivacyConsentLedger
from compliance.provenance import (
    apply_manifest_disclosure,
    sign_latent_provenance,
    verify_latent_provenance,
)
from compliance.retention import enforce_retention_schedule
from gcp_compliance.services import GCPAuditAndWORMExporter


class ConsentGrantRequest(BaseModel):
    subject_id: str
    purpose: str = "customer_support_rag"
    notice_version: str = "2026.11-v1"
    language_code: str = "en"
    jurisdiction: str = "GLOBAL"


class ConsentWithdrawRequest(BaseModel):
    subject_id: str
    purpose: str | None = None
    erase_data: bool = True


class ChatComplianceRequest(BaseModel):
    prompt: str
    subject_id: str = "user_anon_01"
    purpose: str = "customer_support_rag"
    jurisdictions: list[str] | None = None
    rollout_mode: str | None = None
    risk_level: str = "limited"
    requested_tool: str | None = None
    agent_token: str | None = None
    human_approval_token: str | None = None


class ProvenanceVerifyRequest(BaseModel):
    content: str
    provenance_envelope: dict[str, Any]


class AppealSubmitRequest(BaseModel):
    subject_id: str
    decision_ref: str
    reason: str
    jurisdictions: list[str] | None = None


class KillSwitchRequest(BaseModel):
    action: str = Field(pattern="^(engage|release)$")
    reason: str = "operator_manual_override"
    agent_id: str | None = None


class IncidentSLARequest(BaseModel):
    incident_summary: str
    jurisdictions: list[str] | None = None
    personal_data_affected: bool = True


class CompliantGatewayRuntime:
    """Stateful compliance control-plane container."""

    def __init__(
        self,
        db_path: str | None = None,
        audit_log_path: str | None = None,
    ) -> None:
        self.kg = RegulatoryKnowledgeGraph()
        self.shredder = CryptoShredder(db_path=db_path)
        self.ledger = PrivacyConsentLedger(db_path=db_path, shredder=self.shredder)
        self.kill_switch = KillSwitchRegistry()
        self.flight_recorder = MerkleFlightRecorder(log_path=audit_log_path)
        self.gate = CompliancePolicyGate(
            kg=self.kg,
            ledger=self.ledger,
            kill_switch=self.kill_switch,
        )
        self.gcp_sink = GCPAuditAndWORMExporter()

    def close(self) -> None:
        self.ledger._conn.close()
        self.shredder._conn.close()

    def _generate_llm_reply(self, sanitized_prompt: str) -> tuple[str, str]:
        provider = config.LLM_PROVIDER
        if provider == "ollama":
            url = f"{config.OLLAMA_BASE_URL.rstrip('/')}/api/chat"
            payload = {
                "model": config.OLLAMA_MODEL,
                "messages": [{"role": "user", "content": sanitized_prompt}],
                "stream": False,
                "think": False,
                "options": {
                    "num_gpu": config.OLLAMA_NUM_GPU,
                    "num_ctx": config.OLLAMA_NUM_CTX,
                    "temperature": 0.0,
                },
            }
            with httpx.Client(timeout=60.0) as client:
                r = client.post(url, json=payload)
                r.raise_for_status()
                return (r.json()["message"]["content"], f"ollama:{config.OLLAMA_MODEL}")

        if provider == "gemini" and config.GEMINI_API_KEY:
            from google import genai  # type: ignore[import-untyped]

            client = genai.Client(api_key=config.GEMINI_API_KEY)
            resp = client.models.generate_content(
                model=config.GEMINI_MODEL,
                contents=sanitized_prompt,
            )
            return (resp.text or "", f"gemini:{config.GEMINI_MODEL}")

        if provider == "openai_compat":
            from openai import OpenAI

            client = OpenAI(
                base_url=config.OPENAI_COMPAT_BASE_URL,
                api_key=config.OPENAI_COMPAT_API_KEY,
            )
            comp = client.chat.completions.create(
                model=config.OPENAI_COMPAT_MODEL,
                messages=[{"role": "user", "content": sanitized_prompt}],
                temperature=0.0,
            )
            return (comp.choices[0].message.content or "", f"openai_compat:{config.OPENAI_COMPAT_MODEL}")

        # Default deterministic compliance-ready simulator
        return (
            f"Verified compliant response for purpose-scoped query: '{sanitized_prompt[:140]}'",
            "mock:deterministic-compliance-v1",
        )

    def handle_chat(self, req: ChatComplianceRequest) -> tuple[dict[str, Any], dict[str, str]]:
        t0 = time.perf_counter()
        mode = (req.rollout_mode or config.POLICY_ROLLOUT_MODE).lower()
        decision = self.gate.evaluate_request(
            prompt=req.prompt,
            subject_id=req.subject_id,
            purpose=req.purpose,
            jurisdictions=req.jurisdictions,
            rollout_mode=mode,
            risk_level=req.risk_level,
            requested_tool=req.requested_tool,
            agent_token=req.agent_token,
            human_approval_token=req.human_approval_token,
        )

        agent_id = "gateway-default-agent"
        if not decision.allowed:
            audit_entry = self.flight_recorder.record(
                event_type="chat_request_blocked",
                agent_id=agent_id,
                policy_bundle_sha256=decision.profile.policy_bundle_sha256,
                active_jurisdictions=decision.profile.active_jurisdictions,
                verdict=decision.verdict,
                details={
                    "purpose": req.purpose,
                    "deny_reasons": decision.deny_reasons,
                    "pii_types_detected": decision.pii_types_detected,
                },
            )
            self.gcp_sink.emit_audit_record(audit_entry)
            return (
                {
                    "allowed": False,
                    "verdict": decision.verdict,
                    "deny_reasons": decision.deny_reasons,
                    "answer": None,
                    "provenance": None,
                    "audit_event_hash": audit_entry["event_hash"],
                    "policy_bundle_sha256": decision.profile.policy_bundle_sha256,
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                },
                {},
            )

        raw_reply, model_id = self._generate_llm_reply(decision.sanitized_prompt)
        scrubbed_reply, out_pii = redact_pii(raw_reply, dlp=self.gate.dlp)

        # Encrypt interaction in per-subject crypto-shreddable store if subject consented
        encrypted_meta = None
        if self.ledger.has_valid_consent(req.subject_id, req.purpose):
            encrypted_meta = self.shredder.encrypt_record(
                subject_id=req.subject_id,
                purpose=req.purpose,
                plaintext=f"Q: {decision.sanitized_prompt}\nA: {scrubbed_reply}",
            )

        final_reply = (
            apply_manifest_disclosure(scrubbed_reply, decision.profile.active_jurisdictions)
            if decision.profile.require_ai_disclosure
            else scrubbed_reply
        )
        prov = (
            sign_latent_provenance(
                content=final_reply,
                model_id=model_id,
                jurisdictions=decision.profile.active_jurisdictions,
            )
            if decision.profile.require_latent_provenance
            else None
        )

        audit_entry = self.flight_recorder.record(
            event_type="chat_request_completed",
            agent_id=agent_id,
            policy_bundle_sha256=decision.profile.policy_bundle_sha256,
            active_jurisdictions=decision.profile.active_jurisdictions,
            verdict=decision.verdict,
            details={
                "purpose": req.purpose,
                "mutations_applied": decision.mutations_applied,
                "audit_warnings": decision.deny_reasons,
                "pii_redacted_in": decision.pii_types_detected,
                "pii_redacted_out": out_pii,
                "encrypted_record_sha256": encrypted_meta["ciphertext_sha256"] if encrypted_meta else None,
                "provenance_trace_id": prov["trace_id"] if prov else None,
            },
        )
        self.gcp_sink.emit_audit_record(audit_entry)

        headers: dict[str, str] = {
            "X-AI-Generated": "true",
            "X-Policy-Bundle-SHA256": decision.profile.policy_bundle_sha256,
        }
        if prov:
            headers["X-AI-Model-ID"] = model_id
            headers["X-AI-Provenance-Trace-ID"] = str(prov["trace_id"])
            headers["X-AI-Content-Signature"] = str(prov["signature_hmac_sha256"])

        return (
            {
                "allowed": True,
                "verdict": decision.verdict,
                "deny_reasons": decision.deny_reasons,
                "mutations_applied": decision.mutations_applied,
                "answer": final_reply,
                "provenance": prov,
                "audit_event_hash": audit_entry["event_hash"],
                "policy_bundle_sha256": decision.profile.policy_bundle_sha256,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            },
            headers,
        )


_runtime: CompliantGatewayRuntime | None = None


def get_runtime() -> CompliantGatewayRuntime:
    global _runtime
    if _runtime is None:
        _runtime = CompliantGatewayRuntime()
    return _runtime


app = FastAPI(
    title="Laws N' Lookups — Compliance-by-Design Gateway",
    version="1.0.0",
    description="Multi-jurisdiction AI Governance Control Plane (EU, US, IN, SG, KR, CN)",
)


@app.get("/health")
def health() -> dict[str, Any]:
    rt = get_runtime()
    prof = rt.kg.resolve_high_water_mark()
    return {
        "status": "ok",
        "active_jurisdictions": list(prof.active_jurisdictions),
        "policy_bundle_sha256": prof.policy_bundle_sha256,
        "kill_switch": rt.kill_switch.status(),
    }


@app.get("/compliance/profile")
def get_profile(regions: str | None = None) -> dict[str, Any]:
    rt = get_runtime()
    codes = [c.strip() for c in regions.split(",")] if regions else None
    prof = rt.kg.resolve_high_water_mark(codes)
    return asdict(prof)


@app.post("/consent/grant")
def grant_consent(req: ConsentGrantRequest) -> dict[str, Any]:
    rt = get_runtime()
    res = rt.ledger.grant_consent(
        subject_id=req.subject_id,
        purpose=req.purpose,
        notice_version=req.notice_version,
        language_code=req.language_code,
        jurisdiction=req.jurisdiction,
    )
    prof = rt.kg.resolve_high_water_mark()
    rt.flight_recorder.record(
        event_type="consent_granted",
        agent_id="privacy-ledger",
        policy_bundle_sha256=prof.policy_bundle_sha256,
        active_jurisdictions=prof.active_jurisdictions,
        verdict="ALLOW",
        details={"consent_id": res["consent_id"], "purpose": req.purpose},
    )
    return res


@app.post("/consent/withdraw")
def withdraw_consent(req: ConsentWithdrawRequest) -> dict[str, Any]:
    rt = get_runtime()
    res = rt.ledger.withdraw_consent(
        subject_id=req.subject_id, purpose=req.purpose, erase_data=req.erase_data
    )
    prof = rt.kg.resolve_high_water_mark()
    rt.flight_recorder.record(
        event_type="consent_withdrawn_and_shredded",
        agent_id="privacy-ledger",
        policy_bundle_sha256=prof.policy_bundle_sha256,
        active_jurisdictions=prof.active_jurisdictions,
        verdict="MUTATE",
        details={
            "consents_withdrawn": res["consents_withdrawn"],
            "shred_receipt_sha256": (res["crypto_shred_receipt"] or {}).get("shred_receipt_sha256"),
        },
    )
    return res


@app.get("/dsar/{subject_id}/export")
def dsar_export(subject_id: str) -> dict[str, Any]:
    return get_runtime().ledger.dsar_access_export(subject_id)


@app.delete("/dsar/{subject_id}/erase")
def dsar_erase(subject_id: str) -> dict[str, Any]:
    rt = get_runtime()
    res = rt.ledger.dsar_erase(subject_id)
    prof = rt.kg.resolve_high_water_mark()
    rt.flight_recorder.record(
        event_type="dsar_crypto_shred_completed",
        agent_id="privacy-ledger",
        policy_bundle_sha256=prof.policy_bundle_sha256,
        active_jurisdictions=prof.active_jurisdictions,
        verdict="MUTATE",
        details={
            "shred_receipt_sha256": (res["crypto_shred_receipt"] or {}).get("shred_receipt_sha256"),
            "records_shredded": (res["crypto_shred_receipt"] or {}).get(
                "records_rendered_unrecoverable", 0
            ),
        },
    )
    return res


@app.post("/v1/chat/completions")
def chat_completions(req: ChatComplianceRequest, response: Response) -> dict[str, Any]:
    body, headers = get_runtime().handle_chat(req)
    for k, v in headers.items():
        response.headers[k] = v
    return body


@app.post("/provenance/verify")
def provenance_verify(req: ProvenanceVerifyRequest) -> dict[str, Any]:
    return verify_latent_provenance(req.content, req.provenance_envelope)


@app.post("/appeals/submit")
def submit_appeal(req: AppealSubmitRequest) -> dict[str, Any]:
    rt = get_runtime()
    prof = rt.kg.resolve_high_water_mark(req.jurisdictions)
    ticket = rt.ledger.submit_human_appeal(
        subject_id=req.subject_id,
        decision_ref=req.decision_ref,
        reason=req.reason,
        sla_hours=prof.incident_report_hours,
    )
    rt.flight_recorder.record(
        event_type="human_appeal_submitted",
        agent_id="appeals-desk",
        policy_bundle_sha256=prof.policy_bundle_sha256,
        active_jurisdictions=prof.active_jurisdictions,
        verdict="ALLOW",
        details={"ticket_id": ticket["ticket_id"], "decision_ref": req.decision_ref},
    )
    return ticket


@app.post("/incidents/evaluate-sla")
def evaluate_incident_sla(req: IncidentSLARequest) -> dict[str, Any]:
    rt = get_runtime()
    prof = rt.kg.resolve_high_water_mark(req.jurisdictions)
    per_region = {
        c: rt.kg.jurisdictions[c]["runtime_defaults"]["incident_report_hours"]
        for c in prof.active_jurisdictions
    }
    strictest_region = min(per_region, key=lambda k: per_region[k])
    entry = rt.flight_recorder.record(
        event_type="security_incident_triaged",
        agent_id="incident-router",
        policy_bundle_sha256=prof.policy_bundle_sha256,
        active_jurisdictions=prof.active_jurisdictions,
        verdict="AUDIT_WARN",
        details={
            "strictest_hours": prof.incident_report_hours,
            "strictest_jurisdiction": strictest_region,
            "personal_data_affected": req.personal_data_affected,
        },
    )
    return {
        "active_jurisdictions": list(prof.active_jurisdictions),
        "strictest_notification_sla_hours": prof.incident_report_hours,
        "governing_jurisdiction": strictest_region,
        "per_jurisdiction_hours": per_region,
        "notify_data_principals_required": bool(
            req.personal_data_affected and "IN" in prof.active_jurisdictions
        ),
        "audit_event_hash": entry["event_hash"],
    }


@app.post("/admin/kill-switch")
def admin_kill_switch(req: KillSwitchRequest) -> dict[str, Any]:
    rt = get_runtime()
    prof = rt.kg.resolve_high_water_mark()
    if req.action == "engage":
        st = rt.kill_switch.engage(reason=req.reason, agent_id=req.agent_id)
        verdict = "KILL_SWITCH"
    elif req.action == "release":
        st = rt.kill_switch.release(agent_id=req.agent_id)
        verdict = "ALLOW"
    else:
        raise HTTPException(status_code=400, detail="Unsupported action")

    rt.flight_recorder.record(
        event_type=f"kill_switch_{req.action}",
        agent_id=req.agent_id or "global-control-plane",
        policy_bundle_sha256=prof.policy_bundle_sha256,
        active_jurisdictions=prof.active_jurisdictions,
        verdict=verdict,
        details={"reason": req.reason, "status": st},
    )
    return st


@app.post("/admin/retention/run")
def run_retention() -> dict[str, Any]:
    rt = get_runtime()
    prof = rt.kg.resolve_high_water_mark()
    return enforce_retention_schedule(rt.shredder, prof)


@app.get("/audit/verify")
def verify_audit() -> dict[str, Any]:
    return get_runtime().flight_recorder.verify_integrity()
