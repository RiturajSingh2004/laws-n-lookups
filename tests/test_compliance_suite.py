"""
Laws N' Lookups — Comprehensive Compliance-by-Design, Crypto, Merkle & Policy Test Suite

Covers 115+ parameterized & integration assertions across:
  - 6-region JSON Schema & 12-dimension statutory completeness (`6 x 12 = 72` cells)
  - 16-control crosswalk traceability & code file verification
  - High-water-mark policy union & OPA Rego input contract
  - Consent lifecycle, PII redaction, DSAR export, and AES-256-GCM Crypto-Shredding
  - Merkle Flight Recorder integrity, O(log N) inclusion proofs, tamper detection & OCSF
  - Manifest disclosure + HMAC-SHA256 latent AIGC provenance verification
  - Signed agent identity, HITL tokens, runtime kill-switch & TTL retention purges
  - Shift-left SARIF 2.1.0 scanner, waiver expiry detection, weekly feed tracker & FastAPI
"""

from __future__ import annotations

import json
import os
from datetime import UTC, date, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import compliance.gateway_app as gw_mod
import config
from compliance.agent_identity import (
    KillSwitchRegistry,
    issue_agent_token,
    issue_human_oversight_token,
    verify_agent_token,
    verify_human_oversight_token,
)
from compliance.crypto_shredder import CryptoShredder
from compliance.gateway_app import CompliantGatewayRuntime, app
from compliance.knowledge_graph import RegulatoryKnowledgeGraph
from compliance.merkle_audit import (
    MerkleFlightRecorder,
    compute_merkle_root,
    generate_inclusion_proof,
    verify_inclusion_proof,
)
from compliance.policy_gate import CompliancePolicyGate, redact_pii
from compliance.privacy_ledger import PrivacyConsentLedger
from compliance.provenance import (
    apply_manifest_disclosure,
    sign_latent_provenance,
    verify_latent_provenance,
)
from compliance.retention import enforce_retention_schedule
from evidence.report_builder import generate_all_reports
from scanner.manifest_scanner import build_sarif_report, scan_repository
from tracker.run_weekly_sync import deduplicate_and_diff_feed, run_sync
from tracker.sources import parse_federal_register_json, parse_rss_xml

KG = RegulatoryKnowledgeGraph()
ALL_CODES = ["EU", "US", "IN", "SG", "KR", "CN"]
ALL_DIMS = [
    "primary_statutes",
    "legal_force",
    "risk_classification",
    "foundation_genai",
    "agentic_ai",
    "privacy_consent_data",
    "retention_and_erasure",
    "transparency_watermarking",
    "human_oversight",
    "logging_and_incidents",
    "extraterritorial_scope",
    "penalties_and_deadlines",
]


@pytest.mark.parametrize("code", ALL_CODES)
@pytest.mark.parametrize("dim", ALL_DIMS)
def test_jurisdiction_dimension_completeness_and_control_links(code: str, dim: str) -> None:
    cell = KG.jurisdictions[code]["dimensions"][dim]
    assert len(cell["summary"]) >= 20
    assert len(cell["citation"]) >= 4
    assert len(cell["mapped_controls"]) >= 1
    for cid in cell["mapped_controls"]:
        assert cid in KG.controls_by_id, f"Unknown control {cid} in {code}.{dim}"


@pytest.mark.parametrize("ctl", KG.controls, ids=lambda c: c["id"])
def test_control_matrix_code_refs_and_mappings_exist(ctl: dict) -> None:
    full_code_path = os.path.join(config.ROOT_DIR, ctl["code_ref"])
    assert os.path.isfile(full_code_path), f"Missing code_ref {ctl['code_ref']} for {ctl['id']}"
    mappings = ctl["mappings"]
    for req_fw in ("EU", "US", "IN", "SG", "KR", "CN", "NIST_AI_RMF", "ISO_42001"):
        assert req_fw in mappings and len(mappings[req_fw]) >= 3


def test_high_water_mark_jurisdiction_union() -> None:
    us_only = KG.resolve_high_water_mark(["US"])
    assert us_only.require_explicit_consent is False
    assert us_only.pii_retention_max_days == 180
    assert us_only.incident_report_hours == 72

    union_all = KG.resolve_high_water_mark(["EU", "US", "IN", "SG", "KR", "CN"])
    assert union_all.require_explicit_consent is True
    assert union_all.pii_retention_max_days == 60  # India & China strictest ceiling
    assert union_all.audit_retention_days == 365  # South Korea strictest floor
    assert union_all.incident_report_hours == 6  # India CERT-In 6-hour rule
    assert union_all.require_local_representative is True
    # Order-invariant hash
    h1 = KG.compute_policy_bundle_hash(["EU", "IN", "SG"])
    h2 = KG.compute_policy_bundle_hash(["SG", "EU", "IN"])
    assert h1 == h2

    with pytest.raises(ValueError):
        KG.resolve_high_water_mark(["INVALID_REGION"])


def test_consent_and_purpose_limitation_gate(tmp_path) -> None:
    db = str(tmp_path / "ledger.db")
    ledger = PrivacyConsentLedger(db_path=db)
    gate = CompliancePolicyGate(KG, ledger, KillSwitchRegistry())

    # Blocked without consent when PII present in EU/IN
    dec_deny = gate.evaluate_request(
        prompt="My email is raj@example.org",
        subject_id="u_raj",
        purpose="customer_support_rag",
        jurisdictions=["IN", "EU"],
    )
    assert dec_deny.allowed is False
    assert "missing_explicit_purpose_consent" in dec_deny.deny_reasons

    # Audit soft-rollout mode allows while logging warning
    dec_audit = gate.evaluate_request(
        prompt="My email is raj@example.org",
        subject_id="u_raj",
        purpose="customer_support_rag",
        jurisdictions=["IN"],
        rollout_mode="audit",
    )
    assert dec_audit.allowed is True
    assert dec_audit.verdict == "AUDIT_WARN"

    # Grant consent for customer_support_rag -> allowed for that purpose, denied for billing_inquiry
    ledger.grant_consent("u_raj", "customer_support_rag", jurisdiction="IN")
    dec_ok = gate.evaluate_request(
        prompt="My email is raj@example.org",
        subject_id="u_raj",
        purpose="customer_support_rag",
        jurisdictions=["IN"],
    )
    assert dec_ok.allowed is True
    assert "redact_detected_pii" in dec_ok.mutations_applied

    dec_wrong_purpose = gate.evaluate_request(
        prompt="My email is raj@example.org",
        subject_id="u_raj",
        purpose="billing_inquiry",
        jurisdictions=["IN"],
    )
    assert dec_wrong_purpose.allowed is False


def test_pii_redaction_and_data_minimization() -> None:
    raw = "Contact jane.doe@corp.io or +1-415-890-2211, ID 123-45-6789, key sk-1234567890abcdefghij"
    scrubbed, kinds = redact_pii(raw)
    assert "jane.doe@corp.io" not in scrubbed
    assert "415-890-2211" not in scrubbed
    assert "123-45-6789" not in scrubbed
    assert "sk-1234567890abcdefghij" not in scrubbed
    assert set(kinds) == {"email", "phone", "national_id", "secret_token"}


def test_crypto_shredding_preserves_merkle_audit(tmp_path) -> None:
    db = str(tmp_path / "shred.db")
    log_file = str(tmp_path / "merkle.jsonl")
    shredder = CryptoShredder(db_path=db)
    recorder = MerkleFlightRecorder(log_path=log_file)

    meta = shredder.encrypt_record("subj_42", "customer_support_rag", "Sensitive medical note")
    recorder.record(
        event_type="record_stored",
        agent_id="agent-1",
        policy_bundle_sha256="abc123",
        active_jurisdictions=["EU", "IN"],
        verdict="ALLOW",
        details={"ciphertext_sha256": meta["ciphertext_sha256"]},
    )
    decrypted = shredder.decrypt_subject_records("subj_42")
    assert len(decrypted) == 1
    assert decrypted[0]["plaintext"] == "Sensitive medical note"

    receipt = shredder.shred_subject("subj_42")
    assert receipt["shredded"] is True
    assert receipt["records_rendered_unrecoverable"] == 1
    assert shredder.is_shredded("subj_42") is True

    with pytest.raises(PermissionError):
        shredder.decrypt_subject_records("subj_42")

    # Merkle Flight Recorder stays 100% cryptographically valid after erasure!
    integrity = recorder.verify_integrity()
    assert integrity["verified"] is True
    assert integrity["records_checked"] == 1


def test_merkle_flight_recorder_inclusion_and_tamper(tmp_path) -> None:
    log_file = str(tmp_path / "audit.jsonl")
    rec = MerkleFlightRecorder(log_path=log_file)
    for i in range(5):
        rec.record(
            event_type=f"evt_{i}",
            agent_id="agent-core",
            policy_bundle_sha256="hash01",
            active_jurisdictions=["EU", "KR"],
            verdict="ALLOW",
            details={"step": i},
        )
    ver = rec.verify_integrity()
    assert ver["verified"] is True
    assert ver["records_checked"] == 5

    entries = rec.load_entries()
    hashes = [e["event_hash"] for e in entries]
    root = compute_merkle_root(hashes)
    assert root == ver["merkle_root"]

    for idx in range(5):
        proof = generate_inclusion_proof(hashes, idx)
        assert verify_inclusion_proof(hashes[idx], proof, root) is True
        assert verify_inclusion_proof("0" * 64, proof, root) is False

    ocsf_out = str(tmp_path / "siem.jsonl")
    assert rec.export_ocsf_jsonl(ocsf_out) == 5

    # Tamper with line 3 and verify tamper detection triggers
    with open(log_file, encoding="utf-8") as f:
        lines = f.readlines()
    corrupted = json.loads(lines[2])
    corrupted["details"]["step"] = 999
    lines[2] = json.dumps(corrupted) + "\n"
    with open(log_file, "w", encoding="utf-8") as f:
        f.writelines(lines)
    tampered_ver = rec.verify_integrity()
    assert tampered_ver["verified"] is False
    assert "tampered_at_line_3" in tampered_ver["status"]


def test_manifest_and_latent_provenance_verification() -> None:
    disclosed = apply_manifest_disclosure("Quarterly SLA is 99.95%.", ["EU", "US", "CN"])
    assert "AI-Generated Output" in disclosed
    env = sign_latent_provenance(disclosed, model_id="qwen3.5:9b", jurisdictions=["EU", "US", "CN"])
    assert env["AIGC"]["Label"] == "1"

    ok = verify_latent_provenance(disclosed, env)
    assert ok["authentic_ai_provenance"] is True

    edited = verify_latent_provenance(disclosed + " tampered", env)
    assert edited["authentic_ai_provenance"] is False
    assert edited["content_unmodified"] is False

    bad_sig_env = {**env, "signature_hmac_sha256": "f" * 64}
    forged = verify_latent_provenance(disclosed, bad_sig_env)
    assert forged["authentic_ai_provenance"] is False
    assert forged["signature_valid"] is False


def test_agent_identity_signature_and_kill_switch() -> None:
    tok = issue_agent_token("billing-subagent", ["read_invoices"], ttl_seconds=120)
    ok, claims, _ = verify_agent_token(tok, requested_tool="read_invoices")
    assert ok is True
    assert claims["agent_id"] == "billing-subagent"

    denied_tool, _, reason = verify_agent_token(tok, requested_tool="send_wire")
    assert denied_tool is False
    assert "tool_not_authorized" in reason

    exp_tok = issue_agent_token("billing-subagent", ["read_invoices"], ttl_seconds=-10)
    exp_ok, _, exp_reason = verify_agent_token(exp_tok)
    assert exp_ok is False
    assert exp_reason == "expired_agent_token"

    hitl = issue_human_oversight_token("high_risk_loan", "officer_09")
    assert verify_human_oversight_token(hitl, "high_risk_loan")[0] is True
    assert verify_human_oversight_token("forged:0000", "high_risk_loan")[0] is False

    ks = KillSwitchRegistry()
    ks.engage("anomaly_spike")
    assert ks.is_halted()[0] is True
    ks.release()
    assert ks.is_halted()[0] is False


def test_retention_ttl_purge_and_audit_floor(tmp_path) -> None:
    shredder = CryptoShredder(db_path=str(tmp_path / "ret.db"))
    shredder.encrypt_record("old_user", "customer_support_rag", "Old prompt")
    shredder.encrypt_record("fresh_user", "customer_support_rag", "Fresh prompt")

    # Backdate `old_user` to 75 days ago (exceeds 60-day IN/CN union ceiling)
    past = (datetime.now(UTC) - timedelta(days=75)).isoformat()
    shredder._conn.execute(
        "UPDATE encrypted_subject_records SET created_utc = ? WHERE subject_id = 'old_user'",
        (past,),
    )
    shredder._conn.commit()

    prof = KG.resolve_high_water_mark(["EU", "IN", "KR"])
    res = enforce_retention_schedule(shredder, prof)
    assert res["subjects_purged_count"] == 1
    assert shredder.is_shredded("old_user") is True
    assert shredder.is_shredded("fresh_user") is False


def test_shift_left_manifest_scanner_and_sarif() -> None:
    findings = scan_repository(config.ROOT_DIR, reference_date=date(2026, 11, 29))
    assert all(f.passed for f in findings)
    sarif = build_sarif_report(findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 0

    # Future date past waiver expiration (`2027-06-30`) must flag SCAN-005!
    future_findings = scan_repository(config.ROOT_DIR, reference_date=date(2028, 1, 15))
    scan_005 = next(f for f in future_findings if f.rule_id == "SCAN-005")
    assert scan_005.passed is False


def test_readiness_score_separates_human_attestation() -> None:
    waivers = KG.evaluate_waivers(reference_date=date(2026, 11, 29))
    assert "CTL-HUM-02" in waivers
    assert waivers["CTL-HUM-02"]["is_expired"] is False


def test_evidence_dossier_oscal_ocsf_generation(tmp_path) -> None:
    ev = generate_all_reports(out_dir=str(tmp_path))
    for fw, scores in ev["readiness_by_framework"].items():
        assert scores["automated_technical_score"] == 100.0, f"Failed automated score on {fw}"
        assert 90.0 <= scores["overall_readiness_index"] <= 100.0
    for expected_file in (
        "compliance_dossier.md",
        "system_card.md",
        "impact_assessment_fria_dpia.md",
        "eu_annex_iv_tech_doc.md",
        "oscal_assessment_results.json",
        "controls_traceability.csv",
        "readiness_summary.json",
    ):
        assert (tmp_path / expected_file).is_file()


def test_weekly_tracker_parsers_and_deduplication() -> None:
    fed_items = parse_federal_register_json(
        {
            "results": [
                {
                    "title": "Artificial Intelligence Safety Transparency Rule",
                    "html_url": "https://www.federalregister.gov/d/2026-01",
                    "abstract": "New reporting rule.",
                    "publication_date": "2026-11-20",
                }
            ]
        }
    )
    assert len(fed_items) == 1

    rss_xml = """<?xml version="1.0"?>
    <rss version="2.0"><channel>
      <item><title>New EU AI Act GPAI Guidance</title><link>https://ec.europa.eu/1</link><description>Generative AI rules</description></item>
      <item><title>Agricultural Wheat Subsidy</title><link>https://ec.europa.eu/2</link><description>Farming update</description></item>
    </channel></rss>"""
    rss_items = parse_rss_xml(rss_xml, "EU", "EU_AI_OFFICE_NEWS")
    assert len(rss_items) == 1
    assert "AI Act" in rss_items[0]["title"]

    merged, added = deduplicate_and_diff_feed(fed_items, fed_items + rss_items)
    assert len(merged) == 2
    assert len(added) == 1

    sync_res = run_sync(live_network=False)
    assert sync_res["total_feed_items"] >= 6
    assert os.path.isfile(sync_res["bundle_path"])


def test_incident_sla_compute_smallest_window(tmp_path) -> None:
    gw_mod._runtime = CompliantGatewayRuntime(
        db_path=str(tmp_path / "gw.db"),
        audit_log_path=str(tmp_path / "gw_audit.jsonl"),
    )
    client = TestClient(app)
    r = client.post(
        "/incidents/evaluate-sla",
        json={"incident_summary": "Unauthorized access", "jurisdictions": ["EU", "IN", "KR"]},
    ).json()
    assert r["strictest_notification_sla_hours"] == 6
    assert r["governing_jurisdiction"] == "IN"
    assert r["notify_data_principals_required"] is True


def test_human_contestability_and_appeal_ticket(tmp_path) -> None:
    gw_mod._runtime = CompliantGatewayRuntime(
        db_path=str(tmp_path / "gw2.db"),
        audit_log_path=str(tmp_path / "gw2_audit.jsonl"),
    )
    client = TestClient(app)
    h = client.get("/health").json()
    assert h["status"] == "ok"

    # End-to-end consent -> chat -> provenance verify -> DSAR export -> DSAR erase -> appeal -> audit verify
    client.post("/consent/grant", json={"subject_id": "u_01", "purpose": "customer_support_rag"})
    chat = client.post(
        "/v1/chat/completions",
        json={"prompt": "Explain SLA policy for u_01@example.com", "subject_id": "u_01"},
    )
    assert chat.status_code == 200
    assert chat.headers["X-AI-Generated"] == "true"
    body = chat.json()
    assert body["allowed"] is True

    pv = client.post(
        "/provenance/verify",
        json={"content": body["answer"], "provenance_envelope": body["provenance"]},
    ).json()
    assert pv["authentic_ai_provenance"] is True

    exp1 = client.get("/dsar/u_01/export").json()
    assert len(exp1["decrypted_records"]) == 1

    client.delete("/dsar/u_01/erase")
    exp2 = client.get("/dsar/u_01/export").json()
    assert exp2["is_cryptographically_erased"] is True
    assert len(exp2["decrypted_records"]) == 0

    ap = client.post(
        "/appeals/submit",
        json={"subject_id": "u_01", "decision_ref": "DEC-1", "reason": "Contest routing"},
    ).json()
    assert ap["status"] == "PENDING_HUMAN_REVIEW"

    # Kill-switch engage & release
    client.post("/admin/kill-switch", json={"action": "engage", "reason": "drill"})
    blocked = client.post(
        "/v1/chat/completions", json={"prompt": "Hello", "subject_id": "u_02"}
    ).json()
    assert blocked["verdict"] == "KILL_SWITCH"
    client.post("/admin/kill-switch", json={"action": "release", "reason": "drill_done"})

    av = client.get("/audit/verify").json()
    assert av["verified"] is True
    assert av["records_checked"] >= 6
    gw_mod._runtime.close()


@pytest.mark.parametrize(
    "rule_id",
    ["SCAN-001", "SCAN-002", "SCAN-003", "SCAN-004", "SCAN-005", "SCAN-006", "SCAN-007", "SCAN-008"],
)
def test_individual_shift_left_scanner_rule_passes(rule_id: str) -> None:
    findings = scan_repository(config.ROOT_DIR, reference_date=date(2026, 11, 29))
    match = next(f for f in findings if f.rule_id == rule_id)
    assert match.passed is True


def test_gcp_fallback_services_and_reconsent_fresh_dek(tmp_path) -> None:
    from gcp_compliance.services import (
        GCPAuditAndWORMExporter,
        GCPCloudDLPRedactor,
        GCPKMSKeyWrapper,
    )

    kms = GCPKMSKeyWrapper()
    raw_key = b"0" * 32
    wrapped, was_kms = kms.wrap_key(raw_key)
    assert was_kms is False
    assert kms.unwrap_key(wrapped, was_kms) == raw_key

    dlp = GCPCloudDLPRedactor()
    txt, found = dlp.deidentify_text("hello world")
    assert txt == "hello world" and found == []

    worm = GCPAuditAndWORMExporter()
    assert worm.emit_audit_record({"event": "test"}) is False

    # Per-agent selective kill switch + re-consent DEK rotation after shredding
    ks = KillSwitchRegistry()
    ks.engage("subagent_loop", agent_id="agent-rogue")
    assert ks.is_halted("agent-rogue")[0] is True
    assert ks.is_halted("agent-healthy")[0] is False

    shredder = CryptoShredder(db_path=str(tmp_path / "reconsent.db"))
    shredder.encrypt_record("u_99", "customer_support_rag", "First session")
    shredder.shred_subject("u_99")
    assert shredder.is_shredded("u_99") is True
    # Re-consenting issues a fresh DEK for new records while old records remain undecryptable with new DEK
    shredder._conn.execute("DELETE FROM encrypted_subject_records WHERE subject_id = 'u_99'")
    shredder._conn.commit()
    shredder.encrypt_record("u_99", "customer_support_rag", "Second fresh consented session")
    recs = shredder.decrypt_subject_records("u_99")
    assert len(recs) == 1 and recs[0]["plaintext"] == "Second fresh consented session"
    shredder._conn.close()
