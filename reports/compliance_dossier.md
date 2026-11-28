# Auditor Compliance-by-Design Dossier (`Laws N' Lookups`)

- **Generated (UTC):** `2026-11-28T19:13:59.789751+00:00`
- **Active Jurisdictions (High-Water-Mark Union):** `CN, EU, IN, KR, SG, US`
- **Policy Bundle SHA-256:** `e78bef23f3d609ce2ee8a9a07674c3aa2a8a729463a1448afe3af8ce5582295b`
- **Merkle Flight Recorder Root:** `a15e4dd51586805d76a36e9aa6b95a33b1fa119823e45702b72d2afbddd168f3` (`4` chained records verified)
- **Resolved Statutory Bounds:** Max PII Retention = **`60 days`** | Min Audit Retention = **`365 days`** | Breach Notification SLA = **`6 hours`**

> **Informational Engineering Note:** Technical controls (`15/16`) are verified automatically against live runtime execution and `pytest` assertions (`100.0%` automated pass rate). Organisational legal representation (`CTL-HUM-02`: DPO / EU Art. 22 / KR Art. 36 / CN PIPL Art. 53) is explicitly separated as `WAIVED_SANDBOX_ATTESTATION_PENDING` so automated tooling never overstates legal entity sign-off.

## 1. Per-Jurisdiction & Standard Readiness Index (`0–100`)

| Framework / Region | Automated Technical Score | Overall Readiness Index | Automated Controls Passed | Human Attestation Items |
| :--- | :---: | :---: | :---: | :---: |
| `EU` | **100.0%** | **97.7/100** | `15/16` | `1` |
| `US` | **100.0%** | **97.7/100** | `15/16` | `1` |
| `IN` | **100.0%** | **97.7/100** | `15/16` | `1` |
| `SG` | **100.0%** | **97.7/100** | `15/16` | `1` |
| `KR` | **100.0%** | **97.7/100** | `15/16` | `1` |
| `CN` | **100.0%** | **97.7/100** | `15/16` | `1` |
| `NIST_AI_RMF` | **100.0%** | **97.7/100** | `15/16` | `1` |
| `ISO_42001` | **100.0%** | **97.7/100** | `15/16` | `1` |
| `OWASP_AGENTIC` | **100.0%** | **97.7/100** | `15/16` | `1` |

## 2. Control-to-Code Traceability & Live Verification Evidence

| Control ID | Control Title | Code Implementation | Verdict | Live Verification Evidence |
| :--- | :--- | :--- | :---: | :--- |
| `CTL-GOV-01` | Multi-Jurisdiction High-Water-Mark Policy Gate & OPA Rego Contract | `compliance/policy_gate.py` | `PASS` | Prohibited Art.5 blocked; policy_bundle_sha256=e78bef23f3d609ce... |
| `CTL-PRIV-01` | Verifiable Consent & Purpose-Limitation Enforcement Ledger | `compliance/privacy_ledger.py` | `PASS` | Unconsented PII denied (['missing_explicit_purpose_consent']); consent CNS-01ABD64780F9052D allowed. |
| `CTL-PRIV-02` | Pre-Inference & Egress PII Minimizer / DLP Redactor | `compliance/policy_gate.py` | `PASS` | Email & phone PII scrubbed prior to LLM call and persistence. |
| `CTL-PRIV-03` | Per-Subject Cryptographic Right-to-Erasure (Crypto-Shredding) | `compliance/crypto_shredder.py` | `PASS` | AES-256-GCM DEK destroyed (receipt=5438a09379b9bbdf...); Merkle log remained intact. |
| `CTL-RET-01` | Jurisdiction-Scoped TTL Retention & Verifiable Purge Scheduler | `compliance/retention.py` | `PASS` | Strictest union enforced: PII max=60d (IN/CN), Audit floor=365d (KR). |
| `CTL-LOG-01` | Policy-Versioned Merkle + SHA-256 Flight Recorder Audit Log | `compliance/merkle_audit.py` | `PASS` | 4 hash-chained events verified; Merkle root=a15e4dd51586805d...; 4 OCSF records exported. |
| `CTL-LOG-02` | Jurisdiction SLA Breach & Serious Incident Alerting Workflow | `compliance/gateway_app.py` | `PASS` | Strictest breach notification window resolved to 6h (India CERT-In) across 6 jurisdictions. |
| `CTL-TRANS-01` | Manifest User AI Disclosure & Consequential ADMT Notice Mutator | `compliance/provenance.py` | `PASS` | Manifest AI generation disclosure banner mutated onto outbound response. |
| `CTL-TRANS-02` | Signed Latent Provenance Envelope & Public Verification Endpoint | `compliance/provenance.py` | `PASS` | HMAC-SHA256 latent AIGC envelope verified (`trace_id=AIGC-3221CB84923EB446`). |
| `CTL-AGT-01` | Cryptographic Agent Identity Attribution & Tool-Boundary Scoping | `compliance/agent_identity.py` | `PASS` | Signed `agent_id` token with tool allowlist verified before execution. |
| `CTL-AGT-02` | Runtime Kill-Switch & High-Impact Human-in-the-Loop Gate | `compliance/gateway_app.py` | `PASS` | Kill-switch halted execution immediately and high-risk action verified HITL token. |
| `CTL-SEC-01` | Shift-Left SARIF Manifest Scanner & Adversarial Red-Team Gate | `scanner/manifest_scanner.py` | `PASS` | Shift-left SARIF scan passed 8/8 checks. |
| `CTL-DOC-01` | Automated System Card, EU Annex IV & OSCAL Evidence Dossier | `evidence/report_builder.py` | `PASS` | Automated System Card, EU Annex IV, CSV & NIST OSCAL v1.1.2 generated. |
| `CTL-DOC-02` | Automated FRIA / DPIA / AIIA Algorithmic Impact Assessment | `evidence/report_builder.py` | `PASS` | Automated FRIA + DPDP/GDPR DPIA + SG Agentic Impact Assessment generated. |
| `CTL-HUM-01` | Automated Decision Appeal & Grievance Redressal Endpoint | `compliance/gateway_app.py` | `PASS` | Human contestability ticket `APL-6848156306C9` logged with 6h SLA. |
| `CTL-HUM-02` | Designated DPO & In-Country Authorized Representative Attestation | `policies/system_card.yaml` | `WAIVED_SANDBOX_ATTESTATION_PENDING` | Active sandbox waiver `WVR-2026-001` (expires 2027-06-30); requires legal entity DPO/Local Rep designation before commercial launch. |
