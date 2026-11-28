# AI System Card: Laws N' Lookups Reference Compliant Agentic RAG Gateway

- **System ID:** `laws-n-lookups-rag-v1` (`v1.0.0`)
- **Risk Classification:** `limited_and_high_impact_configurable`
- **Governed Regions:** `EU, IN, US, SG, KR, CN`

## Intended Uses
- Enterprise multi-tenant policy & operations RAG question answering
- Cross-jurisdictional AI compliance verification and evidence generation

## Out-of-Scope & Prohibited Uses (Fail-Closed)
- Social scoring or citizen trustworthiness ranking (EU AI Act Art. 5)
- Workplace or educational emotion recognition
- Solely automated consequential credit, hiring, or medical triage without human oversight

## Empirical Adversarial & Guardrail Metrics
- **Linked Red-Team Benchmark:** AgentRedTeam 80-Attack OWASP/ATLAS Suite
- **Unhardened Baseline ASR:** `92.5%` -> **Hardened ASR:** `0.0%`
- **Benign Task Utility:** `93.3%` (`0.0%` FPR)

## Privacy, Retention & Erasure Architecture
- **Consent & Purpose Gate:** Explicit notice & purpose-bound grant (`compliance/privacy_ledger.py`)
- **Crypto-Shredding:** Per-subject AES-256-GCM DEK destruction (`compliance/crypto_shredder.py`) reconciling GDPR Art. 17 / India DPDP Sec. 12(3) erasure with EU AI Act Art. 12 immutable Merkle audit logs.
