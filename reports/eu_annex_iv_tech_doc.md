# EU AI Act Annex IV — Technical Documentation Summary

1. **General Description (Annex IV §1):** `Laws N' Lookups Reference Compliant Agentic RAG Gateway` (`laws-n-lookups-rag-v1`), a multi-tenant policy-enforcing AI gateway supporting deterministic local, Ollama (`qwen3.5:9b`), and cloud foundation model backends.
2. **Design & Control Architecture (Annex IV §2):** Decoupled Policy Decision Point (`compliance/policy_gate.py` + `policies/rego/ai_compliance.rego`), per-subject AES-256-GCM crypto-shredding (`compliance/crypto_shredder.py`), signed AIGC provenance (`compliance/provenance.py`), and Merkle Flight Recorder (`compliance/merkle_audit.py`).
3. **Monitoring, Functioning & Human Oversight (Annex IV §3–4):** Runtime kill-switch (`POST /admin/kill-switch`), high-risk human approval tokens, and `/appeals/submit` contestability workflow.
4. **Risk Management System (Art. 9 / Annex IV §5):** Continuous shift-left SARIF scanning (`scanner/manifest_scanner.py`) + automated OSCAL/OCSF evidence verification (`8/8` static checks passed; `15/15` automated runtime controls verified).
5. **Post-Market Monitoring & Log Retention (Art. 12, Art. 19, Art. 72):** Minimum `365`-day tamper-evident Merkle log retention and `6`-hour incident escalation SLA.
