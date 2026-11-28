<p align="center">
  <a href="https://riturajsingh2004.github.io/laws-n-lookups/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="site/assets/logo-dark.png" />
      <source media="(prefers-color-scheme: light)" srcset="site/assets/logo-light.png" />
      <img alt="Laws N' Lookups" src="site/assets/logo-dark.png" width="460" />
    </picture>
  </a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.11+-181715?style=flat-square&labelColor=0C0C0B" alt="Python" />
  <img src="https://img.shields.io/badge/package%20manager-uv-E06C43?style=flat-square&labelColor=0C0C0B" alt="uv" />
  <img src="https://img.shields.io/badge/license-Apache%202.0-5DA87E?style=flat-square&labelColor=0C0C0B" alt="License" />
  <img src="https://img.shields.io/badge/pytest-111%20passed-5DA87E?style=flat-square&labelColor=0C0C0B" alt="Tests" />
  <img src="https://img.shields.io/badge/jurisdictions-US%20%7C%20EU%20%7C%20KR%20%7C%20CN%20%7C%20IN%20%7C%20SG-E06C43?style=flat-square&labelColor=0C0C0B" alt="Regions" />
</p>

**Global AI Policy Lookup, 6-Country Comparator & Compliance-by-Design Control Plane (`OSCAL` · `SARIF` · `OCSF` · `OPA Rego`)**

> **Live Web Comparator (GitHub Pages Ready):** `https://riturajsingh2004.github.io/laws-n-lookups/` (or open [`site/index.html`](./site/index.html) locally — zero build step required)

![System Architecture](system_architecture_diagram.png)

## Overview

**Laws N' Lookups** (`laws-n-lookups`) bridges **cross-jurisdictional AI & data-protection statutes** with **verifiable runtime systems engineering** in one `uv`-managed repository:

1. **100% Free Weekly-Updated Global AI Policy Lookup & Comparator (`site/`, `tracker/`):**
   - Zero-build static web application (`site/index.html`) deployable at **$0/month** on **GitHub Pages**, comparing **US, EU, South Korea, China, India, and Singapore** side-by-side across **12 regulatory dimensions**, linking every clause directly to `CTL-*` Python implementations and `pytest` assertions.
   - Refreshed automatically every Monday (`0 6 * * 1` UTC) via **GitHub Actions** (`uv run lnl-sync --live`) polling official government feeds (US Federal Register JSON API, EU AI Office RSS, India PIB/MeitY, Singapore IMDA, South Korea MSIT, China CAC/OECD.AI) with SHA-256 deduplication.
2. **Compliance-by-Design Runtime Control Plane (`compliance/`, `gcp_compliance/`):**
   - **High-Water-Mark Multi-Jurisdiction Policy Gate (`policy_gate.py`, `policies/rego/ai_compliance.rego`):** Computes the strictest union of obligations across active markets (**EU, US, South Korea, China, India, Singapore**), supporting `enforce` vs. soft-rollout `audit` modes and `validate` + `mutate` rules alongside a portable **Open Policy Agent (OPA) `.rego` bundle**.
   - **Per-Subject Cryptographic Right-to-Erasure ("Crypto-Shredding") (`crypto_shredder.py`, `privacy_ledger.py`):** Encrypts subject interactions with unique 256-bit **AES-GCM Data Encryption Keys (DEKs)** (with optional **GCP Cloud KMS** wrapping). Destroying a subject's DEK on DSAR erasure or consent withdrawal renders historical PII permanently unrecoverable **without breaking a single hash in the immutable EU AI Act Art. 12 audit log**.
   - **Policy-Versioned Merkle + SHA-256 Flight Recorder (`merkle_audit.py`):** Records every governance verdict with HMAC-signed `agent_id`, `policy_bundle_sha256`, linear SHA-256 hash chaining, $O(\log N)$ binary **Merkle inclusion proofs**, and **OCSF v1.1** SIEM JSONL export.
   - **Signed Manifest & Latent AIGC Provenance (`provenance.py`):** Satisfies **EU AI Act Art. 50**, **California SB 942**, **South Korea AI Basic Act Art. 31**, and **China GB 45438-2025** (`AIGC` metadata + `/provenance/verify` detector).
   - **Agent Identity, HITL Checkpoints, Kill-Switch & Contestability (`agent_identity.py`, `gateway_app.py`):** Cryptographic sub-agent tool scoping, `/admin/kill-switch` immediate halt, `/incidents/evaluate-sla` (`6h` CERT-In / `24h` CAC / `72h` GDPR-PDPA-PIPA), and `/appeals/submit` human redressal tickets.
3. **Shift-Left SARIF Scanner & Automated Auditor Dossier (`scanner/`, `evidence/`):**
   - `uv run lnl-scan` checks `system_card.yaml`, retention ceilings/floors, `.dockerignore` secret rules, OPA Rego policies, and **time-bounded risk waivers (`policies/waivers.yaml`)**, outputting **SARIF 2.1.0** (`reports/compliance.sarif`) for GitHub Code Scanning.
   - `uv run lnl-audit` executes live control probes and generates an auditor-ready package: **NIST OSCAL v1.1.2 JSON**, **Compliance Dossier**, **AI System Card**, **Combined FRIA / DPIA / Agentic Impact Assessment**, **EU AI Act Annex IV Technical Documentation**, and a **Weighted `0–100` Readiness Index** (explicitly separating `100%` automated technical pass rates from organizational DPO / local-representative human attestations).

![Compliance Readiness & Statutory Bounds](reports/compliance_readiness_charts.png)

---

## Quick Start (`uv`)

```bash
# 1. Configure environment (100% free local mode works out-of-the-box)
cp .env.example .env

# 2. Create virtual environment & lock/sync dependencies with uv
uv sync --extra dev

# 3. Run the full 111-test compliance, crypto-shredding, Merkle & 6-region schema suite
uv run pytest -q

# 4. Run shift-left static AI manifest compliance scan (generates SARIF 2.1.0)
uv run lnl-scan

# 5. Generate live auditor evidence dossier (OSCAL JSON, OCSF JSONL, EU Annex IV, FRIA/DPIA, System Card)
uv run lnl-audit

# 6. Sync weekly regulatory feeds & compile the static web comparator bundle
uv run lnl-sync --live

# 7. Launch the Compliant FastAPI Gateway or preview Laws N' Lookups web UI locally
uv run uvicorn compliance.gateway_app:app --port 8020
uv run python -m http.server 8080 --directory site
```

---

## Generated Auditor Artifacts & Governance Docs

- **Master Compliance-by-Design Dossier:** [`reports/compliance_dossier.md`](./reports/compliance_dossier.md)
- **AI System Card:** [`reports/system_card.md`](./reports/system_card.md)
- **Combined FRIA / DPIA / Agentic Impact Assessment:** [`reports/impact_assessment_fria_dpia.md`](./reports/impact_assessment_fria_dpia.md)
- **EU AI Act Annex IV Technical Documentation:** [`reports/eu_annex_iv_tech_doc.md`](./reports/eu_annex_iv_tech_doc.md)
- **NIST OSCAL v1.1.2 Assessment JSON:** [`reports/oscal_assessment_results.json`](./reports/oscal_assessment_results.json)
- **GitHub Code Scanning SARIF 2.1.0:** [`reports/compliance.sarif`](./reports/compliance.sarif)
- **Portable OPA Rego Bundle:** [`policies/rego/ai_compliance.rego`](./policies/rego/ai_compliance.rego)
- **Security & Legal Disclaimer Policy:** [`SECURITY.md`](./SECURITY.md) | **License:** Apache 2.0 ([`LICENSE`](./LICENSE))

> **Disclaimer:** `Laws N' Lookups` is an AI governance and privacy systems engineering reference implementation. Statutory summaries and readiness scores are provided for informational engineering crosswalks and do not constitute legal advice.
