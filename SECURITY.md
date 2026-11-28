# Security, Privacy & Legal Disclaimer Policy

## Scope & Informational Disclaimer

`Laws N' Lookups` (`laws-n-lookups`) provides **technical compliance-by-design reference engineering, policy-as-code enforcement, automated audit evidence generation, and regulatory crosswalk tracking** across international AI and privacy frameworks.

> **Important:** Nothing in this repository or its hosted Global AI Policy Comparator constitutes formal legal advice or an official legal opinion. Statutory summaries, effective dates, and readiness scores are maintained for AI systems engineering and governance preparation; always consult qualified legal counsel before certifying regulatory compliance in any jurisdiction.

## Reporting Security or Integrity Issues

If you discover a flaw in `Laws N' Lookups`'s cryptographic erasure (`compliance/crypto_shredder.py`), Merkle audit verification (`compliance/merkle_audit.py`), provenance signature validation (`compliance/provenance.py`), or policy evaluation engine (`compliance/policy_gate.py`):

1. Do **not** open a public issue containing active exploit payloads against deployed instances.
2. Report privately via **GitHub Security Advisories** with reproduction steps, affected modules, and proposed fixes.

## Credential & Secret Hygiene

- Never commit `.env` files, API keys, cloud account emails, KMS key URIs, or GCP project IDs to version control.
- Keep `.env.example` strictly blank for credentials and cloud identifiers, and load runtime secrets from gitignored `.env` or a managed secret store.
