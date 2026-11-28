# Combined Algorithmic, Fundamental Rights & Data Protection Impact Assessment (FRIA / DPIA / AIIA)

**Standards Addressed:** EU AI Act Art. 27 (FRIA), GDPR Art. 35 (DPIA), India DPDP Act Sec. 10(2)(c) (SDF Assessment), Singapore IMDA Agentic AI Pillar 1, South Korea AI Basic Act Art. 35, ISO/IEC 42001 Annex A.5.

| Impact Dimension | Identified Risk | Technical Mitigation (`Laws N' Lookups`) | Residual Risk |
| :--- | :--- | :--- | :---: |
| **Data Principal Privacy & Unconsented Processing** | Personal data ingested into LLM prompts without specific consent or retained indefinitely | `CTL-PRIV-01` Consent Gate + `CTL-PRIV-02` PII Redactor + `CTL-PRIV-03` AES-256-GCM Crypto-Shredding + `60d` TTL purge | **Low** |
| **Synthetic Misinformation & Undisclosed AI** | End users mistake AI text for human legal/financial counsel or strip provenance | `CTL-TRANS-01` Manifest Disclosure Banner + `CTL-TRANS-02` HMAC-SHA256 Latent AIGC Envelope (`/provenance/verify`) | **Low** |
| **Autonomous Agent Cascading Actions** | Sub-agent executes unauthorized tool or loops on consequential decisions | `CTL-AGT-01` Signed Agent Identity + `CTL-AGT-02` HITL Token Gate & `/admin/kill-switch` | **Low** |
| **Audit Repudiation vs. Erasure Conflict** | Deleting user records breaks audit chain, or keeping audit chain violates GDPR/DPDP erasure | Ciphertext SHA-256 logged in `MerkleFlightRecorder`; DEK destroyed on DSAR erase | **Low** |
| **Automated Decision Contestability** | User harmed by automated refusal/routing has no human recourse | `CTL-HUM-01` `/appeals/submit` grievance ticket with `6h` statutory SLA | **Low** |
