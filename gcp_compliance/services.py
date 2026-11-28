"""
Laws N' Lookups — Optional Google Cloud Compliance Integrations

All services run cleanly in 100% free local/offline fallback mode when
`GCP_ENABLED=false` (the default) and never embed hardcoded project or
account identifiers.
"""

from __future__ import annotations

from typing import Any

import config


class GCPKMSKeyWrapper:
    """Optional Cloud KMS envelope wrapper for per-subject Crypto-Shredding DEKs."""

    def __init__(self) -> None:
        self.enabled = bool(
            config.GCP_ENABLED
            and config.GCP_PROJECT_ID
            and config.GCP_KMS_KEY_RING
            and config.GCP_KMS_CRYPTO_KEY
        )

    @property
    def key_name(self) -> str:
        return (
            f"projects/{config.GCP_PROJECT_ID}/locations/{config.GCP_LOCATION}"
            f"/keyRings/{config.GCP_KMS_KEY_RING}/cryptoKeys/{config.GCP_KMS_CRYPTO_KEY}"
        )

    def wrap_key(self, raw_dek: bytes) -> tuple[bytes, bool]:
        if not self.enabled:
            return (raw_dek, False)
        from google.cloud import kms  # type: ignore[import-untyped]

        client = kms.KeyManagementServiceClient()
        resp = client.encrypt(request={"name": self.key_name, "plaintext": raw_dek})
        return (resp.ciphertext, True)

    def unwrap_key(self, wrapped_dek: bytes, was_kms_wrapped: bool) -> bytes:
        if not was_kms_wrapped or not self.enabled:
            return wrapped_dek
        from google.cloud import kms  # type: ignore[import-untyped]

        client = kms.KeyManagementServiceClient()
        resp = client.decrypt(request={"name": self.key_name, "ciphertext": wrapped_dek})
        return resp.plaintext


class GCPCloudDLPRedactor:
    """Optional Google Cloud Sensitive Data Protection (DLP) text de-identifier."""

    def __init__(self) -> None:
        self.enabled = bool(config.GCP_ENABLED and config.GCP_PROJECT_ID)

    def deidentify_text(self, text: str) -> tuple[str, list[str]]:
        if not self.enabled or not text.strip():
            return (text, [])
        try:
            from google.cloud import dlp_v2  # type: ignore[import-untyped]

            client = dlp_v2.DlpServiceClient()
            parent = f"projects/{config.GCP_PROJECT_ID}/locations/global"
            inspect_config = {
                "info_types": [
                    {"name": "EMAIL_ADDRESS"},
                    {"name": "PHONE_NUMBER"},
                    {"name": "PERSON_NAME"},
                ]
            }
            deidentify_config = {
                "info_type_transformations": {
                    "transformations": [
                        {"primitive_transformation": {"replace_with_info_type_config": {}}}
                    ]
                }
            }
            resp = client.deidentify_content(
                request={
                    "parent": parent,
                    "inspect_config": inspect_config,
                    "deidentify_config": deidentify_config,
                    "item": {"value": text},
                }
            )
            types = [
                s.info_type.name
                for s in resp.overview.transformation_summaries
                if s.info_type and s.info_type.name
            ]
            return (resp.item.value, types)
        except Exception:
            return (text, [])


class GCPAuditAndWORMExporter:
    """Optional Cloud Logging structured SIEM sink & GCS Bucket Lock WORM uploader."""

    def __init__(self) -> None:
        self.enabled = bool(config.GCP_ENABLED and config.GCP_PROJECT_ID)

    def emit_audit_record(self, record: dict[str, Any]) -> bool:
        if not self.enabled:
            return False
        try:
            from google.cloud import logging as gcp_logging  # type: ignore[import-untyped]

            client = gcp_logging.Client(project=config.GCP_PROJECT_ID)
            logger = client.logger(config.GCP_AUDIT_LOG_NAME)
            logger.log_struct(record, severity="NOTICE")
            return True
        except Exception:
            return False
