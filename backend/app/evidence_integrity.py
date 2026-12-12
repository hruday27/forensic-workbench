from dataclasses import dataclass, field
from hashlib import sha256
from hmac import compare_digest
from typing import Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap

from .evidence_crypto import SealedEvidence, open_evidence
from .evidence_keys import EvidenceKeyUnavailable, wrapping_key
from .models import EvidencePayload, EvidenceUpload


Status = Literal["verified", "failed", "unavailable"]
Reason = Literal[
    "match", "authentication_failed", "digest_mismatch",
    "payload_missing", "key_unavailable", "key_unwrap_failed",
]


@dataclass(frozen=True)
class OriginalRecovery:
    status: Status
    reason: Reason
    content: bytes | None = field(default=None, repr=False)


def recover_original(upload: EvidenceUpload, payload: EvidencePayload | None) -> OriginalRecovery:
    if payload is None:
        return OriginalRecovery("unavailable", "payload_missing")
    try:
        key = wrapping_key(payload.wrapping_key_id)
    except EvidenceKeyUnavailable:
        return OriginalRecovery("unavailable", "key_unavailable")

    sealed = SealedEvidence(payload.nonce, payload.wrapped_key, payload.ciphertext)
    try:
        original = open_evidence(key, upload.investigation_id, upload.id, sealed)
    except InvalidUnwrap:
        return OriginalRecovery("unavailable", "key_unwrap_failed")
    except InvalidTag:
        return OriginalRecovery("failed", "authentication_failed")

    if not compare_digest(sha256(original).hexdigest().encode("ascii"), upload.sha256.encode("utf-8")):
        return OriginalRecovery("failed", "digest_mismatch")
    return OriginalRecovery("verified", "match", original)
