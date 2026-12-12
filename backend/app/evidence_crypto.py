from dataclasses import dataclass
from secrets import token_bytes
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap, aes_key_wrap


@dataclass(frozen=True)
class SealedEvidence:
    nonce: bytes
    wrapped_key: bytes
    ciphertext: bytes


def evidence_aad(case_id: UUID, upload_id: UUID) -> bytes:
    return b"forensic-evidence-v1\x00" + case_id.bytes + upload_id.bytes


def seal_evidence(key: bytes, case_id: UUID, upload_id: UUID, content: bytes) -> SealedEvidence:
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = token_bytes(12)
    return SealedEvidence(
        nonce=nonce,
        wrapped_key=aes_key_wrap(key, data_key),
        ciphertext=AESGCM(data_key).encrypt(nonce, content, evidence_aad(case_id, upload_id)),
    )


def open_evidence(key: bytes, case_id: UUID, upload_id: UUID, sealed: SealedEvidence) -> bytes:
    if len(sealed.nonce) != 12 or len(sealed.ciphertext) < 16:
        raise InvalidTag
    if len(sealed.wrapped_key) != 40:
        raise InvalidUnwrap
    data_key = aes_key_unwrap(key, sealed.wrapped_key)
    return AESGCM(data_key).decrypt(sealed.nonce, sealed.ciphertext, evidence_aad(case_id, upload_id))
