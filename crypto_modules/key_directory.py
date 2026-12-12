"""Key fingerprints and server-signed key records (the key directory).

A fingerprint is SHA-256 over a public key's DER encoding, so the same key always
gives the same fingerprint however its PEM text is wrapped.

When a user registers, the server signs a key record that binds the username to
the fingerprint of the user's public key:

    record     = {"username": "alice", "fingerprint": "<64 hex>", "issued_at": 1797000000}
    record_sig = RSA-PSS(server private key, canonical_json(record))

Every client pins the server's key, so it can check a record that another user's
public key arrives with: a record signed by anyone else, for another name, or for
another key is rejected (verify_key_record).
"""
import json
import time

from Crypto.PublicKey import RSA

from crypto_modules.config import RSA_KEY_BITS
from crypto_modules.hashing import sha256_digest
from crypto_modules.signatures import sign_pss, verify_pss

# Domain label signed in front of every record, so a record signature can never be
# mistaken for a handshake signature (the server signs those with the same key).
RECORD_LABEL = b"secugraphy-key-record-v1"
SAFETY_LABEL = b"secugraphy-safety-code-v1"


def canonical_json(obj) -> bytes:
    """One fixed byte encoding of a JSON value: sorted keys, no spaces, UTF-8.

    Signer and verifier must hash exactly the same bytes; json.dumps with default
    settings is not guaranteed to give the same key order or spacing.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def public_key_der(public_pem: bytes) -> bytes:
    """Parses a PEM public key and returns its DER bytes. Raises ValueError for
    anything that is not an RSA public key of at least RSA_KEY_BITS bits."""
    try:
        key = RSA.import_key(public_pem)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError(f"Not an RSA public key: {exc}") from exc
    if key.has_private():
        raise ValueError("Expected a public key, got a private key.")
    if key.size_in_bits() < RSA_KEY_BITS:
        raise ValueError(f"RSA key must be at least {RSA_KEY_BITS} bits.")
    return key.export_key(format="DER")


def fingerprint(public_pem: bytes) -> str:
    """SHA-256 of the key's DER encoding, as 64 lowercase hex characters."""
    return sha256_digest(public_key_der(public_pem))


def format_fingerprint(fp_hex: str) -> str:
    """Groups a hex fingerprint in blocks of 4 for reading aloud: 'a1b2 c3d4 ...'."""
    return " ".join(fp_hex[i:i + 4] for i in range(0, len(fp_hex), 4))


def make_key_record(username: str, public_pem: bytes, issued_at: int | None = None) -> dict:
    return {
        "username": username,
        "fingerprint": fingerprint(public_pem),
        "issued_at": int(time.time()) if issued_at is None else int(issued_at),
    }


def sign_key_record(server_private_pem: bytes, record: dict) -> bytes:
    return sign_pss(server_private_pem, RECORD_LABEL + canonical_json(record))


def verify_key_record(server_public_pem: bytes, username: str, public_pem: bytes,
                      record, record_sig: bytes) -> bool:
    """True only if record_sig is the server's signature over record, the record
    names username, and its fingerprint is the fingerprint of public_pem.

    Never raises: every argument except server_public_pem comes from the network.
    """
    if not isinstance(record, dict) or not isinstance(record_sig, bytes):
        return False
    if set(record) != {"username", "fingerprint", "issued_at"}:
        return False
    if record.get("username") != username:
        return False
    try:
        if record.get("fingerprint") != fingerprint(public_pem):
            return False
        data = RECORD_LABEL + canonical_json(record)
    except (ValueError, TypeError):
        return False
    return verify_pss(server_public_pem, data, record_sig)


def safety_code(fp_a: str, fp_b: str) -> str:
    """A short code two users compare out of band (/verify).

    Both sides compute the same code because the two fingerprints are sorted
    first. Only someone holding both of the expected keys gets the same code, so
    a matching code shows that neither side was given a substituted key.
    """
    first, second = sorted((fp_a, fp_b))
    digest = sha256_digest(SAFETY_LABEL + bytes.fromhex(first) + bytes.fromhex(second))
    # 80 bits as 20 decimal digits in groups of 5.
    digits = str(int(digest[:20], 16)).zfill(25)[-20:]
    return " ".join(digits[i:i + 5] for i in range(0, 20, 5))
