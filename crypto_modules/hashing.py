import hmac

from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2

from crypto_modules.config import AES_KEY_LEN, PBKDF2_ITERATIONS


def sha256_digest(data: bytes) -> str:
    """Returns the hex SHA-256 digest of data (64 lowercase hex chars)."""
    return SHA256.new(data).hexdigest()


def verify_sha256(data: bytes, expected_hex: str) -> bool:
    """Constant-time check that data matches expected_hex. False for any malformed input."""
    # expected_hex comes off the network: reject non-strings instead of crashing the worker.
    if not isinstance(expected_hex, str):
        return False
    return hmac.compare_digest(sha256_digest(data).encode(), expected_hex.encode())


def derive_key(password: str, salt: bytes, dk_len: int = AES_KEY_LEN) -> bytes:
    """Derives a dk_len-byte key from a password with PBKDF2-HMAC-SHA256."""
    # Encode as UTF-8 ourselves: pycryptodome would use Latin-1 and fail on e.g. Arabic passwords.
    return PBKDF2(password.encode("utf-8"), salt, dkLen=dk_len,
                  count=PBKDF2_ITERATIONS, hmac_hash_module=SHA256)
