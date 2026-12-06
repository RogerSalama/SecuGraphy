from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

from crypto_modules.config import AES_KEY_LEN, AES_NONCE_LEN, AES_TAG_LEN


def _check_key(key: bytes) -> None:
    # AES.new would silently switch to AES-192/256 on 24/32-byte keys.
    if len(key) != AES_KEY_LEN:
        raise ValueError(f"AES-128 requires a {AES_KEY_LEN}-byte key, got {len(key)}")


def encrypt_aes(key: bytes, plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    """Encrypts with AES-EAX. Returns (nonce, ciphertext, tag)."""
    _check_key(key)
    # Fresh random nonce per call; sizes set explicitly so they always match config.
    cipher = AES.new(key, AES.MODE_EAX, nonce=get_random_bytes(AES_NONCE_LEN), mac_len=AES_TAG_LEN)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce, ciphertext, tag


def decrypt_aes(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Decrypts and verifies AES-EAX. Raises ValueError if the key is wrong or data was tampered."""
    _check_key(key)
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce, mac_len=AES_TAG_LEN)
    return cipher.decrypt_and_verify(ciphertext, tag)
