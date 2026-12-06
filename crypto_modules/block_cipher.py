from Crypto.Cipher import AES

AES_KEY_LEN = 16  # AES-128; AES.new would silently switch to AES-192/256 on 24/32-byte keys


def _check_key(key: bytes) -> None:
    if len(key) != AES_KEY_LEN:
        raise ValueError(f"AES-128 requires a {AES_KEY_LEN}-byte key, got {len(key)}")


def encrypt_aes(key: bytes, plaintext: bytes) -> tuple[bytes, bytes, bytes]:
    """Encrypts with AES-EAX. Returns (nonce, ciphertext, tag)."""
    _check_key(key)
    # A new cipher object per call gives every message a fresh random 16-byte nonce.
    cipher = AES.new(key, AES.MODE_EAX)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce, ciphertext, tag


def decrypt_aes(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    """Decrypts and verifies AES-EAX. Raises ValueError if the key is wrong or data was tampered."""
    _check_key(key)
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)
