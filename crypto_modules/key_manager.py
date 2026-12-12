from Crypto.Random import get_random_bytes

from crypto_modules.asymmetric import decrypt_rsa, encrypt_rsa
from crypto_modules.block_cipher import decrypt_aes, encrypt_aes
from crypto_modules.config import AES_KEY_LEN, AES_NONCE_LEN, AES_TAG_LEN, SALT_LEN
from crypto_modules.hashing import derive_key

HEADER_LEN = SALT_LEN + AES_NONCE_LEN + AES_TAG_LEN  # keystore file: salt | nonce | tag | ciphertext


# --- Session keys (in memory, one per connection) ---

def generate_session_key() -> bytes:
    """Returns a fresh random 16-byte AES session key."""
    return get_random_bytes(AES_KEY_LEN)


def wrap_session_key(session_key: bytes, peer_public_pem: bytes) -> bytes:
    """Encrypts the session key with the peer's RSA public key for transport."""
    return encrypt_rsa(peer_public_pem, session_key)


def unwrap_session_key(wrapped_key: bytes, own_private_pem: bytes) -> bytes:
    """Decrypts a wrapped session key. Raises ValueError if it is invalid."""
    session_key = decrypt_rsa(own_private_pem, wrapped_key)
    # wrapped_key comes off the network: a client could wrap a key of any length,
    # which would only blow up later inside the worker thread. Reject it here.
    if len(session_key) != AES_KEY_LEN:
        raise ValueError(f"Session key must be {AES_KEY_LEN} bytes, got {len(session_key)}")
    return session_key


# --- Private keys at rest (password-protected files in server_data/ and client_data/) ---

def save_encrypted_private_key(filepath: str, private_pem: bytes, password: str) -> None:
    """Encrypts private_pem with a password-derived AES key and writes salt|nonce|tag|ciphertext."""
    salt = get_random_bytes(SALT_LEN)
    nonce, ciphertext, tag = encrypt_aes(derive_key(password, salt), private_pem)
    with open(filepath, "wb") as f:
        f.write(salt + nonce + tag + ciphertext)


def load_encrypted_private_key(filepath: str, password: str) -> bytes:
    """Reads and decrypts a keystore file. Raises ValueError on wrong password or corrupt file."""
    with open(filepath, "rb") as f:
        blob = f.read()
    if len(blob) <= HEADER_LEN:
        raise ValueError(f"Keystore file is corrupt or truncated: {filepath}")
    salt = blob[:SALT_LEN]
    nonce = blob[SALT_LEN:SALT_LEN + AES_NONCE_LEN]
    tag = blob[SALT_LEN + AES_NONCE_LEN:HEADER_LEN]
    ciphertext = blob[HEADER_LEN:]
    # Not catching ValueError: server.py turns it into "wrong keystore password".
    return decrypt_aes(derive_key(password, salt), nonce, ciphertext, tag)
