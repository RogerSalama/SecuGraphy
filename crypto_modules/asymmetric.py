from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from crypto_modules.config import RSA_KEY_BITS


def generate_rsa_keypair(bits: int = RSA_KEY_BITS) -> tuple[bytes, bytes]:
    """Returns (private_pem, public_pem). The private PEM is unencrypted: key_manager protects it at rest."""
    key = RSA.generate(bits)
    return key.export_key(), key.publickey().export_key()


def _oaep(pem: bytes):
    # SHA-256 pinned explicitly: PKCS1_OAEP defaults to SHA-1; both sides must use the same hash.
    return PKCS1_OAEP.new(RSA.import_key(pem), hashAlgo=SHA256)


def encrypt_rsa(public_pem: bytes, data: bytes) -> bytes:
    """RSA-OAEP encrypt. Only for short data such as a 16-byte AES key (max 190 bytes for RSA-2048)."""
    return _oaep(public_pem).encrypt(data)


def decrypt_rsa(private_pem: bytes, ciphertext: bytes) -> bytes:
    """RSA-OAEP decrypt. Raises ValueError on wrong key or tampered ciphertext."""
    return _oaep(private_pem).decrypt(ciphertext)


def public_from_private(private_pem: bytes) -> bytes:
    """Returns the public PEM that belongs to private_pem."""
    return RSA.import_key(private_pem).publickey().export_key()
