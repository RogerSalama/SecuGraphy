"""RSA-PSS digital signatures (SHA-256).

Used to authenticate the ECDH handshake (server and client each sign the
transcript with their long-term RSA identity key). Later phases reuse it for
server-signed key records and signed end-to-end messages.

PSS (probabilistic signature scheme) is the recommended padding for new RSA
signatures; it is randomized, so signing the same data twice gives different
signatures, and both verify.
"""
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss


def sign_pss(private_pem: bytes, data: bytes) -> bytes:
    """Signs SHA-256(data) with RSA-PSS. Returns the raw signature (256 bytes for RSA-2048)."""
    key = RSA.import_key(private_pem)
    if not key.has_private():
        raise ValueError("sign_pss needs a private key.")
    return pss.new(key).sign(SHA256.new(data))


def verify_pss(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    """True if signature is a valid RSA-PSS signature over SHA-256(data).

    Never raises for a bad signature or malformed input, since signatures arrive
    from the network.
    """
    try:
        key = RSA.import_key(public_pem)
        pss.new(key).verify(SHA256.new(data), signature)
        return True
    except (ValueError, TypeError, IndexError):
        return False
