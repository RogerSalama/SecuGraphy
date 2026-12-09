"""Ephemeral ECDH (P-256) key agreement for the connection handshake.

Each side makes a fresh P-256 key pair per connection (new_ephemeral), they swap
public halves plus 16-byte random nonces, and both derive the same two AES keys
with HKDF-SHA256 (derive_session_keys). The ephemeral private keys are dropped
right after, so a recording of the session cannot be decrypted later even if a
long-term RSA key is stolen (forward secrecy).

ECDH alone is unauthenticated; the handshake in server.py/client.py signs
transcript_hash(...) with each side's RSA identity key (signatures.py).
"""
from Crypto.Hash import SHA256
from Crypto.Protocol.DH import key_agreement
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey import ECC
from Crypto.Random import get_random_bytes

from crypto_modules.config import AES_KEY_LEN

CURVE = "P-256"
NONCE_LEN = 16
PROTOCOL_LABEL = b"secugraphy-v2"


def new_ephemeral() -> tuple[ECC.EccKey, bytes]:
    """Returns (private_key, public_der) for a fresh P-256 key pair."""
    priv = ECC.generate(curve=CURVE)
    return priv, priv.public_key().export_key(format="DER")


def new_nonce() -> bytes:
    return get_random_bytes(NONCE_LEN)


def import_peer_public(public_der: bytes) -> ECC.EccKey:
    """Parses a peer's ephemeral public key. Raises ValueError unless it is a P-256 public point.

    import_key also checks that the point lies on the curve, which blocks
    invalid-curve attacks.
    """
    key = ECC.import_key(public_der)
    if key.has_private() or key.curve != "NIST P-256":
        raise ValueError("Peer key must be a P-256 public key.")
    return key


def transcript_hash(client_eph: bytes, client_nonce: bytes,
                    server_eph: bytes, server_nonce: bytes) -> bytes:
    """SHA-256 over the handshake transcript.

    T = "secugraphy-v2" || len||client_eph || len||client_nonce || len||server_eph || len||server_nonce
    Every field carries a 2-byte length prefix so two different transcripts can
    never serialize to the same bytes.
    """
    h = SHA256.new(PROTOCOL_LABEL)
    for field in (client_eph, client_nonce, server_eph, server_nonce):
        h.update(len(field).to_bytes(2, "big") + field)
    return h.digest()


def derive_session_keys(eph_priv: ECC.EccKey, peer_eph_public_der: bytes,
                        client_nonce: bytes, server_nonce: bytes,
                        transcript: bytes) -> tuple[bytes, bytes]:
    """Runs ECDH and HKDF-SHA256. Returns (k_c2s, k_s2c), two independent AES-128 keys.

    salt = client_nonce || server_nonce, context = transcript hash, so a change to
    any handshake value gives unrelated keys.
    """
    if len(client_nonce) != NONCE_LEN or len(server_nonce) != NONCE_LEN:
        raise ValueError(f"Handshake nonces must be {NONCE_LEN} bytes.")
    peer = import_peer_public(peer_eph_public_der)

    def kdf(shared_secret: bytes) -> bytes:
        return HKDF(shared_secret, 2 * AES_KEY_LEN, client_nonce + server_nonce,
                    SHA256, context=transcript)

    okm = key_agreement(eph_priv=eph_priv, eph_pub=peer, kdf=kdf)
    return okm[:AES_KEY_LEN], okm[AES_KEY_LEN:]
