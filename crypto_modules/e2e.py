"""End-to-end message envelopes: encrypted for the recipient, signed by the sender.

An envelope travels inside the encrypted channel and is forwarded unchanged by
the server, which cannot read it and cannot change it without detection:

    {
      "type": "E2E_MSG",
      "from": "alice", "to": "bob",
      "session": "<b64 16 random bytes, new per login>",
      "counter": 17,                  # 1, 2, 3, ... per sender session
      "ts": 1797000000,               # sender's clock, seconds
      "msg_id": "<b64 16 random bytes>",
      "wrapped_key": "<b64 RSA-OAEP(bob's key, one-time AES key)>",
      "nonce": "<b64>", "ciphertext": "<b64 AES-EAX({"text": ...})>", "tag": "<b64>",
      "sig": "<b64 RSA-PSS(alice's key, label || canonical_json(all fields above))>"
    }

The signature proves who wrote the message and covers every field, so no one
(the server included) can forge, re-address or edit one. The replay checks
(timestamp window, unseen msg_id, rising counter) stop an old message from being
delivered again. The inner SHA-256 of earlier versions is gone: the signature
is the stronger integrity proof and still uses SHA-256.

Known limit: the one-time AES key is wrapped with the recipient's long-term RSA
key, so this layer has no forward secrecy. Anyone who later steals a user's key
file and password can open that user's recorded messages. The channel under it
does have forward secrecy (ephemeral ECDH per connection).
"""
import base64
import binascii
import json
import os
import threading
import time
import unicodedata

from crypto_modules.block_cipher import decrypt_aes, encrypt_aes
from crypto_modules.key_directory import canonical_json
from crypto_modules.key_manager import (
    generate_session_key,
    unwrap_session_key,
    wrap_session_key,
)
from crypto_modules.signatures import sign_pss, verify_pss

E2E_MSG = "E2E_MSG"
# Domain label in front of every signed envelope, so this signature can never be
# confused with a handshake or key-record signature.
SIG_LABEL = b"secugraphy-e2e-v1"
# Fields covered by "sig", in no particular order (canonical_json sorts them).
SIGNED_FIELDS = ("type", "from", "to", "session", "counter", "ts", "msg_id",
                 "wrapped_key", "nonce", "ciphertext", "tag")
RANDOM_ID_LEN = 16
# Longest message text, in characters. Longer incoming text is cut.
MAX_TEXT = 2000
# How far the sender's clock may be from ours, in seconds.
MAX_SKEW = 300


class E2EError(ValueError):
    """An envelope was refused. The message says why."""


class TamperError(E2EError):
    """Bad signature, or a ciphertext or key that does not decrypt."""


class ReplayError(E2EError):
    """A message outside the time window, seen before, or out of order."""


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text) -> bytes:
    if not isinstance(text, str):
        raise E2EError("Expected a base64 string.")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise E2EError(f"Bad base64: {exc}") from exc


def _signed_bytes(fields: dict) -> bytes:
    return SIG_LABEL + canonical_json({k: fields[k] for k in SIGNED_FIELDS})


def sanitize_text(text: str) -> str:
    """Removes control characters (Unicode category Cc: newlines, ESC and so on)
    and cuts the text to MAX_TEXT characters, so a message cannot fake extra
    lines such as "[SERVER] ..." or send ANSI escape codes to the terminal."""
    cleaned = "".join(ch for ch in text if unicodedata.category(ch) != "Cc")
    return cleaned[:MAX_TEXT]


def envelope_sender(pkt: dict) -> str:
    """The claimed sender of an envelope, used to look up their key before open()."""
    sender = pkt.get("from")
    if not isinstance(sender, str) or not sender:
        raise E2EError("Envelope has no sender.")
    return sender


class E2ESender:
    """Seals messages for one logged-in user. Keeps the session id and counter."""

    def __init__(self, username: str, private_pem: bytes):
        self.username = username
        self._private_pem = private_pem
        self.session = _b64e(os.urandom(RANDOM_ID_LEN))
        self._counter = 0
        self._lock = threading.Lock()

    def seal(self, recipient: str, recipient_pub_pem: bytes, text: str, now: float | None = None) -> dict:
        if not isinstance(text, str) or not text:
            raise E2EError("Message text must be a non-empty string.")
        if len(text) > MAX_TEXT:
            raise E2EError(f"Message is longer than {MAX_TEXT} characters.")
        msg_key = generate_session_key()
        nonce, ciphertext, tag = encrypt_aes(msg_key, canonical_json({"text": text}))
        wrapped_key = wrap_session_key(msg_key, recipient_pub_pem)
        with self._lock:
            self._counter += 1
            counter = self._counter
        fields = {
            "type": E2E_MSG,
            "from": self.username,
            "to": recipient,
            "session": self.session,
            "counter": counter,
            "ts": int(time.time() if now is None else now),
            "msg_id": _b64e(os.urandom(RANDOM_ID_LEN)),
            "wrapped_key": _b64e(wrapped_key),
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ciphertext),
            "tag": _b64e(tag),
        }
        fields["sig"] = _b64e(sign_pss(self._private_pem, _signed_bytes(fields)))
        return fields


class E2EReceiver:
    """Opens envelopes addressed to one user and remembers what it has seen.

    The memory lasts as long as this object, normally one login. That is
    enough: a message older than MAX_SKEW fails the timestamp check anyway, and
    a new login of the sender has a new session id with its own counter.
    """

    def __init__(self, username: str, private_pem: bytes, max_skew: int = MAX_SKEW):
        self.username = username
        self._private_pem = private_pem
        self.max_skew = max_skew
        self._seen_ids: dict[str, int] = {}  # msg_id -> ts
        self._last_counter: dict[tuple[str, str], int] = {}  # (from, session) -> counter
        self._lock = threading.Lock()

    def open(self, pkt: dict, sender_pub_pem: bytes, now: float | None = None) -> tuple[str, str]:
        """Checks and decrypts an envelope. Returns (sender, sanitized_text).

        The caller passes the sender's pinned public key (for envelope_sender(pkt)).
        Raises TamperError, ReplayError or E2EError; nothing is recorded unless
        every check passes.
        """
        now = int(time.time() if now is None else now)
        if not isinstance(pkt, dict) or any(k not in pkt for k in SIGNED_FIELDS + ("sig",)):
            raise E2EError("Envelope is missing fields.")
        sender, session, msg_id = pkt["from"], pkt["session"], pkt["msg_id"]
        counter, ts = pkt["counter"], pkt["ts"]
        if pkt["type"] != E2E_MSG or not all(isinstance(v, str) for v in (sender, session, msg_id)):
            raise E2EError("Malformed envelope.")
        if any(not isinstance(v, int) or isinstance(v, bool) for v in (counter, ts)) or counter < 1:
            raise E2EError("Malformed envelope counter or timestamp.")

        # 1. Who wrote it, and nothing changed since (covers "to" as well).
        try:
            signed = _signed_bytes(pkt)
        except (TypeError, ValueError) as exc:
            raise E2EError(f"Malformed envelope: {exc}") from exc
        if not verify_pss(sender_pub_pem, signed, _b64d(pkt["sig"])):
            raise TamperError(f"Signature check failed for a message claiming to be from '{sender}'.")
        if pkt["to"] != self.username:
            raise E2EError(f"Message from '{sender}' is addressed to '{pkt['to']}', not you.")

        # 2. Fresh: recent, never seen, and later than the last one of this session.
        with self._lock:
            if abs(now - ts) > self.max_skew:
                raise ReplayError(f"Message from '{sender}' has a timestamp {now - ts:+d} s off.")
            if msg_id in self._seen_ids:
                raise ReplayError(f"Message from '{sender}' was already delivered (replay).")
            last = self._last_counter.get((sender, session), 0)
            if counter <= last:
                raise ReplayError(f"Message from '{sender}' is out of order (counter {counter} <= {last}).")

        # 3. Decrypt.
        try:
            msg_key = unwrap_session_key(_b64d(pkt["wrapped_key"]), self._private_pem)
            inner_bytes = decrypt_aes(msg_key, _b64d(pkt["nonce"]), _b64d(pkt["ciphertext"]),
                                      _b64d(pkt["tag"]))
            inner = json.loads(inner_bytes.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise TamperError(f"Message from '{sender}' does not decrypt: {exc}") from exc
        text = inner.get("text") if isinstance(inner, dict) else None
        if not isinstance(text, str):
            raise E2EError(f"Message from '{sender}' has no text.")

        # 4. Record it only now that every check has passed.
        with self._lock:
            if msg_id in self._seen_ids or counter <= self._last_counter.get((sender, session), 0):
                raise ReplayError(f"Message from '{sender}' was already delivered (replay).")
            self._seen_ids[msg_id] = ts
            self._last_counter[(sender, session)] = counter
            # Ids older than the window can go: the timestamp check rejects them anyway.
            for old_id in [i for i, t in self._seen_ids.items() if t < now - self.max_skew]:
                del self._seen_ids[old_id]

        return sender, sanitize_text(text)
