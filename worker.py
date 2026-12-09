"""Multithreaded cryptographic pipeline workers (the record layer).

Built on the spec's EncryptionWorker skeleton, with these changes:
  * The AES key is passed in (one direction's key from the handshake) instead of
    being generated inside the worker. Each connection uses one key per direction,
    so a record reflected back to its sender fails authentication.
  * A fresh cipher object, and therefore a fresh nonce, is used for every message
    (block_cipher.encrypt_aes). Reusing one EAX cipher object as in the skeleton
    would reuse the nonce.
  * Every record carries a sequence number (0, 1, 2, ...) that is authenticated as
    EAX associated data. The receiver requires exactly last + 1, so a replayed,
    dropped or reordered record is detected and the connection is closed.

There is no separate SHA-256 of the plaintext: the EAX tag already authenticates
the record, and a plain hash of the message on the wire would let an eavesdropper
test guesses of the plaintext (for example the password in AUTH).

Queue item formats:
    plaintext queues:  bytes                                (None = stop)
    ciphertext queues: (seq, nonce, ciphertext, tag)        (None = stop)

Shutdown: put None on a worker's input queue. The worker forwards None to its
output queue and exits, so a whole pipeline stops when its first queue gets None.
"""
import queue
import sys
import threading
from typing import Callable

from crypto_modules.block_cipher import decrypt_aes, encrypt_aes

SEQ_LEN = 8
MAX_SEQ = 2 ** (8 * SEQ_LEN) - 1


def _log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def seq_aad(seq: int) -> bytes:
    """The 8-byte big-endian sequence number used as EAX associated data."""
    return seq.to_bytes(SEQ_LEN, "big")


class EncryptionWorker(threading.Thread):
    """Reads plaintext bytes from plaintext_queue and writes
    (seq, nonce, ciphertext, tag) tuples to ciphertext_queue."""

    def __init__(self, key: bytes, plaintext_queue: queue.Queue, ciphertext_queue: queue.Queue):
        # Daemon: client.py and server.py never join() these, so they must not keep
        # the process alive after the main thread exits.
        super().__init__(daemon=True, name="EncryptionWorker")
        self.key = key
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.next_seq = 0
        self.encrypted_count = 0
        self.error_count = 0

    def run(self) -> None:
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:
                self.ciphertext_queue.put(None)
                break
            if self.next_seq > MAX_SEQ:
                _log("[WORKER] Sequence numbers exhausted; stopping.")
                self.ciphertext_queue.put(None)
                break
            try:
                if isinstance(plaintext, str):
                    plaintext = plaintext.encode("utf-8")
                seq = self.next_seq
                nonce, ciphertext, tag = encrypt_aes(self.key, plaintext, seq_aad(seq))
            except (TypeError, ValueError) as exc:
                # One bad item must not kill the worker for the rest of the session.
                self.error_count += 1
                _log(f"[WORKER] Encryption failed, message dropped: {exc}")
                continue
            self.next_seq += 1
            self.encrypted_count += 1
            self.ciphertext_queue.put((seq, nonce, ciphertext, tag))


class DecryptionWorker(threading.Thread):
    """Reads (seq, nonce, ciphertext, tag) tuples from ciphertext_queue, verifies the
    AES-EAX tag (which covers seq) and writes the plaintext bytes to plaintext_queue.

    * A record that fails the tag (forged, changed, or sealed with the other
      direction's key) gets a tamper alert and is dropped; the expected sequence
      number does not move.
    * An authentic record with the wrong sequence number means a replay, a drop
      or a reorder.

    With on_violation set (a live connection), either case is fatal, as in TLS:
    the worker calls on_violation (the caller closes the socket there), forwards
    None and stops. Without it, failed records are just dropped and the worker
    carries on, and only a sequence violation stops it.
    """

    def __init__(self, key: bytes, ciphertext_queue: queue.Queue, plaintext_queue: queue.Queue,
                 on_violation: Callable[[], None] | None = None):
        super().__init__(daemon=True, name="DecryptionWorker")
        self.key = key
        self.ciphertext_queue = ciphertext_queue
        self.plaintext_queue = plaintext_queue
        self.on_violation = on_violation
        self.expected_seq = 0
        self.decrypted_count = 0
        self.tamper_count = 0
        self.sequence_violation = False

    def run(self) -> None:
        while True:
            item = self.ciphertext_queue.get()
            if item is None:
                self.plaintext_queue.put(None)
                break
            try:
                seq, nonce, ciphertext, tag = item
                if not isinstance(seq, int) or not 0 <= seq <= MAX_SEQ:
                    raise ValueError(f"bad sequence number {seq!r}")
                # Raises ValueError if the key is wrong or the seq/nonce/ciphertext/tag was changed.
                plaintext = decrypt_aes(self.key, nonce, ciphertext, tag, seq_aad(seq))
            except (TypeError, ValueError) as exc:
                self.tamper_count += 1
                _log(f"[TAMPER ALERT] AES-EAX authentication failed, packet dropped: {exc}")
                if self.on_violation is not None:
                    self._fail()
                    break
                continue
            if seq != self.expected_seq:
                self.tamper_count += 1
                self.sequence_violation = True
                _log(f"[TAMPER ALERT] Record {seq} arrived when {self.expected_seq} was expected "
                     "(replayed, dropped or reordered); closing the connection.")
                self._fail()
                break
            self.expected_seq += 1
            self.decrypted_count += 1
            self.plaintext_queue.put(plaintext)

    def _fail(self) -> None:
        if self.on_violation is not None:
            try:
                self.on_violation()
            except Exception as exc:  # noqa: BLE001 - must still stop the pipeline
                _log(f"[WORKER] on_violation failed: {type(exc).__name__}: {exc}")
        self.plaintext_queue.put(None)
