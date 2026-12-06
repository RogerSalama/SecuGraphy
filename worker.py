"""Multithreaded cryptographic pipeline workers.

Built on the spec's EncryptionWorker skeleton, with three changes:
  * The AES key is passed in (the shared session key from the handshake) instead of
    being generated inside the worker, so the other side can decrypt.
  * A fresh cipher object, and therefore a fresh nonce, is used for every message
    (block_cipher.encrypt_aes). Reusing one EAX cipher object as in the skeleton
    would reuse the nonce.
  * Each message also carries a SHA-256 digest of the plaintext, checked on receipt.

Queue item formats:
    plaintext queues:  bytes                                   (None = stop)
    ciphertext queues: (nonce, ciphertext, tag, sha256_hex)    (None = stop)

Shutdown: put None on a worker's input queue. The worker forwards None to its
output queue and exits, so a whole pipeline stops when its first queue gets None.
"""
import queue
import sys
import threading

from crypto_modules.block_cipher import decrypt_aes, encrypt_aes
from crypto_modules.hashing import sha256_digest, verify_sha256


def _log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


class EncryptionWorker(threading.Thread):
    """Reads plaintext bytes from plaintext_queue and writes
    (nonce, ciphertext, tag, sha256_hex) tuples to ciphertext_queue."""

    def __init__(self, key: bytes, plaintext_queue: queue.Queue, ciphertext_queue: queue.Queue):
        # Daemon: client.py and server.py never join() these, so they must not keep
        # the process alive after the main thread exits.
        super().__init__(daemon=True, name="EncryptionWorker")
        self.key = key
        self.plaintext_queue = plaintext_queue
        self.ciphertext_queue = ciphertext_queue
        self.encrypted_count = 0
        self.error_count = 0

    def run(self) -> None:
        while True:
            plaintext = self.plaintext_queue.get()
            if plaintext is None:
                self.ciphertext_queue.put(None)
                break
            try:
                if isinstance(plaintext, str):
                    plaintext = plaintext.encode("utf-8")
                digest = sha256_digest(plaintext)
                nonce, ciphertext, tag = encrypt_aes(self.key, plaintext)
            except (TypeError, ValueError) as exc:
                # One bad item must not kill the worker for the rest of the session.
                self.error_count += 1
                _log(f"[WORKER] Encryption failed, message dropped: {exc}")
                continue
            self.encrypted_count += 1
            self.ciphertext_queue.put((nonce, ciphertext, tag, digest))


class DecryptionWorker(threading.Thread):
    """Reads (nonce, ciphertext, tag, sha256_hex) tuples from ciphertext_queue, verifies
    the AES-EAX tag and the SHA-256 digest, and writes the plaintext bytes to
    plaintext_queue. Packets that fail either check are dropped with a tamper alert."""

    def __init__(self, key: bytes, ciphertext_queue: queue.Queue, plaintext_queue: queue.Queue):
        super().__init__(daemon=True, name="DecryptionWorker")
        self.key = key
        self.ciphertext_queue = ciphertext_queue
        self.plaintext_queue = plaintext_queue
        self.decrypted_count = 0
        self.tamper_count = 0

    def run(self) -> None:
        while True:
            item = self.ciphertext_queue.get()
            if item is None:
                self.plaintext_queue.put(None)
                break
            try:
                nonce, ciphertext, tag, digest = item
                # Raises ValueError if the key is wrong or the ciphertext/tag/nonce was changed.
                plaintext = decrypt_aes(self.key, nonce, ciphertext, tag)
            except (TypeError, ValueError) as exc:
                self.tamper_count += 1
                _log(f"[TAMPER ALERT] AES-EAX authentication failed, packet dropped: {exc}")
                continue
            if not verify_sha256(plaintext, digest):
                self.tamper_count += 1
                _log("[TAMPER ALERT] SHA-256 digest mismatch, packet dropped.")
                continue
            self.decrypted_count += 1
            self.plaintext_queue.put(plaintext)
