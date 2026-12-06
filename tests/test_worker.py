import queue
import unittest
from contextlib import redirect_stderr
from io import StringIO

from Crypto.Random import get_random_bytes

from worker import DecryptionWorker, EncryptionWorker

TIMEOUT = 5


class TestWorkers(unittest.TestCase):
    def setUp(self):
        self.key = get_random_bytes(16)
        self.plain_in, self.cipher_q, self.plain_out = queue.Queue(), queue.Queue(), queue.Queue()

    def _start_pipeline(self):
        self.enc = EncryptionWorker(self.key, self.plain_in, self.cipher_q)
        self.enc.start()
        return self.enc

    def test_encryption_output_format(self):
        self._start_pipeline()
        self.plain_in.put(b"Hello everyone")
        nonce, ct, tag, digest = self.cipher_q.get(timeout=TIMEOUT)
        self.assertEqual((len(nonce), len(tag), len(digest)), (16, 16, 64))
        self.assertNotIn(b"Hello", ct)
        self.plain_in.put(None)
        self.enc.join(TIMEOUT)

    def test_fresh_nonce_per_message(self):
        self._start_pipeline()
        self.plain_in.put(b"same")
        self.plain_in.put(b"same")
        a, b = self.cipher_q.get(timeout=TIMEOUT), self.cipher_q.get(timeout=TIMEOUT)
        self.assertNotEqual(a[0], b[0])
        self.assertNotEqual(a[1], b[1])
        self.plain_in.put(None)

    def test_end_to_end_round_trip_in_order(self):
        enc = EncryptionWorker(self.key, self.plain_in, self.cipher_q)
        dec = DecryptionWorker(self.key, self.cipher_q, self.plain_out)
        enc.start()
        dec.start()
        msgs = [f"message {i}".encode() for i in range(50)] + ["ünïcode str".encode()]
        for m in msgs:
            self.plain_in.put(m)
        self.assertEqual([self.plain_out.get(timeout=TIMEOUT) for _ in msgs], msgs)

        # None propagates through the whole pipeline and both threads exit.
        self.plain_in.put(None)
        self.assertIsNone(self.plain_out.get(timeout=TIMEOUT))
        enc.join(TIMEOUT)
        dec.join(TIMEOUT)
        self.assertFalse(enc.is_alive() or dec.is_alive())

    def test_str_input_is_encoded(self):
        self._start_pipeline()
        dec = DecryptionWorker(self.key, self.cipher_q, self.plain_out)
        dec.start()
        self.plain_in.put("hi")
        self.assertEqual(self.plain_out.get(timeout=TIMEOUT), b"hi")
        self.plain_in.put(None)

    def _decrypt_items(self, items, key=None):
        dec = DecryptionWorker(key or self.key, self.cipher_q, self.plain_out)
        dec.start()
        with redirect_stderr(StringIO()) as err:
            for it in items:
                self.cipher_q.put(it)
            self.cipher_q.put(None)
            dec.join(TIMEOUT)
        out = []
        while True:
            x = self.plain_out.get_nowait()
            if x is None:
                break
            out.append(x)
        return dec, out, err.getvalue()

    def _encrypt_one(self, msg=b"attack at dawn"):
        self._start_pipeline()
        self.plain_in.put(msg)
        item = self.cipher_q.get(timeout=TIMEOUT)
        self.plain_in.put(None)
        self.enc.join(TIMEOUT)
        self.cipher_q.get(timeout=TIMEOUT)  # forwarded None
        return item

    def test_tampered_ciphertext_dropped(self):
        nonce, ct, tag, digest = self._encrypt_one()
        bad = (nonce, bytes([ct[0] ^ 1]) + ct[1:], tag, digest)
        dec, out, err = self._decrypt_items([bad])
        self.assertEqual(out, [])
        self.assertEqual(dec.tamper_count, 1)
        self.assertIn("TAMPER ALERT", err)

    def test_tampered_tag_and_nonce_dropped(self):
        nonce, ct, tag, digest = self._encrypt_one()
        bad_tag = (nonce, ct, bytes(16), digest)
        bad_nonce = (bytes(16), ct, tag, digest)
        dec, out, _ = self._decrypt_items([bad_tag, bad_nonce])
        self.assertEqual((out, dec.tamper_count), ([], 2))

    def test_digest_mismatch_dropped(self):
        nonce, ct, tag, _ = self._encrypt_one()
        from crypto_modules.hashing import sha256_digest
        dec, out, err = self._decrypt_items([(nonce, ct, tag, sha256_digest(b"other"))])
        self.assertEqual(out, [])
        self.assertIn("SHA-256", err)

    def test_wrong_key_dropped(self):
        item = self._encrypt_one()
        dec, out, _ = self._decrypt_items([item], key=get_random_bytes(16))
        self.assertEqual((out, dec.tamper_count), ([], 1))

    def test_malformed_items_do_not_kill_worker(self):
        good = self._encrypt_one(b"still alive")
        dec, out, _ = self._decrypt_items([("junk",), (b"a", b"b"), (None, None, None, None), good])
        self.assertEqual(out, [b"still alive"])
        self.assertEqual(dec.tamper_count, 3)


if __name__ == "__main__":
    unittest.main()
