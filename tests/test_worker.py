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
        seq, nonce, ct, tag = self.cipher_q.get(timeout=TIMEOUT)
        self.assertEqual((seq, len(nonce), len(tag)), (0, 16, 16))
        self.assertNotIn(b"Hello", ct)
        self.plain_in.put(None)
        self.enc.join(TIMEOUT)

    def test_fresh_nonce_per_message(self):
        self._start_pipeline()
        self.plain_in.put(b"same")
        self.plain_in.put(b"same")
        a, b = self.cipher_q.get(timeout=TIMEOUT), self.cipher_q.get(timeout=TIMEOUT)
        self.assertEqual((a[0], b[0]), (0, 1))  # sequence numbers count up
        self.assertNotEqual(a[1], b[1])  # nonce
        self.assertNotEqual(a[2], b[2])  # ciphertext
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

    def _decrypt_items(self, items, key=None, on_violation=None):
        dec = DecryptionWorker(key or self.key, self.cipher_q, self.plain_out, on_violation)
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

    def _encrypt_many(self, msgs):
        self._start_pipeline()
        for m in msgs:
            self.plain_in.put(m)
        items = [self.cipher_q.get(timeout=TIMEOUT) for _ in msgs]
        self.plain_in.put(None)
        self.enc.join(TIMEOUT)
        self.cipher_q.get(timeout=TIMEOUT)  # forwarded None
        return items

    def _encrypt_one(self, msg=b"attack at dawn"):
        return self._encrypt_many([msg])[0]

    def test_tampered_ciphertext_dropped(self):
        seq, nonce, ct, tag = self._encrypt_one()
        bad = (seq, nonce, bytes([ct[0] ^ 1]) + ct[1:], tag)
        dec, out, err = self._decrypt_items([bad])
        self.assertEqual(out, [])
        self.assertEqual(dec.tamper_count, 1)
        self.assertIn("TAMPER ALERT", err)

    def test_tampered_tag_and_nonce_dropped(self):
        seq, nonce, ct, tag = self._encrypt_one()
        bad_tag = (seq, nonce, ct, bytes(16))
        bad_nonce = (seq, bytes(16), ct, tag)
        dec, out, _ = self._decrypt_items([bad_tag, bad_nonce])
        self.assertEqual((out, dec.tamper_count), ([], 2))

    def test_changed_sequence_number_fails_tag(self):
        # seq is EAX associated data: rewriting it on the wire breaks the tag.
        a, b = self._encrypt_many([b"first", b"second"])
        relabelled = (0, b[1], b[2], b[3])
        dec, out, err = self._decrypt_items([relabelled, a])
        self.assertEqual(out, [b"first"])
        self.assertEqual(dec.tamper_count, 1)
        self.assertFalse(dec.sequence_violation)

    def _assert_violation(self, items, expected_out):
        closed = []
        dec, out, err = self._decrypt_items(items, on_violation=lambda: closed.append(True))
        self.assertEqual(out, expected_out)
        self.assertTrue(dec.sequence_violation)
        self.assertEqual(closed, [True])
        self.assertIn("replayed, dropped or reordered", err)
        self.assertFalse(dec.is_alive())

    def test_replayed_record_closes_connection(self):
        a, b = self._encrypt_many([b"one", b"two"])
        self._assert_violation([a, b, b], [b"one", b"two"])

    def test_dropped_record_closes_connection(self):
        a, b, c = self._encrypt_many([b"one", b"two", b"three"])
        self._assert_violation([a, c, b], [b"one"])

    def test_reordered_records_close_connection(self):
        a, b = self._encrypt_many([b"one", b"two"])
        self._assert_violation([b, a], [])

    def test_failed_tag_is_fatal_on_live_connection(self):
        good, = self._encrypt_many([b"one"])
        bad = (good[0], good[1], good[2], bytes(16))
        closed = []
        dec, out, err = self._decrypt_items([bad, good], on_violation=lambda: closed.append(True))
        self.assertEqual((out, closed, dec.tamper_count), ([], [True], 1))
        self.assertFalse(dec.is_alive())

    def test_no_plaintext_hash_on_the_wire(self):
        from crypto_modules.hashing import sha256_digest
        item = self._encrypt_one(b"password123")
        self.assertEqual(len(item), 4)  # seq, nonce, ciphertext, tag: no digest field
        digest = sha256_digest(b"password123")
        self.assertNotIn(digest, repr(item))
        self.assertNotIn(bytes.fromhex(digest), b"".join(item[1:]))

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
