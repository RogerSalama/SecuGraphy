import os
import tempfile
import unittest

from crypto_modules.asymmetric import encrypt_rsa, generate_rsa_keypair
from crypto_modules.key_manager import (
    HEADER_LEN,
    generate_session_key,
    load_encrypted_private_key,
    save_encrypted_private_key,
    unwrap_session_key,
    wrap_session_key,
)


class TestSessionKey(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, cls.pub = generate_rsa_keypair()

    def test_session_key_is_16_random_bytes(self):
        k1, k2 = generate_session_key(), generate_session_key()
        self.assertEqual(len(k1), 16)
        self.assertNotEqual(k1, k2)

    def test_wrap_unwrap_round_trip(self):
        key = generate_session_key()
        wrapped = wrap_session_key(key, self.pub)
        self.assertNotEqual(wrapped, key)
        self.assertEqual(unwrap_session_key(wrapped, self.priv), key)

    def test_unwrap_rejects_wrong_length_key(self):
        # A malicious client can wrap any length it wants with the public key.
        with self.assertRaises(ValueError):
            unwrap_session_key(encrypt_rsa(self.pub, bytes(32)), self.priv)

    def test_unwrap_rejects_garbage(self):
        with self.assertRaises(ValueError):
            unwrap_session_key(os.urandom(256), self.priv)


class TestKeystore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, _ = generate_rsa_keypair()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "user_priv.enc")

    def tearDown(self):
        self.tmp.cleanup()

    def _read(self, path=None):
        with open(path or self.path, "rb") as f:
            return f.read()

    def _write(self, data):
        with open(self.path, "wb") as f:
            f.write(data)

    def test_save_load_round_trip(self):
        save_encrypted_private_key(self.path, self.priv, "hunter2")
        self.assertEqual(load_encrypted_private_key(self.path, "hunter2"), self.priv)

    def test_wrong_password_raises_value_error(self):
        save_encrypted_private_key(self.path, self.priv, "hunter2")
        with self.assertRaises(ValueError):
            load_encrypted_private_key(self.path, "wrong")

    def test_file_layout_and_no_plaintext(self):
        save_encrypted_private_key(self.path, self.priv, "hunter2")
        blob = self._read()
        self.assertEqual(len(blob), HEADER_LEN + len(self.priv))  # salt|nonce|tag|ciphertext
        self.assertNotIn(b"PRIVATE KEY", blob)

    def test_fresh_salt_each_save(self):
        other = os.path.join(self.tmp.name, "copy.enc")
        save_encrypted_private_key(self.path, self.priv, "hunter2")
        save_encrypted_private_key(other, self.priv, "hunter2")
        self.assertNotEqual(self._read()[:16], self._read(other)[:16])

    def test_tampered_file_rejected(self):
        save_encrypted_private_key(self.path, self.priv, "hunter2")
        blob = bytearray(self._read())
        blob[-1] ^= 1
        self._write(bytes(blob))
        with self.assertRaises(ValueError):
            load_encrypted_private_key(self.path, "hunter2")

    def test_truncated_file_rejected(self):
        self._write(b"too short")
        with self.assertRaises(ValueError):
            load_encrypted_private_key(self.path, "hunter2")


if __name__ == "__main__":
    unittest.main()
