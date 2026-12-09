import json
import os
import tempfile
import unittest

from crypto_modules import auth
from crypto_modules.config import SALT_LEN
from crypto_modules.hashing import derive_key
from crypto_modules.key_manager import load_encrypted_private_key


class TestAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # RSA keygen is slow: register alice once for the whole class.
        cls.tmp = tempfile.TemporaryDirectory()
        cls._orig_keys_dir = auth.KEYS_DIR
        auth.KEYS_DIR = cls.tmp.name
        auth.register_user("alice", "hunter2!!")

    @classmethod
    def tearDownClass(cls):
        auth.KEYS_DIR = cls._orig_keys_dir
        cls.tmp.cleanup()

    def _path(self, name):
        return os.path.join(self.tmp.name, name)

    def _users(self):
        with open(self._path("users.json"), encoding="utf-8") as f:
            return json.load(f)

    def test_register_writes_salted_pbkdf2_record(self):
        record = self._users()["alice"]
        salt = bytes.fromhex(record["salt"])
        self.assertEqual(len(salt), SALT_LEN)
        self.assertEqual(bytes.fromhex(record["hash"]), derive_key("hunter2!!", salt))
        self.assertNotIn("hunter2!!", json.dumps(self._users()))  # no plaintext password

    def test_register_creates_key_files(self):
        with open(self._path("alice_pub.pem"), "rb") as f:
            self.assertTrue(f.read().startswith(b"-----BEGIN PUBLIC KEY-----"))
        priv = load_encrypted_private_key(self._path("alice_priv.enc"), "hunter2!!")
        self.assertTrue(priv.startswith(b"-----BEGIN RSA PRIVATE KEY-----"))

    def test_key_file_salt_differs_from_password_salt(self):
        with open(self._path("alice_priv.enc"), "rb") as f:
            file_salt = f.read()[:SALT_LEN]
        self.assertNotEqual(file_salt.hex(), self._users()["alice"]["salt"])

    def test_verify_correct_password(self):
        self.assertTrue(auth.verify_user("alice", "hunter2!!"))

    def test_verify_wrong_password(self):
        self.assertFalse(auth.verify_user("alice", "hunter3"))
        self.assertFalse(auth.verify_user("alice", ""))

    def test_verify_unknown_user(self):
        self.assertFalse(auth.verify_user("mallory", "hunter2!!"))

    def test_verify_malformed_input_from_network(self):
        for user, pwd in ((None, "x"), ("alice", None), (123, "x"), ("../alice", "hunter2!!")):
            self.assertFalse(auth.verify_user(user, pwd))

    def test_duplicate_registration_rejected(self):
        with self.assertRaises(ValueError):
            auth.register_user("alice", "other-password")
        self.assertTrue(auth.verify_user("alice", "hunter2!!"))  # original untouched

    def test_invalid_usernames_rejected(self):
        for bad in ("", "../evil", "a/b", "a\\b", "c:x", "server", "x" * 33, "with space"):
            with self.assertRaises(ValueError):
                auth.register_user(bad, "long-enough-pw")

    def test_short_password_rejected(self):
        for pwd in ("", "1234567"):
            with self.assertRaises(ValueError):
                auth.register_user("bob", pwd)
        self.assertFalse(auth.user_exists("bob"))

    def test_user_exists(self):
        self.assertTrue(auth.user_exists("alice"))
        self.assertFalse(auth.user_exists("nobody"))

    def test_same_password_different_hashes(self):
        auth.register_user("carol", "hunter2!!")
        users = self._users()
        self.assertNotEqual(users["alice"]["salt"], users["carol"]["salt"])
        self.assertNotEqual(users["alice"]["hash"], users["carol"]["hash"])


if __name__ == "__main__":
    unittest.main()
