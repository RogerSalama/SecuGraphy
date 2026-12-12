import json
import os
import tempfile
import unittest

from crypto_modules import auth
from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.config import SALT_LEN
from crypto_modules.hashing import derive_key
from crypto_modules.key_directory import make_key_record, sign_key_record, verify_key_record


class TestAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # RSA keygen is slow: make the keys once for the whole class.
        cls.tmp = tempfile.TemporaryDirectory()
        cls._orig_data_dir = auth.DATA_DIR
        auth.DATA_DIR = cls.tmp.name
        cls.server_priv, cls.server_pub = generate_rsa_keypair()
        cls.alice_priv, cls.alice_pub = generate_rsa_keypair()
        cls._register("alice", "hunter2!!", cls.alice_pub)

    @classmethod
    def tearDownClass(cls):
        auth.DATA_DIR = cls._orig_data_dir
        cls.tmp.cleanup()

    @classmethod
    def _register(cls, username, password, public_pem=None):
        public_pem = public_pem or cls.alice_pub
        record = make_key_record(username, public_pem) if auth.is_valid_username(username) else {}
        sig = sign_key_record(cls.server_priv, record)
        auth.register_user(username, password, public_pem, record, sig)

    def _users(self):
        with open(os.path.join(self.tmp.name, "users.json"), encoding="utf-8") as f:
            return json.load(f)

    def test_register_writes_salted_pbkdf2_record(self):
        record = self._users()["alice"]
        salt = bytes.fromhex(record["salt"])
        self.assertEqual(len(salt), SALT_LEN)
        self.assertEqual(bytes.fromhex(record["hash"]), derive_key("hunter2!!", salt))
        self.assertNotIn("hunter2!!", json.dumps(self._users()))  # no plaintext password

    def test_register_stores_public_key_and_signed_record_only(self):
        pub, record, sig = auth.load_key_record("alice")
        self.assertEqual(pub, self.alice_pub)
        self.assertEqual(auth.load_public_key("alice"), self.alice_pub)
        self.assertTrue(verify_key_record(self.server_pub, "alice", pub, record, sig))
        # The server never stores a private key: there is nothing but users.json.
        self.assertEqual(os.listdir(self.tmp.name), ["users.json"])
        self.assertNotIn("PRIVATE", json.dumps(self._users()))

    def test_load_key_record_unknown_or_invalid_user(self):
        with self.assertRaises(FileNotFoundError):
            auth.load_key_record("nobody")
        with self.assertRaises(ValueError):
            auth.load_public_key("../alice")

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
            self._register("alice", "other-password")
        self.assertTrue(auth.verify_user("alice", "hunter2!!"))  # original untouched

    def test_invalid_usernames_rejected(self):
        for bad in ("", "../evil", "a/b", "a\\b", "c:x", "server", "x" * 33, "with space", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self._register(bad, "long-enough-pw")

    def test_short_password_rejected(self):
        for pwd in ("", "1234567", None):
            with self.subTest(pwd=pwd), self.assertRaises(ValueError):
                self._register("bob", pwd)
        self.assertFalse(auth.user_exists("bob"))

    def test_user_exists(self):
        self.assertTrue(auth.user_exists("alice"))
        self.assertFalse(auth.user_exists("nobody"))

    def test_same_password_different_hashes(self):
        self._register("carol", "hunter2!!")
        users = self._users()
        self.assertNotEqual(users["alice"]["salt"], users["carol"]["salt"])
        self.assertNotEqual(users["alice"]["hash"], users["carol"]["hash"])

    def test_change_password(self):
        self._register("dave", "old-password")
        with self.assertRaises(auth.WrongPasswordError):
            auth.change_password("dave", "not-the-password", "new-password")
        with self.assertRaises(ValueError):
            auth.change_password("dave", "old-password", "short")
        self.assertTrue(auth.verify_user("dave", "old-password"))
        auth.change_password("dave", "old-password", "new-password")
        self.assertTrue(auth.verify_user("dave", "new-password"))
        self.assertFalse(auth.verify_user("dave", "old-password"))
        self.assertEqual(auth.load_key_record("dave")[0], self.alice_pub)  # key untouched


if __name__ == "__main__":
    unittest.main()
