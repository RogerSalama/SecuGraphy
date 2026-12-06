import hashlib
import unittest

from crypto_modules.config import PBKDF2_ITERATIONS
from crypto_modules.hashing import derive_key, sha256_digest, verify_sha256


class TestSha256(unittest.TestCase):
    def test_known_vector(self):
        # FIPS 180-2 test vector for "abc"
        self.assertEqual(sha256_digest(b"abc"),
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")

    def test_verify_accepts_match(self):
        self.assertTrue(verify_sha256(b"hello", sha256_digest(b"hello")))

    def test_verify_rejects_changed_data(self):
        self.assertFalse(verify_sha256(b"hellO", sha256_digest(b"hello")))

    def test_verify_rejects_malformed_digest(self):
        for bad in ("", "abc", "é" * 64, None, 123):
            self.assertFalse(verify_sha256(b"hello", bad))


class TestDeriveKey(unittest.TestCase):
    salt = b"0123456789abcdef"

    def test_matches_stdlib_pbkdf2_sha256(self):
        # Proves we use HMAC-SHA256 with 100k iterations (not the SHA-1 default).
        expected = hashlib.pbkdf2_hmac("sha256", b"secret", self.salt, PBKDF2_ITERATIONS, 16)
        self.assertEqual(derive_key("secret", self.salt), expected)

    def test_default_length_is_aes128(self):
        self.assertEqual(len(derive_key("secret", self.salt)), 16)

    def test_deterministic(self):
        self.assertEqual(derive_key("secret", self.salt), derive_key("secret", self.salt))

    def test_salt_and_password_change_key(self):
        base = derive_key("secret", self.salt)
        self.assertNotEqual(base, derive_key("secret", b"fedcba9876543210"))
        self.assertNotEqual(base, derive_key("Secret", self.salt))

    def test_non_latin_password(self):
        self.assertEqual(len(derive_key("كلمة السر", self.salt)), 16)


if __name__ == "__main__":
    unittest.main()
