import unittest

from Crypto.Random import get_random_bytes

from crypto_modules.asymmetric import decrypt_rsa, encrypt_rsa, generate_rsa_keypair
from crypto_modules.config import RSA_KEY_BITS


class TestAsymmetric(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # RSA keygen is slow; generate once for the whole class.
        cls.priv, cls.pub = generate_rsa_keypair()
        cls.other_priv, _ = generate_rsa_keypair()
        cls.session_key = get_random_bytes(16)

    def test_pem_format(self):
        self.assertTrue(self.priv.startswith(b"-----BEGIN RSA PRIVATE KEY-----"))
        self.assertTrue(self.pub.startswith(b"-----BEGIN PUBLIC KEY-----"))

    def test_round_trip_session_key(self):
        ct = encrypt_rsa(self.pub, self.session_key)
        self.assertEqual(len(ct), RSA_KEY_BITS // 8)  # ciphertext = modulus size
        self.assertEqual(decrypt_rsa(self.priv, ct), self.session_key)

    def test_randomized_encryption(self):
        self.assertNotEqual(encrypt_rsa(self.pub, self.session_key), encrypt_rsa(self.pub, self.session_key))

    def test_wrong_private_key_rejected(self):
        ct = encrypt_rsa(self.pub, self.session_key)
        with self.assertRaises(ValueError):
            decrypt_rsa(self.other_priv, ct)

    def test_tampered_ciphertext_rejected(self):
        ct = encrypt_rsa(self.pub, self.session_key)
        with self.assertRaises(ValueError):
            decrypt_rsa(self.priv, bytes([ct[0] ^ 1]) + ct[1:])

    def test_public_key_cannot_decrypt(self):
        with self.assertRaises(TypeError):
            decrypt_rsa(self.pub, encrypt_rsa(self.pub, self.session_key))


if __name__ == "__main__":
    unittest.main()
