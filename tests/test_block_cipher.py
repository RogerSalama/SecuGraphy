import unittest

from Crypto.Random import get_random_bytes

from crypto_modules.block_cipher import decrypt_aes, encrypt_aes
from crypto_modules.config import AES_NONCE_LEN, AES_TAG_LEN


class TestBlockCipher(unittest.TestCase):
    def setUp(self):
        self.key = get_random_bytes(16)
        self.msg = b"Hello everyone"

    def test_round_trip(self):
        self.assertEqual(decrypt_aes(self.key, *encrypt_aes(self.key, self.msg)), self.msg)

    def test_nonce_unique_per_message(self):
        n1, c1, t1 = encrypt_aes(self.key, self.msg)
        n2, c2, _ = encrypt_aes(self.key, self.msg)
        self.assertEqual(len(n1), AES_NONCE_LEN)
        self.assertEqual(len(t1), AES_TAG_LEN)
        self.assertNotEqual(n1, n2)
        self.assertNotEqual(c1, c2)

    def test_tampered_ciphertext_rejected(self):
        nonce, ct, tag = encrypt_aes(self.key, self.msg)
        tampered = bytes([ct[0] ^ 1]) + ct[1:]
        with self.assertRaises(ValueError):
            decrypt_aes(self.key, nonce, tampered, tag)

    def test_non_128_bit_keys_rejected(self):
        for n in (15, 24, 32):
            with self.assertRaises(ValueError):
                encrypt_aes(bytes(n), self.msg)
            with self.assertRaises(ValueError):
                decrypt_aes(bytes(n), bytes(16), b"x", bytes(16))

    def test_wrong_key_rejected(self):
        nonce, ct, tag = encrypt_aes(self.key, self.msg)
        with self.assertRaises(ValueError):
            decrypt_aes(get_random_bytes(16), nonce, ct, tag)

    def test_associated_data_must_match(self):
        nonce, ct, tag = encrypt_aes(self.key, self.msg, aad=b"\x00" * 7 + b"\x05")
        self.assertEqual(decrypt_aes(self.key, nonce, ct, tag, aad=b"\x00" * 7 + b"\x05"), self.msg)
        with self.assertRaises(ValueError):
            decrypt_aes(self.key, nonce, ct, tag, aad=b"\x00" * 7 + b"\x06")
        with self.assertRaises(ValueError):
            decrypt_aes(self.key, nonce, ct, tag)


if __name__ == "__main__":
    unittest.main()
