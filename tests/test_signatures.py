import unittest

from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.signatures import sign_pss, verify_pss


class TestSignatures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.priv, cls.pub = generate_rsa_keypair()
        cls.other_priv, cls.other_pub = generate_rsa_keypair()

    def test_sign_and_verify(self):
        sig = sign_pss(self.priv, b"transcript")
        self.assertEqual(len(sig), 256)
        self.assertTrue(verify_pss(self.pub, b"transcript", sig))

    def test_signatures_are_randomized(self):
        a, b = sign_pss(self.priv, b"x"), sign_pss(self.priv, b"x")
        self.assertNotEqual(a, b)
        self.assertTrue(verify_pss(self.pub, b"x", a) and verify_pss(self.pub, b"x", b))

    def test_changed_data_fails(self):
        sig = sign_pss(self.priv, b"transcript")
        self.assertFalse(verify_pss(self.pub, b"transcripT", sig))

    def test_wrong_key_fails(self):
        sig = sign_pss(self.priv, b"transcript")
        self.assertFalse(verify_pss(self.other_pub, b"transcript", sig))

    def test_changed_signature_fails(self):
        sig = bytearray(sign_pss(self.priv, b"transcript"))
        sig[10] ^= 1
        self.assertFalse(verify_pss(self.pub, b"transcript", bytes(sig)))

    def test_malformed_input_returns_false(self):
        self.assertFalse(verify_pss(self.pub, b"data", b"short"))
        self.assertFalse(verify_pss(b"not a key", b"data", b"\x00" * 256))
        self.assertFalse(verify_pss(self.pub, b"data", None))

    def test_signing_with_public_key_rejected(self):
        with self.assertRaises(ValueError):
            sign_pss(self.pub, b"data")


if __name__ == "__main__":
    unittest.main()
