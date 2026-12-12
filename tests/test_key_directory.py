import unittest

from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.key_directory import (
    canonical_json,
    fingerprint,
    format_fingerprint,
    make_key_record,
    public_key_der,
    safety_code,
    sign_key_record,
    verify_key_record,
)


class TestKeyDirectory(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server_priv, cls.server_pub = generate_rsa_keypair()
        cls.alice_priv, cls.alice_pub = generate_rsa_keypair()
        cls.bob_priv, cls.bob_pub = generate_rsa_keypair()

    def _signed(self, username="alice", pub=None):
        record = make_key_record(username, pub or self.alice_pub, issued_at=1797000000)
        return record, sign_key_record(self.server_priv, record)

    def test_fingerprint_is_sha256_hex_and_ignores_pem_formatting(self):
        fp = fingerprint(self.alice_pub)
        self.assertEqual(len(fp), 64)
        int(fp, 16)
        reformatted = self.alice_pub.replace(b"\n", b"\r\n")
        self.assertEqual(fingerprint(reformatted), fp)
        self.assertNotEqual(fingerprint(self.bob_pub), fp)

    def test_format_fingerprint_groups_of_four(self):
        self.assertEqual(format_fingerprint("a1b2c3d4e5"), "a1b2 c3d4 e5")

    def test_public_key_der_rejects_private_and_garbage(self):
        with self.assertRaises(ValueError):
            public_key_der(self.alice_priv)
        with self.assertRaises(ValueError):
            public_key_der(b"not a key")
        small_priv, small_pub = generate_rsa_keypair(1024)
        with self.assertRaises(ValueError):
            public_key_der(small_pub)

    def test_canonical_json_is_order_independent(self):
        self.assertEqual(canonical_json({"b": 1, "a": [1, 2]}), canonical_json({"a": [1, 2], "b": 1}))
        self.assertEqual(canonical_json({"a": 1, "b": "x"}), b'{"a":1,"b":"x"}')

    def test_valid_record_verifies(self):
        record, sig = self._signed()
        self.assertTrue(verify_key_record(self.server_pub, "alice", self.alice_pub, record, sig))

    def test_record_for_other_name_or_key_rejected(self):
        record, sig = self._signed()
        # Mallory relays Alice's genuine record under Bob's name, or with her own key.
        self.assertFalse(verify_key_record(self.server_pub, "bob", self.alice_pub, record, sig))
        self.assertFalse(verify_key_record(self.server_pub, "alice", self.bob_pub, record, sig))

    def test_edited_record_or_foreign_signer_rejected(self):
        record, sig = self._signed()
        edited = dict(record, issued_at=record["issued_at"] + 1)
        self.assertFalse(verify_key_record(self.server_pub, "alice", self.alice_pub, edited, sig))
        forged = sign_key_record(self.bob_priv, record)
        self.assertFalse(verify_key_record(self.server_pub, "alice", self.alice_pub, record, forged))
        extra = dict(record, admin=True)
        self.assertFalse(verify_key_record(self.server_pub, "alice", self.alice_pub, extra,
                                           sign_key_record(self.server_priv, extra)))

    def test_malformed_inputs_return_false(self):
        record, sig = self._signed()
        for args in (("alice", self.alice_pub, None, sig),
                     ("alice", self.alice_pub, "record", sig),
                     ("alice", self.alice_pub, record, "sig"),
                     ("alice", b"garbage", record, sig),
                     ("alice", self.alice_pub, record, b"")):
            with self.subTest(args=args[2:]):
                self.assertFalse(verify_key_record(self.server_pub, *args))

    def test_safety_code_is_symmetric_and_key_dependent(self):
        fa, fb = fingerprint(self.alice_pub), fingerprint(self.bob_pub)
        code = safety_code(fa, fb)
        self.assertEqual(code, safety_code(fb, fa))
        self.assertRegex(code, r"^\d{5} \d{5} \d{5} \d{5}$")
        self.assertNotEqual(code, safety_code(fa, fingerprint(self.server_pub)))


if __name__ == "__main__":
    unittest.main()
