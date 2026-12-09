import unittest

from crypto_modules.key_exchange import (
    derive_session_keys,
    import_peer_public,
    new_ephemeral,
    new_nonce,
    transcript_hash,
)
from Crypto.PublicKey import ECC


class TestKeyExchange(unittest.TestCase):
    def _handshake(self):
        c_priv, c_pub = new_ephemeral()
        s_priv, s_pub = new_ephemeral()
        cn, sn = new_nonce(), new_nonce()
        h = transcript_hash(c_pub, cn, s_pub, sn)
        return c_priv, c_pub, s_priv, s_pub, cn, sn, h

    def test_both_sides_derive_same_keys(self):
        c_priv, c_pub, s_priv, s_pub, cn, sn, h = self._handshake()
        client = derive_session_keys(c_priv, s_pub, cn, sn, h)
        server = derive_session_keys(s_priv, c_pub, cn, sn, h)
        self.assertEqual(client, server)
        k_c2s, k_s2c = client
        self.assertEqual((len(k_c2s), len(k_s2c)), (16, 16))
        self.assertNotEqual(k_c2s, k_s2c)

    def test_different_nonces_give_different_keys(self):
        c_priv, c_pub, s_priv, s_pub, cn, sn, h = self._handshake()
        a = derive_session_keys(c_priv, s_pub, cn, sn, h)
        sn2 = new_nonce()
        b = derive_session_keys(c_priv, s_pub, cn, sn2, transcript_hash(c_pub, cn, s_pub, sn2))
        self.assertNotEqual(a, b)

    def test_fresh_ephemerals_give_fresh_keys(self):
        a = self._handshake()
        b = self._handshake()
        self.assertNotEqual(derive_session_keys(a[0], a[3], a[4], a[5], a[6]),
                            derive_session_keys(b[0], b[3], b[4], b[5], b[6]))

    def test_transcript_binds_every_field(self):
        _, c_pub, _, s_pub, cn, sn, h = self._handshake()
        self.assertEqual(len(h), 32)
        self.assertNotEqual(h, transcript_hash(c_pub, sn, s_pub, cn))
        self.assertNotEqual(h, transcript_hash(s_pub, cn, c_pub, sn))
        # Moving a byte between fields must change the hash (length prefixes).
        self.assertNotEqual(transcript_hash(b"ab", b"c", b"", b""),
                            transcript_hash(b"a", b"bc", b"", b""))

    def test_rejects_bad_peer_keys(self):
        with self.assertRaises(ValueError):
            import_peer_public(b"garbage")
        other_curve = ECC.generate(curve="P-384").public_key().export_key(format="DER")
        with self.assertRaises(ValueError):
            import_peer_public(other_curve)
        priv = ECC.generate(curve="P-256").export_key(format="DER")
        with self.assertRaises(ValueError):
            import_peer_public(priv)

    def test_rejects_short_nonce(self):
        c_priv, _, _, s_pub, cn, sn, h = self._handshake()
        with self.assertRaises(ValueError):
            derive_session_keys(c_priv, s_pub, cn[:8], sn, h)


if __name__ == "__main__":
    unittest.main()
