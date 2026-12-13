import base64
import json
import unittest

from crypto_modules import e2e
from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.block_cipher import encrypt_aes
from crypto_modules.e2e import (
    MAX_SKEW,
    MAX_TEXT,
    E2EError,
    E2EReceiver,
    E2ESender,
    ReplayError,
    TamperError,
    envelope_sender,
    sanitize_text,
)
from crypto_modules.key_manager import generate_session_key, wrap_session_key
from crypto_modules.signatures import sign_pss

NOW = 1_797_000_000


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class TestE2EEnvelope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.alice_priv, cls.alice_pub = generate_rsa_keypair()
        cls.bob_priv, cls.bob_pub = generate_rsa_keypair()
        cls.mallory_priv, cls.mallory_pub = generate_rsa_keypair()

    def setUp(self):
        self.alice = E2ESender("alice", self.alice_priv)
        self.bob_rx = E2EReceiver("bob", self.bob_priv)

    def _seal(self, text="hello bob", now=NOW):
        return self.alice.seal("bob", self.bob_pub, text, now=now)

    def _signed_with_inner(self, inner) -> dict:
        """A correctly signed envelope whose encrypted payload is `inner` (any JSON)."""
        env = self._seal()
        msg_key = generate_session_key()
        nonce, ct, tag = encrypt_aes(msg_key, json.dumps(inner).encode("utf-8"))
        env.update(wrapped_key=_b64(wrap_session_key(msg_key, self.bob_pub)),
                   nonce=_b64(nonce), ciphertext=_b64(ct), tag=_b64(tag))
        env["sig"] = _b64(sign_pss(self.alice_priv, e2e._signed_bytes(env)))
        return env

    def test_round_trip(self):
        env = self._seal("meet at 9")
        self.assertEqual(envelope_sender(env), "alice")
        self.assertEqual(self.bob_rx.open(env, self.alice_pub, now=NOW), ("alice", "meet at 9"))
        self.assertNotIn("sha256", json.dumps(env))
        self.assertEqual(set(env), set(e2e.SIGNED_FIELDS) | {"sig"})

    def test_every_signed_field_is_protected(self):
        for field in e2e.SIGNED_FIELDS:
            with self.subTest(field=field):
                env = self._seal()
                value = env[field]
                if isinstance(value, int):
                    env[field] = value + 1
                elif field == "to":
                    env[field] = "charlie"
                else:
                    env[field] = "x" + value[1:] if value[0] != "x" else "y" + value[1:]
                with self.assertRaises(E2EError):
                    E2EReceiver("bob", self.bob_priv).open(env, self.alice_pub, now=NOW)

    def test_ciphertext_bit_flip_is_tamper(self):
        env = self._seal()
        ct = bytearray(base64.b64decode(env["ciphertext"]))
        ct[0] ^= 0x01
        env["ciphertext"] = _b64(bytes(ct))
        with self.assertRaises(TamperError):
            self.bob_rx.open(env, self.alice_pub, now=NOW)

    def test_forged_sender_rejected(self):
        # Mallory writes "from": "alice" and signs with her own key.
        forged = E2ESender("alice", self.mallory_priv).seal("bob", self.bob_pub, "send me money", now=NOW)
        with self.assertRaises(TamperError):
            self.bob_rx.open(forged, self.alice_pub, now=NOW)

    def test_message_for_someone_else_rejected(self):
        env = self.alice.seal("charlie", self.bob_pub, "for charlie", now=NOW)
        with self.assertRaises(E2EError):
            self.bob_rx.open(env, self.alice_pub, now=NOW)

    def test_replay_rejected(self):
        env = self._seal()
        self.bob_rx.open(env, self.alice_pub, now=NOW)
        with self.assertRaises(ReplayError):
            self.bob_rx.open(env, self.alice_pub, now=NOW + 1)

    def test_reordered_message_rejected(self):
        first, second = self._seal("one"), self._seal("two")
        self.bob_rx.open(second, self.alice_pub, now=NOW)
        with self.assertRaises(ReplayError):
            self.bob_rx.open(first, self.alice_pub, now=NOW)

    def test_new_session_starts_its_own_counter(self):
        self.bob_rx.open(self._seal("a"), self.alice_pub, now=NOW)
        self.bob_rx.open(self._seal("b"), self.alice_pub, now=NOW)
        relogin = E2ESender("alice", self.alice_priv).seal("bob", self.bob_pub, "after re-login", now=NOW)
        self.assertEqual(relogin["counter"], 1)
        self.assertEqual(self.bob_rx.open(relogin, self.alice_pub, now=NOW)[1], "after re-login")

    def test_timestamp_window(self):
        for offset in (MAX_SKEW + 1, -(MAX_SKEW + 1)):
            with self.subTest(offset=offset), self.assertRaises(ReplayError):
                self.bob_rx.open(self._seal(now=NOW + offset), self.alice_pub, now=NOW)
        self.bob_rx.open(self._seal(now=NOW - MAX_SKEW), self.alice_pub, now=NOW)

    def test_failed_message_is_not_recorded(self):
        env = self._seal()
        broken = dict(env, sig=_b64(b"\x00" * 256))
        with self.assertRaises(TamperError):
            self.bob_rx.open(broken, self.alice_pub, now=NOW)
        self.assertEqual(self.bob_rx.open(env, self.alice_pub, now=NOW)[1], "hello bob")

    def test_old_message_ids_are_forgotten(self):
        self.bob_rx.open(self._seal(now=NOW), self.alice_pub, now=NOW)
        self.bob_rx.open(self._seal(now=NOW + 2 * MAX_SKEW), self.alice_pub, now=NOW + 2 * MAX_SKEW)
        self.assertEqual(len(self.bob_rx._seen_ids), 1)

    def test_malformed_envelopes_raise_e2e_error(self):
        good = self._seal()
        bad = [
            {k: v for k, v in good.items() if k != "sig"},
            {k: v for k, v in good.items() if k != "counter"},
            dict(good, counter=True),
            dict(good, counter=0),
            dict(good, ts="now"),
            dict(good, sig="not base64!"),
            dict(good, type="MSG"),
            dict(good, session=None),
            "not a dict",
        ]
        for env in bad:
            with self.subTest(env=str(env)[:40]), self.assertRaises(E2EError):
                E2EReceiver("bob", self.bob_priv).open(env, self.alice_pub, now=NOW)
        with self.assertRaises(E2EError):
            envelope_sender({"from": 7})

    def test_malformed_signed_inner_payload_raises_e2e_error(self):
        # A genuine sender controls the inner JSON; nothing in it may crash the receiver.
        for inner in ({"text": 42}, {"text": None}, {"text": ["a"]}, {}, ["text", "hi"], "just a string"):
            with self.subTest(inner=inner), self.assertRaises(E2EError):
                E2EReceiver("bob", self.bob_priv).open(self._signed_with_inner(inner), self.alice_pub, now=NOW)

    def test_control_characters_stripped_and_length_capped(self):
        sneaky = "hi\n[SERVER] alice was kicked\x1b[2J\r\x07"
        env = self._seal(sneaky)
        _, shown = self.bob_rx.open(env, self.alice_pub, now=NOW)
        self.assertEqual(shown, "hi[SERVER] alice was kicked[2J")
        long_env = self._signed_with_inner({"text": "a" * (MAX_TEXT + 500)})
        _, shown = self.bob_rx.open(long_env, self.alice_pub, now=NOW)
        self.assertEqual(len(shown), MAX_TEXT)
        self.assertEqual(sanitize_text("مرحبا\tbob"), "مرحباbob")

    def test_sender_refuses_empty_or_too_long_text(self):
        for text in ("", "a" * (MAX_TEXT + 1), None):
            with self.subTest(n=None if text is None else len(text)), self.assertRaises(E2EError):
                self.alice.seal("bob", self.bob_pub, text)

    def test_counter_increases_per_message(self):
        counters = [self._seal()["counter"] for _ in range(3)]
        self.assertEqual(counters, [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
