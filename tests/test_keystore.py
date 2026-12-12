import os
import tempfile
import unittest

from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.key_directory import fingerprint
from keystore import KEY_CHANGED, KEY_MATCH, KEY_NEW, ClientStore


class TestClientStore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.store = ClientStore("alice", cls.tmp.name)
        cls.priv, cls.pub = cls.store.create_identity("alice-password")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_identity_files_live_in_the_users_own_folder(self):
        folder = os.path.join(self.tmp.name, "alice")
        self.assertEqual(sorted(os.listdir(folder)), ["identity_priv.enc", "identity_pub.pem"])
        with open(os.path.join(folder, "identity_priv.enc"), "rb") as f:
            self.assertNotIn(b"PRIVATE KEY", f.read())  # encrypted at rest

    def test_load_identity_round_trip_and_wrong_password(self):
        self.assertEqual(self.store.load_identity("alice-password"), (self.priv, self.pub))
        with self.assertRaises(ValueError):
            self.store.load_identity("wrong-password")
        with self.assertRaises(FileNotFoundError):
            ClientStore("nobody", self.tmp.name).load_identity("whatever1")

    def test_create_identity_refuses_to_overwrite(self):
        with self.assertRaises(ValueError):
            self.store.create_identity("another-password")

    def test_rewrap_identity_changes_the_password(self):
        store = ClientStore("carol", self.tmp.name)
        priv, _ = store.create_identity("old-password")
        store.rewrap_identity("old-password", "new-password")
        self.assertEqual(store.load_identity("new-password")[0], priv)
        with self.assertRaises(ValueError):
            store.load_identity("old-password")
        store.delete_identity()
        self.assertFalse(store.has_identity())

    def test_server_pin(self):
        store = ClientStore("dave", self.tmp.name)
        _, server_pub = generate_rsa_keypair()
        self.assertIsNone(store.server_pin("10.0.0.5:9000"))
        store.pin_server("10.0.0.5:9000", server_pub)
        self.assertEqual(store.server_pin("10.0.0.5:9000"), server_pub)
        self.assertIsNone(store.server_pin("10.0.0.6:9000"))

    def test_peer_key_first_use_match_and_change(self):
        store = ClientStore("erin", self.tmp.name)
        _, bob_pub = generate_rsa_keypair()
        _, other_pub = generate_rsa_keypair()
        self.assertEqual(store.check_peer_key("bob", bob_pub), KEY_NEW)
        store.pin_peer_key("bob", bob_pub)
        self.assertEqual(store.check_peer_key("bob", bob_pub), KEY_MATCH)
        self.assertEqual(store.check_peer_key("bob", other_pub), KEY_CHANGED)
        self.assertEqual(store.known_keys()["bob"]["fingerprint"], fingerprint(bob_pub))
        store.pin_peer_key("bob", other_pub)  # what /trust does
        self.assertEqual(store.check_peer_key("bob", other_pub), KEY_MATCH)


if __name__ == "__main__":
    unittest.main()
