import base64
import json
import queue
import socket
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from io import StringIO

import server
from client import build_e2e_envelope, decrypt_e2e_envelope, recv_json, send_json
from crypto_modules import auth
from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.key_manager import generate_session_key, wrap_session_key
from worker import DecryptionWorker, EncryptionWorker

TIMEOUT = 5


class _TestClient:
    """Minimal headless client for E2EE integration testing over loopback sockets."""

    def __init__(self, host: str, port: int, server_pub_pem: bytes, username: str, password: str):
        self.username = username
        self.own_priv_pem = auth.load_user_private_key(username, password)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((host, port))
        self.sock_file = self.sock.makefile("rb")

        session_key = generate_session_key()
        wrapped = wrap_session_key(session_key, server_pub_pem)
        send_json(self.sock, {
            "type": "KEY_EXCHANGE",
            "encrypted_key": base64.b64encode(wrapped).decode("ascii"),
        })
        ready = recv_json(self.sock_file)
        assert ready and ready.get("type") == "READY"

        self.out_plain_q: queue.Queue = queue.Queue()
        self.out_cipher_q: queue.Queue = queue.Queue()
        self.in_cipher_q: queue.Queue = queue.Queue()
        self.in_plain_q: queue.Queue = queue.Queue()
        self.received: queue.Queue = queue.Queue()

        EncryptionWorker(session_key, self.out_plain_q, self.out_cipher_q).start()
        DecryptionWorker(session_key, self.in_cipher_q, self.in_plain_q).start()

        threading.Thread(target=self._sender, daemon=True).start()
        self.out_plain_q.put(
            json.dumps({"type": "AUTH", "username": username, "password": password}).encode("utf-8")
        )
        auth_resp = recv_json(self.sock_file)
        assert auth_resp and auth_resp.get("type") == "AUTH_OK"

        threading.Thread(target=self._receiver, daemon=True).start()
        threading.Thread(target=self._decoder, daemon=True).start()

    def _sender(self) -> None:
        while True:
            item = self.out_cipher_q.get()
            if item is None:
                break
            nonce, ciphertext, tag, digest = item
            try:
                send_json(self.sock, {
                    "type": "MSG",
                    "nonce": base64.b64encode(nonce).decode("ascii"),
                    "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
                    "tag": base64.b64encode(tag).decode("ascii"),
                    "sha256": digest,
                })
            except OSError:
                break

    def _receiver(self) -> None:
        while True:
            try:
                pkt = recv_json(self.sock_file)
            except OSError:
                break
            if pkt is None:
                break
            if pkt.get("type") == "MSG":
                self.in_cipher_q.put((
                    base64.b64decode(pkt["nonce"]),
                    base64.b64decode(pkt["ciphertext"]),
                    base64.b64decode(pkt["tag"]),
                    pkt["sha256"],
                ))

    def _decoder(self) -> None:
        while True:
            raw = self.in_plain_q.get()
            if raw is None:
                break
            self.received.put(json.loads(raw.decode("utf-8")))

    def send_ctrl(self, payload: dict) -> None:
        self.out_plain_q.put(json.dumps(payload).encode("utf-8"))

    def close(self) -> None:
        self.out_plain_q.put(None)
        self.out_cipher_q.put(None)
        self.in_cipher_q.put(None)
        self.in_plain_q.put(None)
        self.sock.close()


class TestEndToEndMessaging(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_keys_dir = auth.KEYS_DIR
        self.tmp = tempfile.TemporaryDirectory()
        auth.KEYS_DIR = self.tmp.name

        for user, pwd in (("alice", "pw-alice"), ("bob", "pw-bob"), ("charlie", "pw-charlie")):
            auth.register_user(user, pwd)

        self.server_priv_pem, self.server_pub_pem = generate_rsa_keypair()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen()
        self.port = self.srv.getsockname()[1]

        self._stop = False
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()
        self.clients: list[_TestClient] = []

    def _accept_loop(self) -> None:
        while not self._stop:
            try:
                conn, addr = self.srv.accept()
            except OSError:
                break
            threading.Thread(
                target=server.handle_client,
                args=(conn, addr, self.server_priv_pem),
                daemon=True,
            ).start()

    def tearDown(self) -> None:
        self._stop = True
        for c in self.clients:
            c.close()
        self.srv.close()
        with server.clients_lock:
            server.active_clients.clear()
        auth.KEYS_DIR = self._orig_keys_dir
        self.tmp.cleanup()

    def _connect(self, username: str, password: str) -> _TestClient:
        c = _TestClient("127.0.0.1", self.port, self.server_pub_pem, username, password)
        self.clients.append(c)
        return c

    def test_three_client_e2e_isolation_and_server_blindness(self) -> None:
        alice = self._connect("alice", "pw-alice")
        bob = self._connect("bob", "pw-bob")
        charlie = self._connect("charlie", "pw-charlie")

        secret_text = "meet at midnight - top secret"
        server_out = StringIO()

        with redirect_stdout(server_out):
            alice.send_ctrl({"type": "GET_PUBKEY", "username": "bob"})
            pubkey_pkt = alice.received.get(timeout=TIMEOUT)
            self.assertEqual(pubkey_pkt["type"], "PUBKEY")
            bob_pub_pem = base64.b64decode(pubkey_pkt["public_pem"])

            envelope = build_e2e_envelope("bob", secret_text, bob_pub_pem)
            alice.send_ctrl(envelope)

            relayed = bob.received.get(timeout=TIMEOUT)

        # Bob decrypts the exact message from Alice.
        self.assertEqual(relayed["type"], "E2E_MSG")
        sender, plaintext = decrypt_e2e_envelope(relayed, bob.own_priv_pem)
        self.assertEqual((sender, plaintext), ("alice", secret_text))

        # Charlie never receives anything.
        with self.assertRaises(queue.Empty):
            charlie.received.get(timeout=0.3)

        # Even if Charlie intercepts the raw E2E packet, Charlie cannot decrypt it.
        with self.assertRaises(ValueError):
            decrypt_e2e_envelope(relayed, charlie.own_priv_pem)

        # The server never logs or sees the plaintext.
        self.assertNotIn(secret_text, server_out.getvalue())
        self.assertIn("[RELAY] 'alice' -> 'bob'", server_out.getvalue())

    def test_list_users_and_offline_error(self) -> None:
        alice = self._connect("alice", "pw-alice")
        self._connect("bob", "pw-bob")

        alice.send_ctrl({"type": "LIST_USERS"})
        users_pkt = alice.received.get(timeout=TIMEOUT)
        self.assertEqual(users_pkt["type"], "USERS")
        self.assertEqual(users_pkt["users"], ["alice", "bob"])

        bob_pub = auth.load_public_key("bob")
        alice.send_ctrl(build_e2e_envelope("dave", "hello?", bob_pub))
        err_pkt = alice.received.get(timeout=TIMEOUT)
        self.assertEqual(err_pkt["type"], "ERROR")
        self.assertIn("dave", err_pkt["reason"])

    def test_tampered_e2e_envelope_rejected(self) -> None:
        bob_pub = auth.load_public_key("bob")
        bob_priv = auth.load_user_private_key("bob", "pw-bob")
        env = build_e2e_envelope("bob", "authentic message", bob_pub)
        env["from"] = "alice"

        ct = bytearray(base64.b64decode(env["ciphertext"]))
        ct[0] ^= 0xFF
        env["ciphertext"] = base64.b64encode(bytes(ct)).decode("ascii")

        with self.assertRaises(ValueError):
            decrypt_e2e_envelope(env, bob_priv)

    def test_duplicate_login_rejected(self) -> None:
        alice = self._connect("alice", "pw-alice")

        # Second connection with the same username should get AUTH_FAIL.
        sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock2.connect(("127.0.0.1", self.port))
        sock2_file = sock2.makefile("rb")
        try:
            sk2 = generate_session_key()
            send_json(sock2, {
                "type": "KEY_EXCHANGE",
                "encrypted_key": base64.b64encode(wrap_session_key(sk2, self.server_pub_pem)).decode("ascii"),
            })
            ready = recv_json(sock2_file)
            self.assertEqual(ready["type"], "READY")

            out_p, out_c = queue.Queue(), queue.Queue()
            enc = EncryptionWorker(sk2, out_p, out_c)
            enc.start()
            out_p.put(json.dumps({"type": "AUTH", "username": "alice", "password": "pw-alice"}).encode("utf-8"))
            nonce, ct, tag, digest = out_c.get(timeout=TIMEOUT)
            send_json(sock2, {
                "type": "MSG",
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "ciphertext": base64.b64encode(ct).decode("ascii"),
                "tag": base64.b64encode(tag).decode("ascii"),
                "sha256": digest,
            })
            out_p.put(None)
            enc.join(TIMEOUT)

            auth_resp = recv_json(sock2_file)
            self.assertEqual(auth_resp["type"], "AUTH_FAIL")
            self.assertIn("already logged in", auth_resp["reason"])
        finally:
            sock2.close()

        # Original alice session must still be active.
        alice.send_ctrl({"type": "LIST_USERS"})
        users_pkt = alice.received.get(timeout=TIMEOUT)
        self.assertEqual(users_pkt["users"], ["alice"])


if __name__ == "__main__":
    unittest.main()
