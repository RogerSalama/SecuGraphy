import base64
import json
import queue
import socket
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

import server
from client import (
    HandshakeError,
    build_auth,
    build_register,
    check_pubkey_packet,
    check_register_ok,
    fetch_server_key,
    fetch_server_key_once,
    perform_handshake,
)
from protocol import b64e, packet_to_record, record_to_packet, recv_json, send_json
from crypto_modules import auth
from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.e2e import E2EError, E2EReceiver, E2ESender, ReplayError
from crypto_modules.key_directory import make_key_record, sign_key_record
from worker import DecryptionWorker, EncryptionWorker

TIMEOUT = 5


def _register_direct(server_priv_pem: bytes, username: str, password: str) -> tuple[bytes, bytes]:
    """Registers a user straight into the server's store, as a REGISTER would.

    Returns the user's (private_pem, public_pem); tests hold the private key the
    way a real client's keystore would."""
    priv_pem, pub_pem = generate_rsa_keypair()
    record = make_key_record(username, pub_pem)
    auth.register_user(username, password, pub_pem, record, sign_key_record(server_priv_pem, record))
    return priv_pem, pub_pem


class _RecordingSocket:
    """Wraps a socket and keeps a copy of every sendall() payload."""

    def __init__(self, sock: socket.socket):
        self.sock = sock
        self.sent: list[bytes] = []

    def sendall(self, data: bytes) -> None:
        self.sent.append(data)
        self.sock.sendall(data)


class _TestClient:
    """Minimal headless client for E2EE integration testing over loopback sockets."""

    def __init__(self, host: str, port: int, server_pub_pem: bytes, username: str, password: str,
                 priv_pem: bytes):
        self.username = username
        self.own_priv_pem = priv_pem
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.connect((host, port))
        self.sock_file = self.sock.makefile("rb")

        k_c2s, k_s2c, h = perform_handshake(self.sock, self.sock_file, server_pub_pem)

        self.out_plain_q: queue.Queue = queue.Queue()
        self.out_cipher_q: queue.Queue = queue.Queue()
        self.in_cipher_q: queue.Queue = queue.Queue()
        self.in_plain_q: queue.Queue = queue.Queue()
        self.received: queue.Queue = queue.Queue()

        EncryptionWorker(k_c2s, self.out_plain_q, self.out_cipher_q).start()
        DecryptionWorker(k_s2c, self.in_cipher_q, self.in_plain_q).start()

        threading.Thread(target=self._sender, daemon=True).start()
        threading.Thread(target=self._receiver, daemon=True).start()
        threading.Thread(target=self._decoder, daemon=True).start()

        self.send_ctrl(build_auth(username, password, self.own_priv_pem, h))
        auth_resp = self.received.get(timeout=TIMEOUT)
        assert auth_resp.get("type") == "AUTH_OK", auth_resp

    def _sender(self) -> None:
        while True:
            item = self.out_cipher_q.get()
            if item is None:
                break
            try:
                send_json(self.sock, record_to_packet(item))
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
                self.in_cipher_q.put(packet_to_record(pkt))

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
        self._orig_data_dir = auth.DATA_DIR
        self.tmp = tempfile.TemporaryDirectory()
        auth.DATA_DIR = self.tmp.name

        self.server_priv_pem, self.server_pub_pem = generate_rsa_keypair()
        self.keys: dict[str, tuple[bytes, bytes]] = {}
        for user, pwd in (("alice", "pw-alice"), ("bob", "pw-bob-123"), ("charlie", "pw-charlie")):
            self.keys[user] = _register_direct(self.server_priv_pem, user, pwd)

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
        server.login_throttle.reset()
        auth.DATA_DIR = self._orig_data_dir
        self.tmp.cleanup()

    def _connect(self, username: str, password: str) -> _TestClient:
        c = _TestClient("127.0.0.1", self.port, self.server_pub_pem, username, password,
                        self.keys[username][0])
        self.clients.append(c)
        return c

    def test_three_client_e2e_isolation_and_server_blindness(self) -> None:
        alice = self._connect("alice", "pw-alice")
        bob = self._connect("bob", "pw-bob-123")
        charlie = self._connect("charlie", "pw-charlie")

        secret_text = "meet at midnight - top secret"
        server_out = StringIO()

        with redirect_stdout(server_out):
            alice.send_ctrl({"type": "GET_PUBKEY", "username": "bob"})
            pubkey_pkt = alice.received.get(timeout=TIMEOUT)
            self.assertEqual(pubkey_pkt["type"], "PUBKEY")
            bob_pub_pem = base64.b64decode(pubkey_pkt["public_pem"])

            envelope = E2ESender("alice", self.keys["alice"][0]).seal("bob", bob_pub_pem, secret_text)
            alice.send_ctrl(envelope)

            relayed = bob.received.get(timeout=TIMEOUT)

        # The server forwards the signed envelope exactly as Alice built it.
        self.assertEqual(relayed, envelope)
        # Bob checks Alice's signature and decrypts the exact message.
        bob_rx = E2EReceiver("bob", bob.own_priv_pem)
        self.assertEqual(bob_rx.open(relayed, self.keys["alice"][1]), ("alice", secret_text))

        # Charlie never receives anything.
        with self.assertRaises(queue.Empty):
            charlie.received.get(timeout=0.3)

        # Even if Charlie intercepts the raw E2E packet, Charlie cannot use it.
        with self.assertRaises(E2EError):
            E2EReceiver("charlie", charlie.own_priv_pem).open(relayed, self.keys["alice"][1])

        # The server logs only metadata: no plaintext, no ciphertext, no wrapped key.
        log = server_out.getvalue()
        self.assertNotIn(secret_text, log)
        self.assertNotIn(envelope["ciphertext"], log)
        self.assertNotIn(envelope["wrapped_key"], log)
        self.assertIn("[RELAY] 'alice' -> 'bob' (", log)

    def test_list_users_and_offline_error(self) -> None:
        alice = self._connect("alice", "pw-alice")
        self._connect("bob", "pw-bob-123")

        alice.send_ctrl({"type": "LIST_USERS"})
        users_pkt = alice.received.get(timeout=TIMEOUT)
        self.assertEqual(users_pkt["type"], "USERS")
        self.assertEqual(users_pkt["users"], ["alice", "bob"])

        alice.send_ctrl(E2ESender("alice", self.keys["alice"][0]).seal("dave", self.keys["bob"][1], "hello?"))
        err_pkt = alice.received.get(timeout=TIMEOUT)
        self.assertEqual(err_pkt["type"], "ERROR")
        self.assertIn("dave", err_pkt["reason"])

    def test_server_drops_envelope_with_spoofed_sender(self) -> None:
        # Alice builds a message that claims to come from Bob. The server refuses it
        # because she is not logged in as Bob (and Charlie could not verify it anyway).
        alice = self._connect("alice", "pw-alice")
        charlie = self._connect("charlie", "pw-charlie")
        forged = E2ESender("bob", self.keys["alice"][0]).seal("charlie", self.keys["charlie"][1], "hi, it's bob")
        with redirect_stdout(StringIO()) as out:
            alice.send_ctrl(forged)
            err_pkt = alice.received.get(timeout=TIMEOUT)
        self.assertEqual(err_pkt["type"], "ERROR")
        self.assertIn("does not match your login", err_pkt["reason"])
        self.assertIn("[SPOOF] 'alice'", out.getvalue())
        with self.assertRaises(queue.Empty):
            charlie.received.get(timeout=0.3)

    def test_replayed_envelope_through_server_is_dropped_by_recipient(self) -> None:
        # Whoever resends an envelope (a malicious server, or a sender's client) gets
        # it delivered twice, but Bob accepts it only once.
        alice = self._connect("alice", "pw-alice")
        bob = self._connect("bob", "pw-bob-123")
        env = E2ESender("alice", self.keys["alice"][0]).seal("bob", self.keys["bob"][1], "pay 10 EGP")
        with redirect_stdout(StringIO()):
            alice.send_ctrl(env)
            alice.send_ctrl(env)
            first = bob.received.get(timeout=TIMEOUT)
            second = bob.received.get(timeout=TIMEOUT)
        bob_rx = E2EReceiver("bob", self.keys["bob"][0])
        self.assertEqual(bob_rx.open(first, self.keys["alice"][1])[1], "pay 10 EGP")
        with self.assertRaises(ReplayError):
            bob_rx.open(second, self.keys["alice"][1])

    def _raw_login(self, username: str, password: str, server_pub_pem=None, priv_pem=None):
        """Handshakes and sends one AUTH on a fresh socket.

        Returns (sock, sock_file, k_s2c, hello_line, auth_line) so tests can read
        the reply or replay the captured lines.
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        sock.connect(("127.0.0.1", self.port))
        sock_file = sock.makefile("rb")
        wire = _RecordingSocket(sock)  # records exactly what goes on the wire
        k_c2s, k_s2c, h = perform_handshake(wire, sock_file, server_pub_pem or self.server_pub_pem)
        priv = priv_pem or self.keys[username][0]
        out_p, out_c = queue.Queue(), queue.Queue()
        enc = EncryptionWorker(k_c2s, out_p, out_c)
        enc.start()
        out_p.put(json.dumps(build_auth(username, password, priv, h)).encode("utf-8"))
        send_json(wire, record_to_packet(out_c.get(timeout=TIMEOUT)))
        out_p.put(None)
        enc.join(TIMEOUT)
        return sock, sock_file, k_s2c, wire.sent[0], wire.sent[1]

    def _read_reply(self, sock_file, k_s2c) -> dict | None:
        """Decrypts the first record the server sends, or None if it closed/sent nothing valid."""
        try:
            pkt = recv_json(sock_file)
        except OSError:
            return None
        if pkt is None:
            return None
        in_c, in_p = queue.Queue(), queue.Queue()
        dec = DecryptionWorker(k_s2c, in_c, in_p)
        dec.start()
        in_c.put(packet_to_record(pkt))
        in_c.put(None)
        raw = in_p.get(timeout=TIMEOUT)
        return json.loads(raw.decode("utf-8")) if raw is not None else None

    def test_duplicate_login_rejected(self) -> None:
        alice = self._connect("alice", "pw-alice")

        # Second connection with the same username should get AUTH_FAIL.
        sock2, sock2_file, k_s2c, _, _ = self._raw_login("alice", "pw-alice")
        try:
            auth_resp = self._read_reply(sock2_file, k_s2c)
            self.assertEqual(auth_resp["type"], "AUTH_FAIL")
            self.assertIn("already logged in", auth_resp["reason"])
        finally:
            sock2.close()

        # Original alice session must still be active.
        alice.send_ctrl({"type": "LIST_USERS"})
        users_pkt = alice.received.get(timeout=TIMEOUT)
        self.assertEqual(users_pkt["users"], ["alice"])

    def test_replayed_login_is_rejected(self) -> None:
        # Record a real login's HELLO and AUTH lines, then replay them on a new connection.
        sock, sock_file, k_s2c, hello_line, auth_line = self._raw_login("alice", "pw-alice")
        self.assertEqual(self._read_reply(sock_file, k_s2c)["type"], "AUTH_OK")
        sock_file.close()
        sock.close()
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:  # wait until the server notices the real user left
            with server.clients_lock:
                if "alice" not in server.active_clients:
                    break
            time.sleep(0.02)
        with server.clients_lock:
            self.assertNotIn("alice", server.active_clients)

        replay = socket.create_connection(("127.0.0.1", self.port), timeout=TIMEOUT)
        replay_file = replay.makefile("rb")
        try:
            with redirect_stderr(StringIO()) as err:
                replay.sendall(hello_line)
                server_hello = recv_json(replay_file)
                self.assertEqual(server_hello["type"], "SERVER_HELLO")  # fresh server_eph
                replay.sendall(auth_line)
                # The server cannot decrypt the old AUTH under the new keys: no AUTH_OK, just a close.
                try:
                    reply = recv_json(replay_file)
                except OSError:
                    reply = None
            self.assertIsNone(reply)
            self.assertIn("TAMPER ALERT", err.getvalue())
            with server.clients_lock:
                self.assertNotIn("alice", server.active_clients)
        finally:
            replay.close()

    def test_client_refuses_wrong_server_key(self) -> None:
        _, impostor_pub = generate_rsa_keypair()
        with self.assertRaises(HandshakeError):
            self._raw_login("alice", "pw-alice", server_pub_pem=impostor_pub)

    def test_correct_password_with_wrong_user_key_rejected(self) -> None:
        bob_priv = self.keys["bob"][0]
        with redirect_stdout(StringIO()):
            sock, sock_file, k_s2c, _, _ = self._raw_login("alice", "pw-alice", priv_pem=bob_priv)
            try:
                reply = self._read_reply(sock_file, k_s2c)
            finally:
                sock.close()
        self.assertEqual(reply["type"], "AUTH_FAIL")


    def _assert_closed_by_server(self, sock: socket.socket) -> None:
        sock.settimeout(TIMEOUT)
        try:
            data = sock.recv(1024)
        except ConnectionResetError:
            data = b""
        self.assertEqual(data, b"")

    def test_oversized_line_closes_connection(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=TIMEOUT)
        try:
            with redirect_stdout(StringIO()) as out:
                try:
                    sock.sendall(b"x" * (1024 * 1024))
                except OSError:
                    pass  # the server may close while we are still sending
                self._assert_closed_by_server(sock)
            self.assertIn("ProtocolError", out.getvalue())
        finally:
            sock.close()

    def test_idle_unauthenticated_connection_dropped(self) -> None:
        orig = server.AUTH_TIMEOUT
        server.AUTH_TIMEOUT = 0.5
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=TIMEOUT)
        try:
            with redirect_stdout(StringIO()) as out:
                self._assert_closed_by_server(sock)
            self.assertIn("timed out", out.getvalue())
        finally:
            server.AUTH_TIMEOUT = orig
            sock.close()

    def test_repeated_wrong_passwords_are_throttled(self) -> None:
        priv = self.keys["alice"][0]
        reasons = []
        with redirect_stdout(StringIO()):
            for _ in range(server.MAX_FAILED_LOGINS + 1):
                sock, sock_file, k_s2c, _, _ = self._raw_login("alice", "wrong-password", priv_pem=priv)
                try:
                    reasons.append(self._read_reply(sock_file, k_s2c)["reason"])
                finally:
                    sock_file.close()
                    sock.close()
            # Even the right password is refused, unchecked, during the lockout.
            sock, sock_file, k_s2c, _, _ = self._raw_login("alice", "pw-alice")
            try:
                locked = self._read_reply(sock_file, k_s2c)
            finally:
                sock_file.close()
                sock.close()
        self.assertEqual(reasons[:server.MAX_FAILED_LOGINS], ["Invalid credentials"] * server.MAX_FAILED_LOGINS)
        self.assertIn("Too many failed logins", reasons[-1])
        self.assertEqual(locked["type"], "AUTH_FAIL")
        self.assertIn("Too many failed logins", locked["reason"])


if __name__ == "__main__":
    unittest.main()


class _RawSession:
    """A logged-in connection driven by hand, so tests can capture, replay or
    reflect individual wire lines. Uses the real handshake and record layer."""

    def __init__(self, port: int, server_pub_pem: bytes, username: str, password: str, priv: bytes):
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
        self.sock_file = self.sock.makefile("rb")
        self.wire = _RecordingSocket(self.sock)
        k_c2s, k_s2c, h = perform_handshake(self.wire, self.sock_file, server_pub_pem)
        self._out_p, self._out_c = queue.Queue(), queue.Queue()
        self._in_c, self._in_p = queue.Queue(), queue.Queue()
        EncryptionWorker(k_c2s, self._out_p, self._out_c).start()
        DecryptionWorker(k_s2c, self._in_c, self._in_p).start()
        self.received_lines: list[bytes] = []
        self.send(build_auth(username, password, priv, h))
        reply = self.read()
        assert reply is not None and reply["type"] == "AUTH_OK", reply

    def send(self, payload: dict) -> bytes:
        """Encrypts and sends one control packet; returns the exact line sent."""
        self._out_p.put(json.dumps(payload).encode("utf-8"))
        send_json(self.wire, record_to_packet(self._out_c.get(timeout=TIMEOUT)))
        return self.wire.sent[-1]

    def send_line(self, line: bytes) -> None:
        self.sock.sendall(line)

    def read(self) -> dict | None:
        """Reads and decrypts the next server record, keeping the raw line."""
        line = self.sock_file.readline()
        if not line:
            return None
        self.received_lines.append(line)
        self._in_c.put(packet_to_record(json.loads(line)))
        raw = self._in_p.get(timeout=TIMEOUT)
        return json.loads(raw.decode("utf-8")) if raw is not None else None

    def close(self) -> None:
        self._out_p.put(None)
        self._in_c.put(None)
        self.sock_file.close()
        self.sock.close()


class TestRecordLayerOnLiveConnection(unittest.TestCase):
    """Phase 1 record-layer attacks against a real server socket (fix plan, Phase 4)."""

    # Same in-process server fixture as TestEndToEndMessaging, without rerunning its tests.
    setUp = TestEndToEndMessaging.setUp
    tearDown = TestEndToEndMessaging.tearDown
    _accept_loop = TestEndToEndMessaging._accept_loop

    def _session(self, username="alice", password="pw-alice") -> _RawSession:
        s = _RawSession(self.port, self.server_pub_pem, username, password, self.keys[username][0])
        self.addCleanup(s.close)
        return s

    def _wait_logged_out(self, username: str) -> None:
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            with server.clients_lock:
                if username not in server.active_clients:
                    return
            time.sleep(0.02)
        self.fail(f"server did not drop '{username}'")

    def _assert_server_closed(self, session: _RawSession) -> None:
        try:
            line = session.sock_file.readline()
        except OSError:
            line = b""
        self.assertEqual(line, b"")

    def test_replayed_record_in_live_session_closes_connection(self) -> None:
        s = self._session()
        list_line = s.send({"type": "LIST_USERS"})
        self.assertEqual(s.read()["type"], "USERS")
        with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()):
            s.send_line(list_line)  # same record again: authentic, but an old seq
            self._assert_server_closed(s)
            self._wait_logged_out("alice")
        self.assertIn("TAMPER ALERT", err.getvalue())

    def test_reflected_record_fails_authentication(self) -> None:
        s = self._session()
        # Client records so far: AUTH (seq 0). Server records: AUTH_OK (seq 0).
        s.send({"type": "LIST_USERS"})  # client seq 1 -> server reply seq 1
        s.read()
        s.send({"type": "LIST_USERS"})  # client seq 2 -> server reply seq 2
        s.read()
        # The server's seq-2 record has exactly the seq the server expects next from
        # the client, so only the separate per-direction key stops it.
        reflected = s.received_lines[-1]
        self.assertEqual(json.loads(reflected)["seq"], 2)
        with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()):
            s.send_line(reflected)
            self._assert_server_closed(s)
            self._wait_logged_out("alice")
        self.assertIn("AES-EAX authentication failed", err.getvalue())

    def test_wire_carries_no_plaintext_hash(self) -> None:
        s = self._session()
        msg = {"type": "LIST_USERS"}
        first = json.loads(s.send(msg))
        s.read()
        second = json.loads(s.send(msg))
        s.read()
        auth_line = s.wire.sent[1]  # [0] is HELLO, [1] is AUTH
        for pkt in (json.loads(auth_line), first, second):
            self.assertEqual(set(pkt), {"type", "seq", "nonce", "ciphertext", "tag"})
        # The same plaintext twice gives unrelated records: nothing depends only on it.
        for field in ("nonce", "ciphertext", "tag"):
            self.assertNotEqual(first[field], second[field])
        self.assertNotIn(b"pw-alice", b"".join(s.wire.sent))


class TestRegistrationAndKeyDirectory(unittest.TestCase):
    """Phase 2: server key fetch, registration over the network, signed key records."""

    setUp = TestEndToEndMessaging.setUp
    tearDown = TestEndToEndMessaging.tearDown
    _accept_loop = TestEndToEndMessaging._accept_loop
    _connect = TestEndToEndMessaging._connect
    _read_reply = TestEndToEndMessaging._read_reply

    def _send_first(self, build) -> tuple:
        """Handshakes, then sends build(h) as the first encrypted packet. Returns (sock, sock_file, k_s2c)."""
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=TIMEOUT)
        self.addCleanup(sock.close)
        sock_file = sock.makefile("rb")
        self.addCleanup(sock_file.close)
        k_c2s, k_s2c, h = perform_handshake(sock, sock_file, self.server_pub_pem)
        out_p, out_c = queue.Queue(), queue.Queue()
        EncryptionWorker(k_c2s, out_p, out_c).start()
        out_p.put(json.dumps(build(h)).encode("utf-8"))
        send_json(sock, record_to_packet(out_c.get(timeout=TIMEOUT)))
        out_p.put(None)
        return sock, sock_file, k_s2c

    def _register(self, username, password, priv, pub, sign_with=None) -> dict:
        with redirect_stdout(StringIO()):
            sock, sock_file, k_s2c = self._send_first(
                lambda h: build_register(username, password, sign_with or priv, pub, h))
            return self._read_reply(sock_file, k_s2c)

    def test_unpinned_client_can_fetch_server_key_then_handshake(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=TIMEOUT)
        sock_file = sock.makefile("rb")
        try:
            offered = fetch_server_key(sock, sock_file)
            self.assertEqual(offered, self.server_pub_pem)
            # The same connection continues with the normal signed handshake.
            k_c2s, k_s2c, h = perform_handshake(sock, sock_file, offered)
            self.assertEqual(len(h), 32)
        finally:
            sock_file.close()
            sock.close()

    def test_key_fetch_connection_is_closed_at_once(self):
        """The key-fetch connection must end as soon as the key arrives, not linger
        until the server's AUTH_TIMEOUT while the user compares fingerprints."""
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        seen = {}

        def stub_server():
            conn, _ = listener.accept()
            with conn, conn.makefile("rb") as f:
                seen["request"] = recv_json(f)
                send_json(conn, {"type": "SERVER_KEY", "public_pem": b64e(self.server_pub_pem)})
                conn.settimeout(2)
                try:
                    seen["after"] = conn.recv(1)          # b"" means the client closed
                except socket.timeout:
                    seen["after"] = "still open"

        t = threading.Thread(target=stub_server, daemon=True)
        t.start()
        offered = fetch_server_key_once("127.0.0.1", port)
        t.join(timeout=5)
        self.assertEqual(offered, self.server_pub_pem)
        self.assertEqual(seen["request"], {"type": "GET_SERVER_KEY"})
        self.assertEqual(seen["after"], b"")

    def test_register_over_network_logs_in_and_publishes_signed_key(self):
        dave_priv, dave_pub = generate_rsa_keypair()
        reply = self._register("dave", "pw-dave-123", dave_priv, dave_pub)
        self.assertEqual(reply["type"], "REGISTER_OK")
        record = check_register_ok(reply, self.server_pub_pem, "dave", dave_pub)
        self.assertEqual(record["username"], "dave")
        with server.clients_lock:
            self.assertIn("dave", server.active_clients)  # registering also logs in
        self.assertTrue(auth.verify_user("dave", "pw-dave-123"))
        self.assertEqual(auth.load_public_key("dave"), dave_pub)

        alice = self._connect("alice", "pw-alice")
        alice.send_ctrl({"type": "GET_PUBKEY", "username": "dave"})
        pkt = alice.received.get(timeout=TIMEOUT)
        self.assertEqual(check_pubkey_packet(pkt, self.server_pub_pem), ("dave", dave_pub))

    def test_register_without_matching_private_key_rejected(self):
        # Registering someone else's public key fails: the signature proves possession.
        _, victim_pub = generate_rsa_keypair()
        mallory_priv, _ = generate_rsa_keypair()
        reply = self._register("mallory", "pw-mallory", mallory_priv, victim_pub)
        self.assertEqual(reply["type"], "AUTH_FAIL")
        self.assertIn("Signature", reply["reason"])
        self.assertFalse(auth.user_exists("mallory"))

    def test_register_taken_name_or_bad_input_rejected(self):
        priv, pub = generate_rsa_keypair()
        for username, password in (("bob", "pw-new-bob"), ("../x", "pw-long-enough"), ("eve", "short")):
            with self.subTest(username=username):
                reply = self._register(username, password, priv, pub)
                self.assertEqual(reply["type"], "AUTH_FAIL")
        self.assertEqual(auth.load_public_key("bob"), self.keys["bob"][1])  # untouched
        self.assertFalse(auth.user_exists("eve"))

    def test_client_rejects_swapped_key_or_record(self):
        alice = self._connect("alice", "pw-alice")
        alice.send_ctrl({"type": "GET_PUBKEY", "username": "bob"})
        pkt = alice.received.get(timeout=TIMEOUT)
        self.assertEqual(pkt["type"], "PUBKEY")
        self.assertEqual(check_pubkey_packet(pkt, self.server_pub_pem), ("bob", self.keys["bob"][1]))

        charlie_pub = self.keys["charlie"][1]
        swapped_key = dict(pkt, public_pem=b64e(charlie_pub))
        renamed = dict(pkt, username="charlie")
        no_record = {k: v for k, v in pkt.items() if k not in ("record", "record_sig")}
        _, impostor_pub = generate_rsa_keypair()
        for bad in (swapped_key, renamed, no_record):
            with self.subTest(bad=sorted(bad)), self.assertRaises(ValueError):
                check_pubkey_packet(bad, self.server_pub_pem)
        with self.assertRaises(ValueError):  # a record checked against the wrong server key
            check_pubkey_packet(pkt, impostor_pub)

    def test_passwd_changes_password_only_with_old_password(self):
        alice = self._connect("alice", "pw-alice")
        with redirect_stdout(StringIO()):
            alice.send_ctrl({"type": "PASSWD", "old_password": "wrong-one", "new_password": "pw-alice-2"})
            self.assertEqual(alice.received.get(timeout=TIMEOUT)["type"], "PASSWD_FAIL")
            alice.send_ctrl({"type": "PASSWD", "old_password": "pw-alice", "new_password": "pw-alice-2"})
            self.assertEqual(alice.received.get(timeout=TIMEOUT)["type"], "PASSWD_OK")
        self.assertTrue(auth.verify_user("alice", "pw-alice-2"))
        self.assertFalse(auth.verify_user("alice", "pw-alice"))
