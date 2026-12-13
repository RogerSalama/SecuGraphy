import argparse
import getpass
import os
import queue
import socket
import threading
import time

from crypto_modules import auth
from crypto_modules.asymmetric import generate_rsa_keypair, public_from_private
from crypto_modules.auth import (
    change_password,
    check_new_credentials,
    load_key_record,
    load_public_key,
    user_exists,
    verify_user,
    WrongPasswordError,
)
from crypto_modules.key_directory import (
    fingerprint,
    format_fingerprint,
    make_key_record,
    sign_key_record,
)
from crypto_modules.key_exchange import (
    NONCE_LEN,
    derive_session_keys,
    import_peer_public,
    new_ephemeral,
    new_nonce,
    transcript_hash,
)
from crypto_modules.key_manager import (
    load_encrypted_private_key,
    save_encrypted_private_key,
)
from crypto_modules.signatures import sign_pss, verify_pss
from protocol import (
    AUTH,
    AUTH_FAIL,
    AUTH_OK,
    CLIENT_SIG_LABEL,
    E2E_MSG,
    ERROR,
    GET_PUBKEY,
    GET_SERVER_KEY,
    HELLO,
    LIST_USERS,
    MSG,
    PASSWD,
    PASSWD_FAIL,
    PASSWD_OK,
    PUBKEY,
    REGISTER,
    REGISTER_OK,
    SERVER_HELLO,
    SERVER_KEY,
    USERS,
    ProtocolError,
    b64d,
    b64e,
    decode_json,
    encode_json,
    packet_to_record,
    read_records,
    recv_json,
    send_json,
    shutdown_socket,
    start_record_writer,
)
from worker import DecryptionWorker, EncryptionWorker

HOST = "127.0.0.1"
PORT = 9000
# Everything the server stores lives in one folder that only the server uses:
# its own keypair and users.json (password hashes, public keys, key records).
DATA_DIR = "server_data"
SERVER_PRIV_NAME = "server_priv.enc"
SERVER_PUB_NAME = "server_pub.pem"

# --- Denial-of-service limits ---
# Seconds an unauthenticated connection may sit idle before it is dropped.
AUTH_TIMEOUT = 10
# Most connections handled at once; more are closed straight away.
MAX_CONNECTIONS = 50
# After this many failed logins from one IP address or for one username...
MAX_FAILED_LOGINS = 5
# ...further attempts are refused, unchecked, until this many seconds pass after the last failure.
LOCKOUT_SECONDS = 30

# Maps username -> outbound plaintext_queue
active_clients: dict[str, queue.Queue] = {}
clients_lock = threading.Lock()


class LoginThrottle:
    """Counts failed logins per IP address and per username to slow down password guessing."""

    def __init__(self):
        self._lock = threading.Lock()
        self._failures: dict[tuple[str, str], tuple[int, float]] = {}  # key -> (count, last_time)

    @staticmethod
    def _keys(ip: str, username) -> list[tuple[str, str]]:
        keys = [("ip", ip)]
        if isinstance(username, str) and username:
            keys.append(("user", username))
        return keys

    def wait_time(self, ip: str, username) -> float:
        """Seconds until a login for (ip, username) may be checked again; 0 if allowed now."""
        now = time.monotonic()
        wait = 0.0
        with self._lock:
            for key in self._keys(ip, username):
                count, last = self._failures.get(key, (0, 0.0))
                if count >= MAX_FAILED_LOGINS:
                    wait = max(wait, last + LOCKOUT_SECONDS - now)
        return max(wait, 0.0)

    def record_failure(self, ip: str, username) -> None:
        now = time.monotonic()
        with self._lock:
            for key in self._keys(ip, username):
                count, _ = self._failures.get(key, (0, 0.0))
                self._failures[key] = (count + 1, now)

    def record_success(self, ip: str, username: str) -> None:
        with self._lock:
            for key in self._keys(ip, username):
                self._failures.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()


login_throttle = LoginThrottle()


def bootstrap_server_keys(server_password: str, data_dir: str | None = None) -> bytes:
    """Loads server RSA private key, or generates a new pair on first boot."""
    data_dir = data_dir or DATA_DIR
    priv_path = os.path.join(data_dir, SERVER_PRIV_NAME)
    pub_path = os.path.join(data_dir, SERVER_PUB_NAME)
    os.makedirs(data_dir, exist_ok=True)
    if not os.path.exists(priv_path):
        print("[INIT] Generating new server RSA keypair...")
        priv_pem, pub_pem = generate_rsa_keypair()
        with open(pub_path, "wb") as f:
            f.write(pub_pem)
        save_encrypted_private_key(priv_path, priv_pem, server_password)
        return priv_pem
    try:
        return load_encrypted_private_key(priv_path, server_password)
    except ValueError:
        raise SystemExit("[ERROR] Wrong server keystore password. Cannot unlock server_priv.enc.")


def enqueue_json(out_plain_q: queue.Queue, payload: dict) -> None:
    """Serializes a control or relay packet for transport encryption."""
    out_plain_q.put(encode_json(payload))


def relay_e2e_message(sender: str, pkt: dict, sender_out_q: queue.Queue) -> None:
    """Relays an E2E envelope to its recipient unchanged, without decrypting it.

    The envelope is signed by its author, so the server cannot alter it; it only
    checks that "from" is the user logged in on this connection, so a client
    cannot make a message look as if another user sent it.
    """
    target = pkt.get("to")
    claimed = pkt.get("from")
    if not isinstance(target, str) or not isinstance(claimed, str):
        enqueue_json(sender_out_q, {"type": ERROR, "reason": "Malformed E2E_MSG packet."})
        return
    if claimed != sender:
        print(f"[SPOOF] '{sender}' sent an envelope claiming to be from {claimed!r}; dropped.")
        enqueue_json(sender_out_q, {"type": ERROR,
                                    "reason": "Envelope sender does not match your login; dropped."})
        return

    with clients_lock:
        target_q = active_clients.get(target)

    if target_q is None:
        enqueue_json(sender_out_q, {"type": ERROR, "reason": f"User '{target}' is not online."})
        return

    payload = encode_json(pkt)
    target_q.put(payload)
    # Metadata only: who, to whom, how big. Never the ciphertext or any key material.
    print(f"[RELAY] '{sender}' -> '{target}' ({len(payload)} bytes)")


def server_handshake(conn: socket.socket, sock_file, server_priv_pem: bytes,
                     server_pub_pem: bytes | None = None) -> tuple[bytes, bytes, bytes] | None:
    """Runs the server side of the signed ECDH handshake.

    A client that has not pinned the server's key yet may first send one
    GET_SERVER_KEY; it gets SERVER_KEY {public_pem} back. Then this reads HELLO
    {client_eph, client_nonce}, answers SERVER_HELLO {server_eph, server_nonce,
    server_sig} with server_sig = RSA-PSS(server key, h), and returns
    (k_c2s, k_s2c, h). The ephemeral private key is discarded on return.
    Returns None if the client hangs up right after fetching the key, which is
    what a client does while its user compares the fingerprint.
    Raises ProtocolError (or ValueError) on a malformed HELLO.
    """
    hello = recv_json(sock_file)
    if hello is not None and hello.get("type") == GET_SERVER_KEY:
        pub_pem = server_pub_pem or public_from_private(server_priv_pem)
        send_json(conn, {"type": SERVER_KEY, "public_pem": b64e(pub_pem)})
        hello = recv_json(sock_file)
        if hello is None:
            return None
    if hello is None:
        raise ProtocolError("Connection closed before HELLO.")
    if hello.get("type") != HELLO:
        raise ProtocolError(f"Expected HELLO, got {hello.get('type')!r}.")
    client_eph = b64d(hello.get("client_eph"))
    client_nonce = b64d(hello.get("client_nonce"))
    if len(client_nonce) != NONCE_LEN:
        raise ProtocolError("Bad client nonce length.")
    import_peer_public(client_eph)  # reject a bad point before doing any signing work

    eph_priv, server_eph = new_ephemeral()
    server_nonce = new_nonce()
    h = transcript_hash(client_eph, client_nonce, server_eph, server_nonce)
    send_json(conn, {
        "type": SERVER_HELLO,
        "server_eph": b64e(server_eph),
        "server_nonce": b64e(server_nonce),
        "server_sig": b64e(sign_pss(server_priv_pem, h)),
    })
    k_c2s, k_s2c = derive_session_keys(eph_priv, client_eph, client_nonce, server_nonce, h)
    del eph_priv
    return k_c2s, k_s2c, h


class RegistrationError(ValueError):
    """A REGISTER packet was refused; the message is safe to send to the client."""


def handle_register(reg_pkt: dict, h: bytes, server_priv_pem: bytes) -> tuple[str, dict, bytes]:
    """Checks a REGISTER packet and stores the new user.

    The client must sign h || "client" with the private key of the public key it
    registers, which proves it holds that key (and binds the request to this
    connection, so it cannot be replayed). The server then signs a key record
    binding the username to the key's fingerprint.

    Returns (username, record, record_sig). Raises RegistrationError.
    """
    username = reg_pkt.get("username")
    password = reg_pkt.get("password")
    try:
        check_new_credentials(username, password)
        public_pem = b64d(reg_pkt.get("public_pem"))
        client_sig = b64d(reg_pkt.get("client_sig"))
        record = make_key_record(username, public_pem)  # also rejects a bad or short key
    except ValueError as exc:
        raise RegistrationError(str(exc)) from exc
    if not verify_pss(public_pem, h + CLIENT_SIG_LABEL, client_sig):
        raise RegistrationError("Signature does not match the public key.")
    if user_exists(username):
        raise RegistrationError(f"User '{username}' is already registered.")
    record_sig = sign_key_record(server_priv_pem, record)
    try:
        auth.register_user(username, password, public_pem, record, record_sig)
    except ValueError as exc:  # lost a race with a parallel registration
        raise RegistrationError(str(exc)) from exc
    return username, record, record_sig


def check_login(auth_pkt: dict, h: bytes) -> str | None:
    """Returns the username if the AUTH packet proves both the password and the
    user's RSA private key (client_sig over h || "client"), else None."""
    if auth_pkt.get("type") != AUTH:
        return None
    username = auth_pkt.get("username")
    password = auth_pkt.get("password")
    # verify_user always does the PBKDF2 work, even for unknown users.
    password_ok = verify_user(username, password)
    try:
        client_sig = b64d(auth_pkt.get("client_sig"))
        sig_ok = password_ok and verify_pss(load_public_key(username), h + CLIENT_SIG_LABEL, client_sig)
    except (ValueError, FileNotFoundError):
        sig_ok = False
    return username if (password_ok and sig_ok) else None


def handle_passwd(username: str, ip: str, pkt: dict, out_plain_q: queue.Queue) -> None:
    """Changes username's password after checking the old one (/passwd)."""
    wait = login_throttle.wait_time(ip, username)
    if wait > 0:
        enqueue_json(out_plain_q, {"type": PASSWD_FAIL,
                                   "reason": f"Too many failed attempts; try again in {int(wait) + 1} s."})
        return
    try:
        change_password(username, pkt.get("old_password"), pkt.get("new_password"))
    except ValueError as exc:
        if isinstance(exc, WrongPasswordError):
            login_throttle.record_failure(ip, username)
        enqueue_json(out_plain_q, {"type": PASSWD_FAIL, "reason": str(exc)})
        print(f"[PASSWD] Refused password change for '{username}': {exc}")
        return
    enqueue_json(out_plain_q, {"type": PASSWD_OK})
    print(f"[PASSWD] '{username}' changed their password.")


def handle_client(conn: socket.socket, addr: tuple, server_priv_pem: bytes,
                  server_pub_pem: bytes | None = None) -> None:
    sock_file = conn.makefile("rb")
    username = None
    out_plain_q: queue.Queue = queue.Queue()
    out_cipher_q: queue.Queue = queue.Queue()
    in_cipher_q: queue.Queue = queue.Queue()
    in_plain_q: queue.Queue = queue.Queue()
    writer = None
    ip = addr[0] if addr else "?"

    try:
        # Until login succeeds, every read must finish within AUTH_TIMEOUT.
        conn.settimeout(AUTH_TIMEOUT)

        # --- Step 1: Signed ECDH handshake (plaintext HELLO / SERVER_HELLO) ---
        keys = server_handshake(conn, sock_file, server_priv_pem, server_pub_pem)
        if keys is None:
            return  # key fetch only
        k_c2s, k_s2c, h = keys

        # --- Step 2: Start crypto workers & socket writer, one key per direction ---
        EncryptionWorker(k_s2c, out_plain_q, out_cipher_q).start()
        DecryptionWorker(k_c2s, in_cipher_q, in_plain_q,
                         on_violation=lambda: shutdown_socket(conn)).start()
        writer = start_record_writer(conn, out_cipher_q)

        # --- Step 3: Encrypted login or registration: password + proof of the user's RSA key ---
        enc_auth = recv_json(sock_file)
        if not enc_auth or enc_auth.get("type") != MSG:
            return
        in_cipher_q.put(packet_to_record(enc_auth))

        try:
            auth_raw = in_plain_q.get(timeout=AUTH_TIMEOUT)
        except queue.Empty:
            print(f"[AUTH] Authentication timed out for {addr}")
            return
        if auth_raw is None:
            return
        auth_pkt = decode_json(auth_raw)
        claimed_user = auth_pkt.get("username")

        wait = login_throttle.wait_time(ip, claimed_user)
        if wait > 0:
            enqueue_json(out_plain_q, {"type": AUTH_FAIL,
                                       "reason": f"Too many failed logins; try again in {int(wait) + 1} s."})
            print(f"[AUTH] Throttled login from {addr} (user={claimed_user!r})")
            return

        success_reply: dict = {"type": AUTH_OK}
        if auth_pkt.get("type") == REGISTER:
            try:
                candidate_user, record, record_sig = handle_register(auth_pkt, h, server_priv_pem)
            except RegistrationError as exc:
                # Failed registrations count like failed logins, but only per IP:
                # nobody should be able to lock out a name they do not own.
                login_throttle.record_failure(ip, None)
                enqueue_json(out_plain_q, {"type": AUTH_FAIL, "reason": f"Registration refused: {exc}"})
                print(f"[REGISTER] Refused registration from {addr} (user={claimed_user!r}): {exc}")
                return
            success_reply = {"type": REGISTER_OK, "record": record, "record_sig": b64e(record_sig)}
            print(f"[REGISTER] New user '{candidate_user}' from {addr}, key "
                  f"{format_fingerprint(record['fingerprint'][:16])}...")
        else:
            candidate_user = check_login(auth_pkt, h)
            if candidate_user is None:
                login_throttle.record_failure(ip, claimed_user)
                enqueue_json(out_plain_q, {"type": AUTH_FAIL, "reason": "Invalid credentials"})
                print(f"[AUTH] Rejected login from {addr} (user={claimed_user!r})")
                return
        login_throttle.record_success(ip, candidate_user)

        with clients_lock:
            if candidate_user in active_clients:
                enqueue_json(out_plain_q, {"type": AUTH_FAIL,
                                           "reason": f"User '{candidate_user}' is already logged in."})
                print(f"[AUTH] Rejected duplicate login for '{candidate_user}' from {addr}")
                return
            active_clients[candidate_user] = out_plain_q

        username = candidate_user
        conn.settimeout(None)  # logged in: idle chat connections are fine
        enqueue_json(out_plain_q, success_reply)
        print(f"[CONNECT] '{username}' authenticated over encrypted channel from {addr}")

        def plaintext_router():
            while True:
                raw_msg = in_plain_q.get()
                if raw_msg is None:
                    break
                try:
                    pkt = decode_json(raw_msg)
                except ValueError as exc:
                    enqueue_json(out_plain_q, {"type": ERROR, "reason": str(exc)})
                    continue

                pkt_type = pkt.get("type")
                if pkt_type == LIST_USERS:
                    with clients_lock:
                        users = sorted(active_clients.keys())
                    enqueue_json(out_plain_q, {"type": USERS, "users": users})
                elif pkt_type == GET_PUBKEY:
                    target = pkt.get("username", "")
                    try:
                        pub_pem, record, record_sig = load_key_record(target)
                        enqueue_json(out_plain_q, {
                            "type": PUBKEY,
                            "username": target,
                            "public_pem": b64e(pub_pem),
                            "record": record,
                            "record_sig": b64e(record_sig),
                        })
                    except (ValueError, FileNotFoundError) as exc:
                        enqueue_json(out_plain_q, {"type": ERROR, "reason": str(exc),
                                                   "username": target if isinstance(target, str) else ""})
                elif pkt_type == PASSWD:
                    handle_passwd(username, ip, pkt, out_plain_q)
                elif pkt_type == E2E_MSG:
                    relay_e2e_message(username, pkt, out_plain_q)
                else:
                    enqueue_json(out_plain_q, {"type": ERROR, "reason": f"Unknown message type: {pkt_type}"})

        threading.Thread(target=plaintext_router, daemon=True).start()

        # --- Step 4: Main Inbound Socket Loop ---
        read_records(sock_file, in_cipher_q)

    except socket.timeout:
        print(f"[AUTH] Authentication timed out for {addr}")
    except Exception as exc:
        print(f"[ERROR] Connection error for '{username or addr}': {type(exc).__name__}: {exc}")
    finally:
        if username:
            with clients_lock:
                active_clients.pop(username, None)
            print(f"[DISCONNECT] '{username}' disconnected.")
        # Stop the outbound pipeline from its head so queued replies (e.g. AUTH_FAIL)
        # are still encrypted and sent before the socket closes.
        out_plain_q.put(None)
        if writer is not None:
            writer.join(timeout=2)
        out_cipher_q.put(None)
        in_cipher_q.put(None)
        in_plain_q.put(None)
        conn.close()


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Secugraphy secure chat server.")
    parser.add_argument("--host", default=HOST,
                        help=f"address to listen on (default {HOST}; use 0.0.0.0 for all interfaces)")
    parser.add_argument("--port", type=int, default=PORT, help=f"TCP port (default {PORT})")
    parser.add_argument("--data-dir", default=DATA_DIR,
                        help=f"folder for the server key and users.json (default {DATA_DIR})")
    return parser.parse_args(argv)


def main() -> None:
    args = parse_args()
    server_pwd = getpass.getpass("Enter server keystore password: ")
    if not server_pwd:
        raise SystemExit("[ERROR] The server keystore password must not be empty.")
    auth.DATA_DIR = args.data_dir
    server_priv_pem = bootstrap_server_keys(server_pwd, args.data_dir)
    server_pub_pem = public_from_private(server_priv_pem)
    print("[SERVER] Key fingerprint (clients must see the same on first connect):")
    print(f"         {format_fingerprint(fingerprint(server_pub_pem))}")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((args.host, args.port))
        except OSError as exc:
            raise SystemExit(f"[ERROR] Cannot listen on {args.host}:{args.port}: {exc}")
        srv.listen()
        print(f"[SERVER] Secugraphy listening on {args.host}:{args.port}...")

        slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

        def serve(conn: socket.socket, addr: tuple) -> None:
            try:
                handle_client(conn, addr, server_priv_pem, server_pub_pem)
            finally:
                slots.release()

        while True:
            conn, addr = srv.accept()
            if not slots.acquire(blocking=False):
                print(f"[LIMIT] Refused {addr}: already {MAX_CONNECTIONS} connections.")
                conn.close()
                continue
            threading.Thread(target=serve, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()