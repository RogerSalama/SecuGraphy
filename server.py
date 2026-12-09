import argparse
import getpass
import os
import queue
import socket
import threading
import time

from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.auth import load_public_key, verify_user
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
    HELLO,
    LIST_USERS,
    MSG,
    PUBKEY,
    SERVER_HELLO,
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
SERVER_PRIV_PATH = "keys/server_priv.enc"
SERVER_PUB_PATH = "keys/server_pub.pem"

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


def bootstrap_server_keys(server_password: str) -> bytes:
    """Loads server RSA private key, or generates a new pair on first boot."""
    os.makedirs("keys", exist_ok=True)
    if not os.path.exists(SERVER_PRIV_PATH):
        print("[INIT] Generating new server RSA keypair...")
        priv_pem, pub_pem = generate_rsa_keypair()
        with open(SERVER_PUB_PATH, "wb") as f:
            f.write(pub_pem)
        save_encrypted_private_key(SERVER_PRIV_PATH, priv_pem, server_password)
        return priv_pem    
    try:
        return load_encrypted_private_key(SERVER_PRIV_PATH, server_password)
    except ValueError:
        raise SystemExit("[ERROR] Wrong server keystore password. Cannot unlock server_priv.enc.")


def enqueue_json(out_plain_q: queue.Queue, payload: dict) -> None:
    """Serializes a control or relay packet for transport encryption."""
    out_plain_q.put(encode_json(payload))


def relay_e2e_message(sender: str, pkt: dict, sender_out_q: queue.Queue) -> None:
    """Relays an E2E-encrypted envelope to the target user without decrypting it."""
    target = pkt.get("to")
    required = ("wrapped_key", "nonce", "ciphertext", "tag")
    if not isinstance(target, str) or not all(isinstance(pkt.get(k), str) for k in required):
        enqueue_json(sender_out_q, {"type": ERROR, "reason": "Malformed E2E_MSG packet."})
        return

    with clients_lock:
        target_q = active_clients.get(target)

    if target_q is None:
        enqueue_json(sender_out_q, {"type": ERROR, "reason": f"User '{target}' is not online."})
        return

    relayed = {
        "type": E2E_MSG,
        "from": sender,
        "wrapped_key": pkt["wrapped_key"],
        "nonce": pkt["nonce"],
        "ciphertext": pkt["ciphertext"],
        "tag": pkt["tag"],
    }
    enqueue_json(target_q, relayed)
    print(f"[RELAY] '{sender}' -> '{target}' | ciphertext={pkt['ciphertext']}")


def server_handshake(conn: socket.socket, sock_file, server_priv_pem: bytes) -> tuple[bytes, bytes, bytes]:
    """Runs the server side of the signed ECDH handshake.

    Reads HELLO {client_eph, client_nonce}, answers SERVER_HELLO {server_eph,
    server_nonce, server_sig} with server_sig = RSA-PSS(server key, h), and
    returns (k_c2s, k_s2c, h). The ephemeral private key is discarded on return.
    Raises ProtocolError (or ValueError) on a malformed HELLO.
    """
    hello = recv_json(sock_file)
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


def handle_client(conn: socket.socket, addr: tuple, server_priv_pem: bytes) -> None:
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
        k_c2s, k_s2c, h = server_handshake(conn, sock_file, server_priv_pem)

        # --- Step 2: Start crypto workers & socket writer, one key per direction ---
        EncryptionWorker(k_s2c, out_plain_q, out_cipher_q).start()
        DecryptionWorker(k_c2s, in_cipher_q, in_plain_q,
                         on_violation=lambda: shutdown_socket(conn)).start()
        writer = start_record_writer(conn, out_cipher_q)

        # --- Step 3: Encrypted authentication: password + proof of the user's RSA key ---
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
        enqueue_json(out_plain_q, {"type": AUTH_OK})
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
                        pub_pem = load_public_key(target)
                        enqueue_json(out_plain_q, {
                            "type": PUBKEY,
                            "username": target,
                            "public_pem": b64e(pub_pem),
                        })
                    except (ValueError, FileNotFoundError) as exc:
                        enqueue_json(out_plain_q, {"type": ERROR, "reason": str(exc)})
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
    return parser.parse_args(argv)


def main() -> None:
    args = parse_args()
    server_pwd = getpass.getpass("Enter server keystore password: ")
    if not server_pwd:
        raise SystemExit("[ERROR] The server keystore password must not be empty.")
    server_priv_pem = bootstrap_server_keys(server_pwd)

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
                handle_client(conn, addr, server_priv_pem)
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