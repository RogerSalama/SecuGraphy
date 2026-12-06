import base64
import json
import os
import queue
import socket
import threading

from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.auth import verify_user
from crypto_modules.key_manager import (
    load_encrypted_private_key,
    save_encrypted_private_key,
    unwrap_session_key,
)
from worker import DecryptionWorker, EncryptionWorker

HOST = "127.0.0.1"
PORT = 9000
SERVER_PRIV_PATH = "keys/server_priv.enc"
SERVER_PUB_PATH = "keys/server_pub.pem"


def send_json(sock: socket.socket, payload: dict) -> None:
    line = (json.dumps(payload) + "\n").encode("utf-8")
    sock.sendall(line)


def recv_json(sock_file) -> dict | None:
    line = sock_file.readline()
    if not line:
        return None
    return json.loads(line.decode("utf-8"))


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


def handle_client(conn: socket.socket, addr: tuple, server_priv_pem: bytes) -> None:
    sock_file = conn.makefile("rb")
    username = None
    out_plain_q: queue.Queue = queue.Queue()
    out_cipher_q: queue.Queue = queue.Queue()
    in_cipher_q: queue.Queue = queue.Queue()
    in_plain_q: queue.Queue = queue.Queue()

    try:
        # --- Step 1: Session Key Exchange ---
        key_pkt = recv_json(sock_file)
        if not key_pkt or key_pkt.get("type") != "KEY_EXCHANGE":
            return

        wrapped_key = base64.b64decode(key_pkt["encrypted_key"])
        session_key = unwrap_session_key(wrapped_key, server_priv_pem)
        send_json(conn, {"type": "READY"})

        # --- Step 2: Start Crypto Workers & Socket Writer ---
        enc_worker = EncryptionWorker(session_key, out_plain_q, out_cipher_q)
        dec_worker = DecryptionWorker(session_key, in_cipher_q, in_plain_q)
        enc_worker.start()
        dec_worker.start()

        # --- Step 3: Encrypted Authentication Handshake ---
        enc_auth = recv_json(sock_file)
        if not enc_auth or enc_auth.get("type") != "MSG":
            return

        in_cipher_q.put((
            base64.b64decode(enc_auth["nonce"]),
            base64.b64decode(enc_auth["ciphertext"]),
            base64.b64decode(enc_auth["tag"]),
            enc_auth["sha256"],
        ))

        auth_pkt = json.loads(in_plain_q.get(timeout=5).decode("utf-8"))
        candidate_user = auth_pkt.get("username", "")
        candidate_pass = auth_pkt.get("password", "")
        if auth_pkt.get("type") != "AUTH" or not verify_user(candidate_user, candidate_pass):
            send_json(conn, {"type": "AUTH_FAIL", "reason": "Invalid credentials"})
            print(f"[AUTH] Rejected encrypted login from {addr} (user='{candidate_user}')")
            return

        username = candidate_user
        send_json(conn, {"type": "AUTH_OK"})
        print(f"[CONNECT] '{username}' authenticated over encrypted channel from {addr}")

    except Exception as exc:
        print(f"[ERROR] Connection error for '{username or addr}': {exc}")
    finally:
        out_plain_q.put(None)
        out_cipher_q.put(None)
        in_cipher_q.put(None)
        in_plain_q.put(None)
        conn.close()


def main() -> None:
    server_pwd = input("Enter server keystore password: ").strip()
    server_priv_pem = bootstrap_server_keys(server_pwd)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((HOST, PORT))
        srv.listen()
        print(f"[SERVER] Secugraphy listening on {HOST}:{PORT}...")

        while True:
            conn, addr = srv.accept()
            threading.Thread(
                target=handle_client,
                args=(conn, addr, server_priv_pem),
                daemon=True,
            ).start()


if __name__ == "__main__":
    main()