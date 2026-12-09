import base64
import json
import queue
import socket
import threading

from crypto_modules.auth import load_user_private_key, register_user
from crypto_modules.block_cipher import decrypt_aes, encrypt_aes
from crypto_modules.hashing import sha256_digest, verify_sha256
from crypto_modules.key_manager import (
    generate_session_key,
    unwrap_session_key,
    wrap_session_key,
)
from worker import DecryptionWorker, EncryptionWorker

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9000
SERVER_PUB_PATH = "keys/server_pub.pem"


def send_json(sock: socket.socket, payload: dict) -> None:
    line = (json.dumps(payload) + "\n").encode("utf-8")
    sock.sendall(line)


def recv_json(sock_file) -> dict | None:
    line = sock_file.readline()
    if not line:
        return None
    return json.loads(line.decode("utf-8"))


def build_e2e_envelope(recipient: str, text: str, recipient_pub_pem: bytes) -> dict:
    """Encrypts text with an ephemeral AES key wrapped with the recipient's RSA public key."""
    inner_bytes = json.dumps({
        "text": text,
        "sha256": sha256_digest(text.encode("utf-8")),
    }).encode("utf-8")
    msg_key = generate_session_key()
    nonce, ciphertext, tag = encrypt_aes(msg_key, inner_bytes)
    wrapped_key = wrap_session_key(msg_key, recipient_pub_pem)
    return {
        "type": "E2E_MSG",
        "to": recipient,
        "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def decrypt_e2e_envelope(pkt: dict, own_private_pem: bytes) -> tuple[str, str]:
    """Unwraps and decrypts an E2E_MSG packet using the recipient's RSA private key."""
    wrapped_key = base64.b64decode(pkt["wrapped_key"])
    nonce = base64.b64decode(pkt["nonce"])
    ciphertext = base64.b64decode(pkt["ciphertext"])
    tag = base64.b64decode(pkt["tag"])

    msg_key = unwrap_session_key(wrapped_key, own_private_pem)
    inner_bytes = decrypt_aes(msg_key, nonce, ciphertext, tag)
    inner = json.loads(inner_bytes.decode("utf-8"))
    text = inner["text"]
    if not verify_sha256(text.encode("utf-8"), inner["sha256"]):
        raise ValueError("Inner SHA-256 digest mismatch.")
    return pkt.get("from", "unknown"), text


def main() -> None:
    print("=== Secugraphy Secure Chat Client ===")
    choice = input("[1] Register new user\n[2] Login\nSelect option: ").strip()

    username = input("Username: ").strip()
    password = input("Password: ").strip()

    if choice == "1":
        try:
            register_user(username, password)
        except ValueError as exc:
            print(f"[ERROR] {exc}")
            return
        print(f"[OK] User '{username}' registered and keys generated.\n")

    with open(SERVER_PUB_PATH, "rb") as f:
        server_pub_pem = f.read()

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((SERVER_HOST, SERVER_PORT))
    sock_file = sock.makefile("rb")

    # --- Step 1: Generate & Wrap Ephemeral AES Session Key ---
    session_key = generate_session_key()
    wrapped_key = wrap_session_key(session_key, server_pub_pem)
    send_json(sock, {
        "type": "KEY_EXCHANGE",
        "encrypted_key": base64.b64encode(wrapped_key).decode("ascii"),
    })

    ready_resp = recv_json(sock_file)
    if not ready_resp or ready_resp.get("type") != "READY":
        print("[ERROR] Key exchange failed.")
        sock.close()
        return

    # --- Step 2: Start Encryption & Decryption Workers ---
    out_plain_q: queue.Queue = queue.Queue()
    out_cipher_q: queue.Queue = queue.Queue()
    in_cipher_q: queue.Queue = queue.Queue()
    in_plain_q: queue.Queue = queue.Queue()

    EncryptionWorker(session_key, out_plain_q, out_cipher_q).start()
    DecryptionWorker(session_key, in_cipher_q, in_plain_q).start()

    def socket_sender():
        while True:
            item = out_cipher_q.get()
            if item is None:
                break
            nonce, ciphertext, tag, digest = item
            try:
                send_json(sock, {
                    "type": "MSG",
                    "nonce": base64.b64encode(nonce).decode("ascii"),
                    "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
                    "tag": base64.b64encode(tag).decode("ascii"),
                    "sha256": digest,
                })
            except OSError:
                break

    threading.Thread(target=socket_sender, daemon=True).start()     

    # --- Step 3: Send Auth Credentials ---
    auth_payload = json.dumps({"type": "AUTH", "username": username, "password": password})
    out_plain_q.put(auth_payload.encode("utf-8"))

    auth_resp = recv_json(sock_file)
    if not auth_resp or auth_resp.get("type") != "AUTH_OK":
        print(f"[ERROR] Authentication failed: {auth_resp}")
        out_plain_q.put(None)
        out_cipher_q.put(None)
        in_cipher_q.put(None)
        in_plain_q.put(None)
        sock.close()
        return

    own_private_pem = load_user_private_key(username, password)
    peer_pubkeys: dict[str, bytes] = {}
    pubkey_cond = threading.Condition()
    last_error: list[str | None] = [None]

    print(f"[SECURE CHANNEL READY] Connected as '{username}'.")
    print("Commands: /users | /to <user> | @<user> <msg> | /quit\n")

    def send_control(payload: dict) -> None:
        out_plain_q.put(json.dumps(payload).encode("utf-8"))

    def get_peer_pubkey(target: str, timeout: float = 5.0) -> bytes:
        with pubkey_cond:
            if target in peer_pubkeys:
                return peer_pubkeys[target]
            last_error[0] = None
        send_control({"type": "GET_PUBKEY", "username": target})
        with pubkey_cond:
            deadline = pubkey_cond.wait_for(
                lambda: target in peer_pubkeys or last_error[0] is not None,
                timeout=timeout,
            )
            if target in peer_pubkeys:
                return peer_pubkeys[target]
            if last_error[0] is not None:
                raise ValueError(last_error[0])
            if not deadline:
                raise TimeoutError(f"Timed out fetching public key for '{target}'.")
            raise ValueError(f"Could not fetch public key for '{target}'.")

    def socket_receiver():
        while True:
            pkt = recv_json(sock_file)
            if pkt is None:
                print("\n[INFO] Server closed connection.")
                break
            if pkt.get("type") == "MSG":
                in_cipher_q.put((
                    base64.b64decode(pkt["nonce"]),
                    base64.b64decode(pkt["ciphertext"]),
                    base64.b64decode(pkt["tag"]),
                    pkt["sha256"],
                ))

    def inbound_handler():
        while True:
            msg_bytes = in_plain_q.get()
            if msg_bytes is None:
                break
            try:
                pkt = json.loads(msg_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue

            pkt_type = pkt.get("type")
            if pkt_type == "USERS":
                users = ", ".join(pkt.get("users", []))
                print(f"\r[ONLINE] {users}\n> ", end="", flush=True)
            elif pkt_type == "PUBKEY":
                peer_user = pkt["username"]
                pub_pem = base64.b64decode(pkt["public_pem"])
                with pubkey_cond:
                    peer_pubkeys[peer_user] = pub_pem
                    pubkey_cond.notify_all()
            elif pkt_type == "ERROR":
                reason = pkt.get("reason", "Unknown error")
                with pubkey_cond:
                    last_error[0] = reason
                    pubkey_cond.notify_all()
                print(f"\r[SERVER] {reason}\n> ", end="", flush=True)
            elif pkt_type == "E2E_MSG":
                try:
                    sender, text = decrypt_e2e_envelope(pkt, own_private_pem)
                    print(f"\r[{sender}]: {text}\n> ", end="", flush=True)
                except (ValueError, KeyError, TypeError) as exc:
                    print(f"\r[TAMPER ALERT] Failed to decrypt E2E message: {exc}\n> ", end="", flush=True)

    threading.Thread(target=socket_receiver, daemon=True).start()
    threading.Thread(target=inbound_handler, daemon=True).start()

    # --- Step 4: Interactive Input Loop ---
    active_recipient: str | None = None
    try:
        while True:
            text = input("> ")
            stripped = text.strip()
            if not stripped:
                continue
            if stripped == "/quit":
                break
            if stripped == "/users":
                send_control({"type": "LIST_USERS"})
                continue
            if stripped.startswith("/to "):
                target = stripped[4:].strip()
                if target:
                    active_recipient = target
                    print(f"[INFO] Active recipient set to '{active_recipient}'.")
                continue
            if stripped.startswith("@"):
                parts = stripped[1:].split(" ", 1)
                if len(parts) < 2 or not parts[0] or not parts[1].strip():
                    print("[INFO] Usage: @<username> <message>")
                    continue
                target, msg_text = parts[0], parts[1].strip()
            elif active_recipient:
                target, msg_text = active_recipient, stripped
            else:
                print("[INFO] Set a recipient with '/to <username>' or use '@<username> <message>'.")
                continue

            try:
                pub_pem = get_peer_pubkey(target)
                envelope = build_e2e_envelope(target, msg_text, pub_pem)
                send_control(envelope)
            except (ValueError, TimeoutError) as exc:
                print(f"[ERROR] {exc}")
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        out_plain_q.put(None)
        out_cipher_q.put(None)
        in_cipher_q.put(None)
        in_plain_q.put(None)
        sock.close()


if __name__ == "__main__":
    main()