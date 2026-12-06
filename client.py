import base64
import json
import queue
import socket
import threading

from crypto_modules.auth import register_user
from crypto_modules.key_manager import generate_session_key, wrap_session_key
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


def main() -> None:
    print("=== Secugraphy Secure Chat Client ===")
    choice = input("[1] Register new user\n[2] Login\nSelect option: ").strip()

    username = input("Username: ").strip()
    password = input("Password: ").strip()

    if choice == "1":
        register_user(username, password)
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

    print(f"[SECURE CHANNEL READY] Connected as '{username}'. Type /quit to exit.\n")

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

    def chat_printer():
        while True:
            msg_bytes = in_plain_q.get()
            if msg_bytes is None:
                break
            print(f"\r{msg_bytes.decode('utf-8', errors='replace')}\n> ", end="", flush=True)

    threading.Thread(target=socket_receiver, daemon=True).start()
    threading.Thread(target=chat_printer, daemon=True).start()

    # --- Step 4: Interactive Input Loop ---
    try:
        while True:
            text = input("> ")
            if text.strip() == "/quit":
                break
            if text.strip():
                out_plain_q.put(text.encode("utf-8"))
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