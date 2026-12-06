import base64
import json
import socket

from crypto_modules.auth import register_user
from crypto_modules.key_manager import generate_session_key, wrap_session_key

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

    print(f"[SECURE CHANNEL READY] Session key established for '{username}'.")
    sock.close()


if __name__ == "__main__":
    main()