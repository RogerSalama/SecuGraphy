import argparse
import getpass
import json
import queue
import socket
import threading

from crypto_modules.auth import load_user_private_key, register_user
from crypto_modules.block_cipher import decrypt_aes, encrypt_aes
from crypto_modules.hashing import sha256_digest, verify_sha256
from crypto_modules.key_exchange import (
    derive_session_keys,
    new_ephemeral,
    new_nonce,
    transcript_hash,
)
from crypto_modules.key_manager import (
    generate_session_key,
    unwrap_session_key,
    wrap_session_key,
)
from crypto_modules.signatures import sign_pss, verify_pss
from protocol import (
    AUTH,
    AUTH_OK,
    CLIENT_SIG_LABEL,
    HELLO,
    SERVER_HELLO,
    ProtocolError,
    b64d,
    b64e,
    decode_json,
    encode_json,
    read_records,
    recv_json,
    send_json,
    shutdown_socket,
    start_record_writer,
)
from worker import DecryptionWorker, EncryptionWorker

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9000
SERVER_PUB_PATH = "keys/server_pub.pem"


class HandshakeError(Exception):
    """The server could not be authenticated or broke the handshake protocol."""


def perform_handshake(sock: socket.socket, sock_file, server_pub_pem: bytes) -> tuple[bytes, bytes, bytes]:
    """Client side of the signed ECDH handshake. Returns (k_c2s, k_s2c, h).

    Sends HELLO with a fresh P-256 key and nonce, checks the server's RSA-PSS
    signature over the transcript hash h with the server's known public key, then
    derives the per-direction AES keys. The ephemeral private key is dropped on return.
    """
    eph_priv, client_eph = new_ephemeral()
    client_nonce = new_nonce()
    send_json(sock, {"type": HELLO, "client_eph": b64e(client_eph), "client_nonce": b64e(client_nonce)})

    try:
        resp = recv_json(sock_file)
        if not resp or resp.get("type") != SERVER_HELLO:
            raise HandshakeError(f"Expected SERVER_HELLO, got {resp!r}.")
        server_eph = b64d(resp.get("server_eph"))
        server_nonce = b64d(resp.get("server_nonce"))
        server_sig = b64d(resp.get("server_sig"))
    except ProtocolError as exc:
        raise HandshakeError(f"Malformed SERVER_HELLO: {exc}") from exc

    h = transcript_hash(client_eph, client_nonce, server_eph, server_nonce)
    if not verify_pss(server_pub_pem, h, server_sig):
        raise HandshakeError("Server signature check failed: this is not the server whose key you have.")
    try:
        k_c2s, k_s2c = derive_session_keys(eph_priv, server_eph, client_nonce, server_nonce, h)
    except ValueError as exc:
        raise HandshakeError(f"Bad server key share: {exc}") from exc
    del eph_priv
    return k_c2s, k_s2c, h


def build_auth(username: str, password: str, own_private_pem: bytes, h: bytes) -> dict:
    """AUTH payload: the password plus an RSA-PSS signature over h || "client",
    which proves this client holds the user's private key for this connection only."""
    return {
        "type": AUTH,
        "username": username,
        "password": password,
        "client_sig": b64e(sign_pss(own_private_pem, h + CLIENT_SIG_LABEL)),
    }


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
        "wrapped_key": b64e(wrapped_key),
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
        "tag": b64e(tag),
    }


def decrypt_e2e_envelope(pkt: dict, own_private_pem: bytes) -> tuple[str, str]:
    """Unwraps and decrypts an E2E_MSG packet using the recipient's RSA private key."""
    wrapped_key = b64d(pkt["wrapped_key"])
    nonce = b64d(pkt["nonce"])
    ciphertext = b64d(pkt["ciphertext"])
    tag = b64d(pkt["tag"])

    msg_key = unwrap_session_key(wrapped_key, own_private_pem)
    inner_bytes = decrypt_aes(msg_key, nonce, ciphertext, tag)
    # The sender controls the inner payload: anything malformed must surface as
    # ValueError (caught by inbound_handler), never AttributeError, which would
    # silently kill the receiving thread.
    inner = decode_json(inner_bytes)
    text = inner.get("text")
    if not isinstance(text, str):
        raise ValueError("Inner payload has no text string.")
    if not verify_sha256(text.encode("utf-8"), inner.get("sha256")):
        raise ValueError("Inner SHA-256 digest mismatch.")
    return pkt.get("from", "unknown"), text


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Secugraphy secure chat client.")
    parser.add_argument("--host", default=SERVER_HOST, help=f"server address (default {SERVER_HOST})")
    parser.add_argument("--port", type=int, default=SERVER_PORT, help=f"server TCP port (default {SERVER_PORT})")
    return parser.parse_args(argv)


def main() -> None:
    args = parse_args()
    print("=== Secugraphy Secure Chat Client ===")
    choice = input("[1] Register new user\n[2] Login\nSelect option: ").strip()

    username = input("Username: ").strip()
    # getpass hides the password; it is not stripped, so spaces are part of it.
    password = getpass.getpass("Password: ")

    if choice == "1":
        try:
            register_user(username, password)
        except ValueError as exc:
            print(f"[ERROR] {exc}")
            return
        print(f"[OK] User '{username}' registered and keys generated.\n")

    # The private key is needed to sign the handshake, so unlock it before connecting.
    try:
        own_private_pem = load_user_private_key(username, password)
    except (ValueError, FileNotFoundError):
        print("[ERROR] Wrong password, or no local key for this user (register first).")
        return

    try:
        with open(SERVER_PUB_PATH, "rb") as f:
            server_pub_pem = f.read()
    except FileNotFoundError:
        print(f"[ERROR] Server public key not found at {SERVER_PUB_PATH}. "
              "Start the server once to create it, or copy it from the server machine.")
        return

    try:
        sock = socket.create_connection((args.host, args.port), timeout=10)
    except ConnectionRefusedError:
        print(f"[ERROR] No server is listening on {args.host}:{args.port}. Is server.py running?")
        return
    except OSError as exc:
        print(f"[ERROR] Cannot connect to {args.host}:{args.port}: {exc}")
        return
    sock.settimeout(None)
    sock_file = sock.makefile("rb")

    # --- Step 1: Signed ECDH handshake ---
    try:
        k_c2s, k_s2c, h = perform_handshake(sock, sock_file, server_pub_pem)
    except (HandshakeError, OSError) as exc:
        print(f"[ERROR] Handshake failed: {exc}")
        sock.close()
        return

    # --- Step 2: Start Encryption & Decryption Workers (one key per direction) ---
    out_plain_q: queue.Queue = queue.Queue()
    out_cipher_q: queue.Queue = queue.Queue()
    in_cipher_q: queue.Queue = queue.Queue()
    in_plain_q: queue.Queue = queue.Queue()

    EncryptionWorker(k_c2s, out_plain_q, out_cipher_q).start()
    DecryptionWorker(k_s2c, in_cipher_q, in_plain_q,
                     on_violation=lambda: shutdown_socket(sock)).start()

    start_record_writer(sock, out_cipher_q)

    # Set when the connection ends, so the input loop stops instead of prompting forever.
    disconnected = threading.Event()

    def socket_receiver():
        try:
            read_records(sock_file, in_cipher_q)
        except (OSError, ValueError):
            pass
        if not disconnected.is_set():
            disconnected.set()
            print("\n[INFO] Server closed the connection. Press Enter to exit.")
        in_cipher_q.put(None)

    threading.Thread(target=socket_receiver, daemon=True).start()

    # --- Step 3: Encrypted authentication (password + signature) ---
    out_plain_q.put(encode_json(build_auth(username, password, own_private_pem, h)))

    try:
        raw = in_plain_q.get(timeout=15)
        auth_resp = decode_json(raw) if raw is not None else None
    except (queue.Empty, ValueError):
        auth_resp = None
    if not auth_resp or auth_resp.get("type") != AUTH_OK:
        reason = auth_resp.get("reason") if auth_resp else "no answer from server"
        print(f"[ERROR] Authentication failed: {reason}")
        out_plain_q.put(None)
        out_cipher_q.put(None)
        in_cipher_q.put(None)
        in_plain_q.put(None)
        sock.close()
        return

    peer_pubkeys: dict[str, bytes] = {}
    pubkey_cond = threading.Condition()
    last_error: list[str | None] = [None]

    print(f"[SECURE CHANNEL READY] Connected as '{username}'.")
    print("Commands: /users | /to <user> | @<user> <msg> | /quit\n")

    def send_control(payload: dict) -> None:
        out_plain_q.put(encode_json(payload))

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

    def inbound_handler():
        while True:
            msg_bytes = in_plain_q.get()
            if msg_bytes is None:
                break
            try:
                pkt = decode_json(msg_bytes)
            except ValueError:
                continue

            pkt_type = pkt.get("type")
            if pkt_type == "USERS":
                users = ", ".join(pkt.get("users", []))
                print(f"\r[ONLINE] {users}\n> ", end="", flush=True)
            elif pkt_type == "PUBKEY":
                peer_user = pkt["username"]
                pub_pem = b64d(pkt["public_pem"])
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

    threading.Thread(target=inbound_handler, daemon=True).start()

    # --- Step 4: Interactive Input Loop ---
    active_recipient: str | None = None
    try:
        while not disconnected.is_set():
            text = input("> ")
            if disconnected.is_set():
                break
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
        disconnected.set()
        out_plain_q.put(None)
        out_cipher_q.put(None)
        in_cipher_q.put(None)
        in_plain_q.put(None)
        sock.close()


if __name__ == "__main__":
    main()