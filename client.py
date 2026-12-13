import argparse
import getpass
import queue
import socket
import threading

from crypto_modules.auth import check_new_credentials, is_valid_username
from crypto_modules.e2e import (
    E2EError,
    E2EReceiver,
    E2ESender,
    ReplayError,
    TamperError,
    envelope_sender,
)
from crypto_modules.key_exchange import (
    derive_session_keys,
    new_ephemeral,
    new_nonce,
    transcript_hash,
)
from crypto_modules.key_directory import (
    fingerprint,
    format_fingerprint,
    public_key_der,
    safety_code,
    verify_key_record,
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
    read_records,
    recv_json,
    send_json,
    shutdown_socket,
    start_record_writer,
)
from keystore import KEY_CHANGED, KEY_NEW, ClientStore
from keystore import DATA_DIR as CLIENT_DATA_DIR
from worker import DecryptionWorker, EncryptionWorker

SERVER_HOST = "127.0.0.1"
SERVER_PORT = 9000


class HandshakeError(Exception):
    """The server could not be authenticated or broke the handshake protocol."""


def server_id(host: str, port: int) -> str:
    """The name a server's key is pinned under in known_servers.json."""
    return f"{host}:{port}"


def fetch_server_key(sock: socket.socket, sock_file) -> bytes:
    """Asks an unpinned server for its public key (GET_SERVER_KEY, before HELLO).

    The answer is NOT trusted by itself: the caller shows its fingerprint to the
    user, who compares it with the one the server operator printed at startup.
    """
    send_json(sock, {"type": GET_SERVER_KEY})
    try:
        resp = recv_json(sock_file)
        if not resp or resp.get("type") != SERVER_KEY:
            raise HandshakeError(f"Expected SERVER_KEY, got {resp!r}.")
        public_pem = b64d(resp.get("public_pem"))
        public_key_der(public_pem)  # must be an RSA public key of at least 2048 bits
    except (ProtocolError, ValueError) as exc:
        raise HandshakeError(f"Bad SERVER_KEY: {exc}") from exc
    return public_pem


def fetch_server_key_once(host: str, port: int, timeout: float = 10) -> bytes:
    """Fetches the server's key on a short connection of its own and closes it at once.

    Both the socket and its makefile() reader are closed: closing only the socket
    would leave the TCP connection open while the reader still references it, and
    the server would wait for HELLO until its AUTH_TIMEOUT runs out.
    """
    with socket.create_connection((host, port), timeout=timeout) as sock, \
            sock.makefile("rb") as sock_file:
        return fetch_server_key(sock, sock_file)


def confirm_server_key(sid: str, public_pem: bytes, ask=None) -> bool:
    """Shows a new server's fingerprint and asks the user to accept it (trust on first use)."""
    ask = ask or input
    print(f"[TRUST] First connection to {sid}. The server's key fingerprint is:")
    print(f"        {format_fingerprint(fingerprint(public_pem))}")
    print("        Check that it matches the fingerprint the server printed at startup.")
    answer = ask("Does it match? Type 'yes' to trust this server: ").strip().lower()
    return answer == "yes"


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
        raise HandshakeError("Server signature check failed: this is not the server whose key you pinned.")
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


def build_register(username: str, password: str, own_private_pem: bytes,
                   own_public_pem: bytes, h: bytes) -> dict:
    """REGISTER payload: the new public key, plus a signature over h || "client"
    with the matching private key. The private key itself never leaves the client."""
    return {
        "type": REGISTER,
        "username": username,
        "password": password,
        "public_pem": b64e(own_public_pem),
        "client_sig": b64e(sign_pss(own_private_pem, h + CLIENT_SIG_LABEL)),
    }


def check_register_ok(resp: dict, server_pub_pem: bytes, username: str, own_public_pem: bytes) -> dict:
    """Checks that REGISTER_OK carries a server-signed record for our own key. Returns the record."""
    try:
        record_sig = b64d(resp.get("record_sig"))
    except ProtocolError as exc:
        raise ValueError(f"Bad record signature: {exc}") from exc
    record = resp.get("record")
    if not verify_key_record(server_pub_pem, username, own_public_pem, record, record_sig):
        raise ValueError("The server's key record for your own key is not valid.")
    return record


def check_pubkey_packet(pkt: dict, server_pub_pem: bytes) -> tuple[str, bytes]:
    """Validates a PUBKEY reply from the key directory. Returns (username, public_pem).

    The key is accepted only with a record signed by the pinned server key that
    names this user and matches this key's fingerprint, so a key swapped on
    the wire, or a record copied from another user, is rejected. Raises ValueError.
    """
    peer_user = pkt.get("username")
    if not is_valid_username(peer_user):
        raise ValueError("PUBKEY packet has no valid username.")
    try:
        public_pem = b64d(pkt.get("public_pem"))
        record_sig = b64d(pkt.get("record_sig"))
    except ProtocolError as exc:
        raise ValueError(f"Malformed PUBKEY packet for '{peer_user}': {exc}") from exc
    if not verify_key_record(server_pub_pem, peer_user, public_pem, pkt.get("record"), record_sig):
        raise ValueError(f"The key for '{peer_user}' has no valid server-signed record.")
    return peer_user, public_pem


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Secugraphy secure chat client.")
    parser.add_argument("--host", default=SERVER_HOST, help=f"server address (default {SERVER_HOST})")
    parser.add_argument("--port", type=int, default=SERVER_PORT, help=f"server TCP port (default {SERVER_PORT})")
    parser.add_argument("--data-dir", default=CLIENT_DATA_DIR,
                        help=f"folder for this client's keys and pins (default {CLIENT_DATA_DIR})")
    return parser.parse_args(argv)


HELP_TEXT = """Commands:
  /users              list online users
  /to <user>          send following lines to <user>
  @<user> <message>   send one message to <user>
  /fingerprint        show your own key fingerprint
  /verify <user>      show a safety code to compare with <user> in person or by phone
  /keys               list the keys you have pinned
  /trust <user>       accept <user>'s new key after a key-change warning
  /passwd             change your password
  /help               show this list
  /quit               disconnect"""


def _stop_pipeline(sock, *queues) -> None:
    for q in queues:
        q.put(None)
    # shutdown first: close() alone leaves the connection open while the
    # receiver thread's makefile() still references the socket.
    shutdown_socket(sock)
    sock.close()


def main() -> None:
    args = parse_args()
    print("=== Secugraphy Secure Chat Client ===")
    choice = input("[1] Register new user\n[2] Login\nSelect option: ").strip()
    registering = choice == "1"

    username = input("Username: ").strip()
    if not is_valid_username(username):
        print("[ERROR] Invalid username: use 1-32 letters, digits, '_' or '-' (and not 'server').")
        return
    # getpass hides the password; it is not stripped, so spaces are part of it.
    password = getpass.getpass("Password: ")
    store = ClientStore(username, args.data_dir)

    if registering:
        try:
            check_new_credentials(username, password)
        except ValueError as exc:
            print(f"[ERROR] {exc}")
            return
        if getpass.getpass("Repeat password: ") != password:
            print("[ERROR] The passwords do not match.")
            return
        if store.has_identity():
            print(f"[ERROR] This computer already has a key for '{username}' in {store.dir}. Log in instead.")
            return
        print("[INIT] Generating your RSA-2048 key pair (the private key stays on this computer)...")
        own_private_pem, own_public_pem = store.create_identity(password)
    else:
        # The private key is needed to sign the handshake, so unlock it before connecting.
        try:
            own_private_pem, own_public_pem = store.load_identity(password)
        except FileNotFoundError:
            print(f"[ERROR] No key for '{username}' in {store.dir}. Register first, "
                  "or pass --data-dir pointing at your client data.")
            return
        except ValueError:
            print("[ERROR] Wrong password.")
            return

    def connect():
        try:
            conn = socket.create_connection((args.host, args.port), timeout=10)
        except ConnectionRefusedError:
            print(f"[ERROR] No server is listening on {args.host}:{args.port}. Is server.py running?")
            return None, None
        except OSError as exc:
            print(f"[ERROR] Cannot connect to {args.host}:{args.port}: {exc}")
            return None, None
        return conn, conn.makefile("rb")

    # --- Step 0: Pinned server key (trust on first use) ---
    sid = server_id(args.host, args.port)
    server_pub_pem = store.server_pin(sid)
    if server_pub_pem is None:
        # Fetch on a short connection of its own: comparing a fingerprint takes a
        # person longer than the server waits for HELLO (server.AUTH_TIMEOUT).
        try:
            offered = fetch_server_key_once(args.host, args.port)
        except ConnectionRefusedError:
            print(f"[ERROR] No server is listening on {args.host}:{args.port}. Is server.py running?")
            return
        except (HandshakeError, OSError) as exc:
            print(f"[ERROR] Could not get the server's key: {exc}")
            return
        if not confirm_server_key(sid, offered):
            print("[ERROR] Server key not trusted; disconnecting.")
            return
        store.pin_server(sid, offered)
        server_pub_pem = offered
        print(f"[TRUST] Server key pinned for {sid}.")

    sock, sock_file = connect()
    if sock is None:
        return
    try:
        # --- Step 1: Signed ECDH handshake (checked against the pinned key) ---
        k_c2s, k_s2c, h = perform_handshake(sock, sock_file, server_pub_pem)
    except HandshakeError as exc:
        print("[WARNING] !!! Could not authenticate the server !!!")
        print(f"[WARNING] {exc}")
        print("[WARNING] If the server's key really changed, ask its operator for the new "
              f"fingerprint and remove '{sid}' from {store.servers_path}.")
        sock.close()
        return
    except OSError as exc:
        print(f"[ERROR] Handshake failed: {exc}")
        sock.close()
        return
    # Timeout only for connecting and the handshake; the chat itself may stay idle.
    sock.settimeout(None)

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
    logged_in = threading.Event()

    def socket_receiver():
        try:
            read_records(sock_file, in_cipher_q)
        except (OSError, ValueError):
            pass
        if logged_in.is_set() and not disconnected.is_set():
            disconnected.set()
            print("\n[INFO] Server closed the connection. Press Enter to exit.")
        in_cipher_q.put(None)

    threading.Thread(target=socket_receiver, daemon=True).start()

    # --- Step 3: Encrypted login or registration (password + signature) ---
    if registering:
        first = build_register(username, password, own_private_pem, own_public_pem, h)
        expected = REGISTER_OK
    else:
        first = build_auth(username, password, own_private_pem, h)
        expected = AUTH_OK
    out_plain_q.put(encode_json(first))

    try:
        raw = in_plain_q.get(timeout=15)
        auth_resp = decode_json(raw) if raw is not None else None
    except (queue.Empty, ValueError):
        auth_resp = None

    failure = None
    if not auth_resp or auth_resp.get("type") != expected:
        failure = auth_resp.get("reason") if auth_resp else "no answer from server"
        if registering and auth_resp and auth_resp.get("type") == AUTH_FAIL:
            store.delete_identity()  # the server refused: no account uses this key
    elif registering:
        try:
            check_register_ok(auth_resp, server_pub_pem, username, own_public_pem)
        except ValueError as exc:
            failure = str(exc)
    if failure is not None:
        print(f"[ERROR] {'Registration' if registering else 'Authentication'} failed: {failure}")
        _stop_pipeline(sock, out_plain_q, out_cipher_q, in_cipher_q, in_plain_q)
        return
    logged_in.set()
    if registering:
        print(f"[OK] User '{username}' registered. Your keys are in {store.dir}.")

    # Keys checked against a server-signed record and the user's pins. Only these are used.
    peer_pubkeys: dict[str, bytes] = {}
    # Keys that differ from the pinned one, waiting for /trust.
    pending_keys: dict[str, bytes] = {}
    # Why the last lookup for a user failed (server error, bad record, changed key).
    key_errors: dict[str, str] = {}
    pubkey_cond = threading.Condition()
    passwd_replies: queue.Queue = queue.Queue()
    # Envelopes are opened on their own thread: opening one may need a GET_PUBKEY
    # round trip, whose answer arrives on the inbound thread.
    e2e_in_q: queue.Queue = queue.Queue()
    e2e_sender = E2ESender(username, own_private_pem)
    e2e_receiver = E2EReceiver(username, own_private_pem)

    print(f"[SECURE CHANNEL READY] Connected as '{username}'.")
    print(f"Your key fingerprint: {format_fingerprint(fingerprint(own_public_pem))}")
    print("Commands: /users | /to <user> | @<user> <msg> | /verify <user> | /help | /quit\n")

    def say(line: str) -> None:
        print(f"\r{line}\n> ", end="", flush=True)

    def send_control(payload: dict) -> None:
        out_plain_q.put(encode_json(payload))

    def changed_key_message(peer_user: str) -> str:
        return (f"The key for '{peer_user}' has CHANGED. Messages to and from "
                f"'{peer_user}' are blocked until you run /trust {peer_user}.")

    def get_peer_pubkey(target: str, timeout: float = 5.0) -> bytes:
        """The key for target that passed the record check and matches the pin."""
        with pubkey_cond:
            if target in peer_pubkeys:
                return peer_pubkeys[target]
            if target in pending_keys:
                raise ValueError(changed_key_message(target))
            key_errors.pop(target, None)
        send_control({"type": GET_PUBKEY, "username": target})
        with pubkey_cond:
            answered = pubkey_cond.wait_for(
                lambda: target in peer_pubkeys or target in key_errors,
                timeout=timeout,
            )
            if target in peer_pubkeys:
                return peer_pubkeys[target]
            if not answered:
                raise TimeoutError(f"Timed out fetching public key for '{target}'.")
            raise ValueError(key_errors[target])

    def handle_pubkey(pkt: dict) -> None:
        try:
            peer_user, pub_pem = check_pubkey_packet(pkt, server_pub_pem)
        except ValueError as exc:
            say(f"[TAMPER ALERT] {exc}")
            claimed = pkt.get("username")
            if isinstance(claimed, str):
                with pubkey_cond:
                    key_errors[claimed] = str(exc)
                    pubkey_cond.notify_all()
            return
        status = store.check_peer_key(peer_user, pub_pem)
        if status == KEY_CHANGED:
            with pubkey_cond:
                pending_keys[peer_user] = pub_pem
                key_errors[peer_user] = changed_key_message(peer_user)
                pubkey_cond.notify_all()
            say(f"[WARNING] !!! The key for '{peer_user}' is not the one you pinned !!!\n"
                f"[WARNING] New fingerprint: {format_fingerprint(fingerprint(pub_pem))}\n"
                f"[WARNING] This happens if {peer_user} registered again, or if someone is "
                f"impersonating them. Check with /verify after /trust, in person or by phone.")
            return
        if status == KEY_NEW:
            store.pin_peer_key(peer_user, pub_pem)
            say(f"[KEYS] First key seen for '{peer_user}', now pinned: "
                f"{format_fingerprint(fingerprint(pub_pem))}\n"
                f"[KEYS] Run /verify {peer_user} to check it with them.")
        with pubkey_cond:
            peer_pubkeys[peer_user] = pub_pem
            pubkey_cond.notify_all()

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
            if pkt_type == USERS:
                users = pkt.get("users", [])
                if isinstance(users, list):
                    say(f"[ONLINE] {', '.join(str(u) for u in users)}")
            elif pkt_type == PUBKEY:
                handle_pubkey(pkt)
            elif pkt_type in (PASSWD_OK, PASSWD_FAIL):
                passwd_replies.put(pkt)
            elif pkt_type == ERROR:
                reason = str(pkt.get("reason", "Unknown error"))
                about = pkt.get("username")
                if isinstance(about, str):  # answer to a GET_PUBKEY
                    with pubkey_cond:
                        key_errors[about] = reason
                        pubkey_cond.notify_all()
                say(f"[SERVER] {reason}")
            elif pkt_type == E2E_MSG:
                e2e_in_q.put(pkt)
        e2e_in_q.put(None)

    def e2e_handler():
        """Checks, in order: pinned sender key, signature, freshness, decryption."""
        while True:
            pkt = e2e_in_q.get()
            if pkt is None:
                break
            try:
                claimed = envelope_sender(pkt)
                try:
                    sender_pub = get_peer_pubkey(claimed)
                except (ValueError, TimeoutError) as exc:
                    say(f"[WARNING] Dropped a message claiming to be from {claimed!r}: {exc}")
                    continue
                sender, text = e2e_receiver.open(pkt, sender_pub)
            except ReplayError as exc:
                say(f"[REPLAY] Dropped: {exc}")
            except TamperError as exc:
                say(f"[TAMPER ALERT] Dropped: {exc}")
            except E2EError as exc:
                say(f"[WARNING] Dropped an invalid message: {exc}")
            else:
                say(f"[{sender}]: {text}")

    threading.Thread(target=inbound_handler, daemon=True).start()
    threading.Thread(target=e2e_handler, daemon=True).start()

    def cmd_verify(target: str) -> None:
        if target == username:
            print("[INFO] Use /fingerprint for your own key.")
            return
        pub_pem = get_peer_pubkey(target)
        code = safety_code(fingerprint(own_public_pem), fingerprint(pub_pem))
        print(f"[VERIFY] Safety code for you and '{target}':  {code}")
        print(f"[VERIFY] '{target}' runs /verify {username} and reads theirs to you, in person "
              "or by phone. If the codes match, neither of you was given a fake key.")

    def cmd_keys() -> None:
        keys = store.known_keys()
        if not keys:
            print("[KEYS] No pinned keys yet.")
        for name in sorted(keys):
            fp = keys[name].get("fingerprint", "?") if isinstance(keys[name], dict) else "?"
            flag = "  (CHANGED key pending /trust)" if name in pending_keys else ""
            print(f"[KEYS] {name:<16} {format_fingerprint(fp)}{flag}")

    def cmd_trust(target: str) -> None:
        with pubkey_cond:
            pub_pem = pending_keys.pop(target, None)
        if pub_pem is None:
            print(f"[INFO] No changed key is waiting for '{target}'.")
            return
        store.pin_peer_key(target, pub_pem)
        with pubkey_cond:
            peer_pubkeys[target] = pub_pem
        print(f"[KEYS] New key for '{target}' pinned. Run /verify {target} to check it with them.")

    def cmd_passwd() -> None:
        """Changes the password on the server, then re-encrypts the local private key."""
        old = getpass.getpass("Current password: ")
        try:
            store.load_identity(old)
        except ValueError:
            print("[ERROR] Wrong current password.")
            return
        new = getpass.getpass("New password: ")
        try:
            check_new_credentials(username, new)
        except ValueError as exc:
            print(f"[ERROR] {exc}")
            return
        if getpass.getpass("Repeat new password: ") != new:
            print("[ERROR] The passwords do not match.")
            return
        while not passwd_replies.empty():
            passwd_replies.get_nowait()
        send_control({"type": PASSWD, "old_password": old, "new_password": new})
        try:
            reply = passwd_replies.get(timeout=15)
        except queue.Empty:
            print("[ERROR] No answer from the server; your password was not changed.")
            return
        if reply.get("type") != PASSWD_OK:
            print(f"[ERROR] Password not changed: {reply.get('reason', 'refused')}")
            return
        # Server first, then the local key file: the key stays unlocked by the new password.
        store.rewrap_identity(old, new)
        print("[OK] Password changed on the server and for your local private key.")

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
            command, _, arg = stripped.partition(" ")
            arg = arg.strip()
            try:
                if stripped == "/quit":
                    break
                if stripped == "/help":
                    print(HELP_TEXT)
                    continue
                if stripped == "/users":
                    send_control({"type": LIST_USERS})
                    continue
                if stripped == "/fingerprint":
                    print(f"[KEYS] Your fingerprint: {format_fingerprint(fingerprint(own_public_pem))}")
                    continue
                if stripped == "/keys":
                    cmd_keys()
                    continue
                if stripped == "/passwd":
                    cmd_passwd()
                    continue
                if command in ("/verify", "/trust", "/to"):
                    if not arg:
                        print(f"[INFO] Usage: {command} <username>")
                    elif command == "/verify":
                        cmd_verify(arg)
                    elif command == "/trust":
                        cmd_trust(arg)
                    else:
                        active_recipient = arg
                        print(f"[INFO] Active recipient set to '{active_recipient}'.")
                    continue
                if stripped.startswith("/"):
                    print(f"[INFO] Unknown command {command}. Type /help.")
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

                pub_pem = get_peer_pubkey(target)
                send_control(e2e_sender.seal(target, pub_pem, msg_text))
            except (ValueError, TimeoutError) as exc:
                print(f"[ERROR] {exc}")
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        disconnected.set()
        _stop_pipeline(sock, out_plain_q, out_cipher_q, in_cipher_q, in_plain_q)


if __name__ == "__main__":
    main()
