"""Wire format shared by server.py and client.py.

Every packet is one line of JSON terminated by "\\n".

Server key fetch (plaintext, optional, only before HELLO):
    C -> S  {"type": "GET_SERVER_KEY"}
    S -> C  {"type": "SERVER_KEY", "public_pem": b64 PEM}
  A client with no pinned key for this server asks for it, shows the fingerprint
  to the user, and pins it only if the user confirms it.

Handshake (plaintext, signed ECDH; see crypto_modules/key_exchange.py):
    C -> S  {"type": "HELLO", "client_eph": b64 DER P-256, "client_nonce": b64 16 bytes}
    S -> C  {"type": "SERVER_HELLO", "server_eph": b64, "server_nonce": b64,
             "server_sig": b64 RSA-PSS(server key, h)}
  h = transcript_hash(...). Both sides derive k_c2s and k_s2c with ECDH + HKDF.

Everything after that is a MSG record (client sends under k_c2s, server under
k_s2c), whose fields come from the EncryptionWorker:
    {"type": "MSG", "seq": int, "nonce": b64, "ciphertext": b64, "tag": b64}
seq is authenticated by the EAX tag (worker.py); there is no plaintext hash.

First encrypted packet from the client: either log in or register.
    AUTH      {"username", "password", "client_sig"}
    REGISTER  {"username", "password", "public_pem": b64, "client_sig"}
  client_sig = RSA-PSS(user's private key, h || "client"). For REGISTER it proves
  the client holds the private key of the public key it is registering.
    S -> C  AUTH_OK | AUTH_FAIL {"reason"}
            REGISTER_OK {"record", "record_sig"} | AUTH_FAIL {"reason"}

After login:
    LIST_USERS -> USERS {"users"}
    GET_PUBKEY {"username"} -> PUBKEY {"username", "public_pem", "record", "record_sig"}
    PASSWD {"old_password", "new_password"} -> PASSWD_OK | PASSWD_FAIL {"reason"}
    E2E_MSG (relayed to the recipient)
"""
import base64
import json
import queue
import socket
import sys
import threading

# Longest accepted line, in bytes. A peer that sends more is cut off instead of
# making us buffer without limit.
MAX_LINE = 64 * 1024

# Message types
MSG = "MSG"
GET_SERVER_KEY = "GET_SERVER_KEY"
SERVER_KEY = "SERVER_KEY"
HELLO = "HELLO"
SERVER_HELLO = "SERVER_HELLO"
AUTH = "AUTH"
AUTH_OK = "AUTH_OK"
AUTH_FAIL = "AUTH_FAIL"
REGISTER = "REGISTER"
REGISTER_OK = "REGISTER_OK"
PASSWD = "PASSWD"
PASSWD_OK = "PASSWD_OK"
PASSWD_FAIL = "PASSWD_FAIL"
LIST_USERS = "LIST_USERS"
USERS = "USERS"
GET_PUBKEY = "GET_PUBKEY"
PUBKEY = "PUBKEY"
E2E_MSG = "E2E_MSG"
ERROR = "ERROR"

# The client signs h || CLIENT_SIG_LABEL in AUTH and REGISTER, so its signature can never be
# mistaken for (or replayed as) a signature made in another role.
CLIENT_SIG_LABEL = b"client"


class ProtocolError(ValueError):
    """The peer sent something that breaks the protocol; the connection should close."""


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise ProtocolError("Expected a base64 string.")
    try:
        return base64.b64decode(text, validate=True)
    except ValueError as exc:
        raise ProtocolError(f"Bad base64: {exc}") from exc


def send_json(sock: socket.socket, payload: dict) -> None:
    sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))


def recv_json(sock_file) -> dict | None:
    """Reads one JSON object. Returns None at end of stream.

    Raises ProtocolError for an over-long line or anything that is not a JSON object.
    """
    line = sock_file.readline(MAX_LINE + 1)
    if not line:
        return None
    if len(line) > MAX_LINE:
        raise ProtocolError(f"Line longer than {MAX_LINE} bytes.")
    try:
        pkt = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Malformed JSON line: {exc}") from exc
    if not isinstance(pkt, dict):
        raise ProtocolError("Expected a JSON object.")
    return pkt


def record_to_packet(item: tuple) -> dict:
    """Turns an EncryptionWorker output tuple into a MSG packet."""
    seq, nonce, ciphertext, tag = item
    return {"type": MSG, "seq": seq, "nonce": b64e(nonce), "ciphertext": b64e(ciphertext),
            "tag": b64e(tag)}


def packet_to_record(pkt: dict) -> tuple:
    """Turns a MSG packet into a DecryptionWorker input tuple. Raises ProtocolError if malformed."""
    try:
        seq = pkt["seq"]
        record = (seq, b64d(pkt["nonce"]), b64d(pkt["ciphertext"]), b64d(pkt["tag"]))
    except KeyError as exc:
        raise ProtocolError(f"MSG packet missing field {exc}") from exc
    # bool is a subclass of int in Python; reject it explicitly.
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise ProtocolError(f"Bad sequence number: {seq!r}")
    return record


def encode_json(payload: dict) -> bytes:
    return json.dumps(payload).encode("utf-8")


def decode_json(raw: bytes) -> dict:
    """Parses a decrypted payload. Raises ProtocolError unless it is a JSON object."""
    try:
        pkt = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Expected JSON payload: {exc}") from exc
    if not isinstance(pkt, dict):
        raise ProtocolError("Expected JSON object.")
    return pkt


def shutdown_socket(sock: socket.socket) -> None:
    """Closes both directions so blocked readers wake up. Safe to call twice.

    On Windows, shutdown() sends FIN but does not wake a thread already blocked
    in recv() on the same socket; that thread waits until the peer hangs up, so a
    peer that stays connected after a tamper alert would keep its session (and
    its username) alive. Closing the OS handle does wake it, with an OSError.
    On POSIX shutdown() is enough, and closing a descriptor another thread is
    reading would be unsafe (the number can be reused), so it is left open.
    """
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    if sys.platform == "win32" and sock.fileno() != -1:
        try:
            # detach() hands over the handle without touching makefile() reference
            # counts; closing that bare handle releases it immediately.
            socket.socket(fileno=sock.detach()).close()
        except OSError:
            pass


def start_record_writer(sock: socket.socket, out_cipher_q: queue.Queue) -> threading.Thread:
    """Starts a thread that sends every record from out_cipher_q until it gets None."""
    def run():
        while True:
            item = out_cipher_q.get()
            if item is None:
                break
            try:
                send_json(sock, record_to_packet(item))
            except OSError:
                break

    thread = threading.Thread(target=run, daemon=True, name="RecordWriter")
    thread.start()
    return thread


def read_records(sock_file, in_cipher_q: queue.Queue) -> None:
    """Feeds MSG records from the socket into in_cipher_q until the stream ends.

    Raises ProtocolError on a malformed packet, OSError on socket errors.
    """
    while True:
        pkt = recv_json(sock_file)
        if pkt is None:
            return
        if pkt.get("type") != MSG:
            raise ProtocolError(f"Unexpected plaintext packet: {pkt.get('type')!r}")
        in_cipher_q.put(packet_to_record(pkt))
