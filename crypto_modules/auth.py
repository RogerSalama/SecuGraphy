"""Module 5: Authentication (server side).

The server's user store: salted PBKDF2-HMAC-SHA256 password hashes plus each
user's public key and the key record the server signed for it.

<DATA_DIR>/users.json layout:
    {
      "alice": {
        "salt": "<32 hex chars>",
        "hash": "<32 hex chars>",
        "public_pem": "<PEM text>",
        "record": {"username": "alice", "fingerprint": "<64 hex>", "issued_at": 1797000000},
        "record_sig": "<hex RSA-PSS signature by the server>"
      },
      ...
    }

The server never sees a user's private key: the client generates the keypair
and keeps the private half (see keystore.py). Registration over the network
sends only the public key, with a signature proving the client holds the
matching private key (server.py checks that before calling register_user).
"""
import hmac
import json
import os
import re
import threading

from crypto_modules.config import SALT_LEN
from crypto_modules.hashing import derive_key

# Read at call time (not import time) so server.py and tests can point it elsewhere.
DATA_DIR = "server_data"
USERS_FILE_NAME = "users.json"

# Usernames end up in client folder names (client_data/<username>/), so only allow
# characters that cannot escape the folder ("../", "\", ":").
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_RESERVED_USERNAMES = {"server"}

# Shortest password register_user accepts.
MIN_PASSWORD_LEN = 8

# Serializes read-modify-write of users.json between threads of one process.
_users_lock = threading.Lock()

# Used by verify_user() for unknown usernames, so a wrong username costs the same
# PBKDF2 work as a wrong password and response time does not reveal which users exist.
_DUMMY_SALT = os.urandom(SALT_LEN)


def _users_path() -> str:
    return os.path.join(DATA_DIR, USERS_FILE_NAME)


def _load_users() -> dict:
    path = _users_path()
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_users(users: dict) -> None:
    # Write to a temp file then rename, so a crash mid-write never leaves a
    # half-written users.json that would lock every user out.
    os.makedirs(DATA_DIR, exist_ok=True)
    path = _users_path()
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)
    os.replace(tmp_path, path)


def _new_password_entry(password: str) -> dict:
    # os.urandom is the OS CSPRNG (what Crypto.Random uses too).
    salt = os.urandom(SALT_LEN)
    return {"salt": salt.hex(), "hash": derive_key(password, salt).hex()}


def is_valid_username(username) -> bool:
    """True if username is 1-32 chars of letters, digits, '_' or '-' and is not reserved."""
    return (
        isinstance(username, str)
        and bool(_USERNAME_RE.match(username))
        and username.lower() not in _RESERVED_USERNAMES
    )


def check_new_credentials(username, password) -> None:
    """Raises ValueError if username or password would be refused by register_user.

    Clients call this before generating a keypair so a typo fails fast.
    """
    if not is_valid_username(username):
        raise ValueError(
            "Invalid username: use 1-32 letters, digits, '_' or '-' (and not 'server')."
        )
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")


def user_exists(username: str) -> bool:
    """True if username is registered in users.json."""
    if not is_valid_username(username):
        return False
    with _users_lock:
        return username in _load_users()


def register_user(username: str, password: str, public_pem: bytes,
                  record: dict, record_sig: bytes) -> None:
    """Stores a new user: (salt, PBKDF2(password, salt)), the user's public key,
    and the key record the server signed for it.

    The caller (server.py) has already checked that the client holds the private
    key for public_pem and has signed record. Raises ValueError if the username
    is invalid or taken, or the password is too short.
    """
    check_new_credentials(username, password)
    entry = _new_password_entry(password)  # slow PBKDF2 outside the lock
    entry.update({
        "public_pem": public_pem.decode("ascii"),
        "record": record,
        "record_sig": record_sig.hex(),
    })
    with _users_lock:
        users = _load_users()
        if username in users:
            raise ValueError(f"User '{username}' is already registered.")
        users[username] = entry
        _save_users(users)


def verify_user(username: str, password: str) -> bool:
    """Checks a login attempt against users.json.

    Recomputes PBKDF2(password, stored_salt) and compares it with the stored hash in
    constant time. Returns False (never raises) for unknown users, wrong passwords,
    or malformed input, since username and password arrive from the network.
    """
    if not isinstance(username, str) or not isinstance(password, str):
        return False

    record = None
    if is_valid_username(username):
        with _users_lock:
            try:
                record = _load_users().get(username)
            except (OSError, ValueError):
                record = None

    try:
        salt = bytes.fromhex(record["salt"])
        stored_hash = bytes.fromhex(record["hash"])
    except (TypeError, KeyError, ValueError):
        # Unknown user or corrupt record: still pay the PBKDF2 cost, then fail.
        derive_key(password, _DUMMY_SALT)
        return False

    candidate_hash = derive_key(password, salt, dk_len=len(stored_hash))
    return hmac.compare_digest(candidate_hash, stored_hash)


class WrongPasswordError(ValueError):
    """The password given to confirm an action does not match the stored hash."""


def change_password(username: str, old_password: str, new_password: str) -> None:
    """Replaces the stored hash after checking the old password.

    Raises WrongPasswordError if the old password is wrong, ValueError if the
    new one is too short.
    """
    if not isinstance(new_password, str) or len(new_password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")
    if not verify_user(username, old_password):
        raise WrongPasswordError("Old password is wrong.")
    entry = _new_password_entry(new_password)
    with _users_lock:
        users = _load_users()
        if username not in users:
            raise ValueError(f"User '{username}' is not registered.")
        users[username].update(entry)
        _save_users(users)


def _entry(username: str) -> dict:
    if not is_valid_username(username):
        raise ValueError(f"Invalid username: '{username}'.")
    with _users_lock:
        entry = _load_users().get(username)
    if entry is None:
        raise FileNotFoundError(f"No registered user '{username}'.")
    return entry


def load_public_key(username: str) -> bytes:
    """Returns the registered public key (PEM) of username."""
    return _entry(username)["public_pem"].encode("ascii")


def load_key_record(username: str) -> tuple[bytes, dict, bytes]:
    """Returns (public_pem, record, record_sig) for a registered username."""
    entry = _entry(username)
    return (entry["public_pem"].encode("ascii"), entry["record"],
            bytes.fromhex(entry["record_sig"]))
