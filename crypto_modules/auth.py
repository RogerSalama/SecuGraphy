"""Module 5: Authentication.

Password-based authentication backed by salted PBKDF2-HMAC-SHA256 digests.

keys/users.json layout:
    {
      "alice": {"salt": "<32 hex chars>", "hash": "<32 hex chars>"},
      ...
    }

Registration also gives each user an RSA-2048 identity keypair:
    keys/<username>_pub.pem   public key (plain PEM)
    keys/<username>_priv.enc  private key, encrypted at rest with the user's password
                              (key_manager.save_encrypted_private_key)

The salt in users.json and the salt inside <username>_priv.enc are two separate
random values. If they were the same, the stored password hash would be exactly
the AES key that unlocks the private key file.
"""
import hmac
import json
import os
import re
import threading

from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.config import SALT_LEN
from crypto_modules.hashing import derive_key
from crypto_modules.key_manager import (
    load_encrypted_private_key,
    save_encrypted_private_key,
)

# Read at call time (not import time) so tests can point it at a temporary folder.
KEYS_DIR = "keys"
USERS_FILE_NAME = "users.json"

# Usernames end up in file names (keys/<username>_pub.pem), so only allow charactersthat cannot escape keys/ ("../", "\", ":") or collide with the server's own key files.
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
_RESERVED_USERNAMES = {"server"}

# Shortest password register_user accepts.
MIN_PASSWORD_LEN = 8

# Serializes read-modify-write of users.json between threads of one process.
_users_lock = threading.Lock()

# Used by verify_user() for unknown usernames, so a wrong username costs the samePBKDF2 work as a wrong password and response time does not reveal which users exist.
_DUMMY_SALT = os.urandom(SALT_LEN)


def _users_path() -> str:
    return os.path.join(KEYS_DIR, USERS_FILE_NAME)


def _load_users() -> dict:
    path = _users_path()
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _save_users(users: dict) -> None:
    # Write to a temp file then rename, so a crash mid-write never leaves a half-written users.json that would lock every user out.
    path = _users_path()
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=2)
    os.replace(tmp_path, path)


def is_valid_username(username: str) -> bool:
    """True if username is 1-32 chars of letters, digits, '_' or '-' and is not reserved."""
    return (
        isinstance(username, str)
        and bool(_USERNAME_RE.match(username))
        and username.lower() not in _RESERVED_USERNAMES
    )


def user_exists(username: str) -> bool:
    """True if username is registered in keys/users.json."""
    if not is_valid_username(username):
        return False
    with _users_lock:
        return username in _load_users()


def register_user(username: str, password: str) -> None:
    """Registers a new user.

    1. Generates a fresh 16-byte salt and stores (salt, PBKDF2(password, salt)) in keys/users.json.
    2. Generates an RSA-2048 keypair, saves keys/<username>_pub.pem and the password-encrypted
       keys/<username>_priv.enc.

    Raises ValueError if the username is invalid or taken, or the password is shorter
    than MIN_PASSWORD_LEN characters.
    """
    if not is_valid_username(username):
        raise ValueError(
            "Invalid username: use 1-32 letters, digits, '_' or '-' (and not 'server')."
        )
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Password must be at least {MIN_PASSWORD_LEN} characters.")

    os.makedirs(KEYS_DIR, exist_ok=True)

    with _users_lock:
        users = _load_users()
        if username in users:
            raise ValueError(f"User '{username}' is already registered.")

        # os.urandom is the OS CSPRNG (what Crypto.Random uses too); the README's import
        # matrix doesn't list Crypto.Random for auth.py, so use the stdlib source directly.
        salt = os.urandom(SALT_LEN)
        password_hash = derive_key(password, salt)

        # Key files first, users.json last: a user only counts as registered once
        # their keys exist on disk.
        private_pem, public_pem = generate_rsa_keypair()
        with open(os.path.join(KEYS_DIR, f"{username}_pub.pem"), "wb") as f:
            f.write(public_pem)
        save_encrypted_private_key(
            os.path.join(KEYS_DIR, f"{username}_priv.enc"), private_pem, password
        )

        users[username] = {"salt": salt.hex(), "hash": password_hash.hex()}
        _save_users(users)


def verify_user(username: str, password: str) -> bool:
    """Checks a login attempt against keys/users.json.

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


def load_public_key(username: str) -> bytes:
    """Reads and returns keys/<username>_pub.pem for a valid registered username."""
    if not is_valid_username(username):
        raise ValueError(f"Invalid username: '{username}'.")
    path = os.path.join(KEYS_DIR, f"{username}_pub.pem")
    if not os.path.exists(path):
        raise FileNotFoundError(f"Public key not found for user '{username}'.")
    with open(path, "rb") as f:
        return f.read()


def load_user_private_key(username: str, password: str) -> bytes:
    """Unlocks and returns keys/<username>_priv.enc using the user's password."""
    if not is_valid_username(username):
        raise ValueError(f"Invalid username: '{username}'.")
    path = os.path.join(KEYS_DIR, f"{username}_priv.enc")
    return load_encrypted_private_key(path, password)
