"""Client-side storage: one folder per user, never shared with the server.

    client_data/<username>/
        identity_priv.enc   RSA private key, encrypted with the user's password
                            (key_manager.save_encrypted_private_key)
        identity_pub.pem    the matching public key
        known_servers.json  pinned server keys:  {"host:port": {"fingerprint", "public_pem"}}
        known_keys.json     pinned peer keys:    {"bob": {"fingerprint", "public_pem", "first_seen"}}

Pins follow trust on first use (TOFU), like SSH's known_hosts: the first key
seen for a server or a user is saved, and any later different key is refused
until the user deliberately accepts it.
"""
import json
import os
import time

from crypto_modules.asymmetric import generate_rsa_keypair
from crypto_modules.key_directory import fingerprint
from crypto_modules.key_manager import (
    load_encrypted_private_key,
    save_encrypted_private_key,
)

DATA_DIR = "client_data"

# Results of ClientStore.check_peer_key
KEY_NEW = "new"          # never seen this user before
KEY_MATCH = "match"      # same key as the pinned one
KEY_CHANGED = "changed"  # differs from the pinned key: refuse until /trust


def _read_json(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, dict) else {}


def _write_json(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    os.replace(tmp, path)


class ClientStore:
    def __init__(self, username: str, data_dir: str | None = None):
        # username must already be valid (auth.is_valid_username), since it names a folder.
        self.username = username
        self.dir = os.path.join(data_dir or DATA_DIR, username)
        self.priv_path = os.path.join(self.dir, "identity_priv.enc")
        self.pub_path = os.path.join(self.dir, "identity_pub.pem")
        self.servers_path = os.path.join(self.dir, "known_servers.json")
        self.keys_path = os.path.join(self.dir, "known_keys.json")

    # --- Own identity keypair ---

    def has_identity(self) -> bool:
        return os.path.exists(self.priv_path)

    def create_identity(self, password: str) -> tuple[bytes, bytes]:
        """Generates and saves a new RSA keypair. Returns (private_pem, public_pem).

        Refuses to overwrite an existing identity, which would make the
        registered account unusable.
        """
        if self.has_identity():
            raise ValueError(f"A key for '{self.username}' already exists in {self.dir}.")
        os.makedirs(self.dir, exist_ok=True)
        private_pem, public_pem = generate_rsa_keypair()
        save_encrypted_private_key(self.priv_path, private_pem, password)
        with open(self.pub_path, "wb") as f:
            f.write(public_pem)
        return private_pem, public_pem

    def delete_identity(self) -> None:
        """Removes the keypair files, e.g. after the server refused a registration."""
        for path in (self.priv_path, self.pub_path):
            if os.path.exists(path):
                os.remove(path)

    def load_identity(self, password: str) -> tuple[bytes, bytes]:
        """Returns (private_pem, public_pem). Raises FileNotFoundError if there is no
        key for this user, ValueError if the password is wrong."""
        private_pem = load_encrypted_private_key(self.priv_path, password)
        with open(self.pub_path, "rb") as f:
            public_pem = f.read()
        return private_pem, public_pem

    def rewrap_identity(self, old_password: str, new_password: str) -> None:
        """Re-encrypts the private key under a new password (/passwd)."""
        private_pem = load_encrypted_private_key(self.priv_path, old_password)
        tmp = self.priv_path + ".tmp"
        save_encrypted_private_key(tmp, private_pem, new_password)
        os.replace(tmp, self.priv_path)

    # --- Pinned server keys ---

    def server_pin(self, server_id: str) -> bytes | None:
        entry = _read_json(self.servers_path).get(server_id)
        if not isinstance(entry, dict) or not isinstance(entry.get("public_pem"), str):
            return None
        return entry["public_pem"].encode("ascii")

    def pin_server(self, server_id: str, public_pem: bytes) -> None:
        os.makedirs(self.dir, exist_ok=True)
        servers = _read_json(self.servers_path)
        servers[server_id] = {
            "fingerprint": fingerprint(public_pem),
            "public_pem": public_pem.decode("ascii"),
        }
        _write_json(self.servers_path, servers)

    # --- Pinned peer keys ---

    def known_keys(self) -> dict:
        return _read_json(self.keys_path)

    def check_peer_key(self, username: str, public_pem: bytes) -> str:
        """KEY_NEW, KEY_MATCH or KEY_CHANGED for username's key compared with the pin."""
        entry = self.known_keys().get(username)
        if not isinstance(entry, dict):
            return KEY_NEW
        return KEY_MATCH if entry.get("fingerprint") == fingerprint(public_pem) else KEY_CHANGED

    def pin_peer_key(self, username: str, public_pem: bytes) -> None:
        """Saves (or, after /trust, replaces) the pinned key for username."""
        os.makedirs(self.dir, exist_ok=True)
        keys = self.known_keys()
        keys[username] = {
            "fingerprint": fingerprint(public_pem),
            "public_pem": public_pem.decode("ascii"),
            "first_seen": int(time.time()),
        }
        _write_json(self.keys_path, keys)
