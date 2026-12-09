# Secugraphy

**Secugraphy** is a Python-based hybrid-cryptography communication suite. It protects both **data at rest** (password-encrypted private keys on disk) and **data in transit** (authenticated, end-to-end encrypted TCP messaging) by combining asymmetric key exchange, symmetric stream encryption, cryptographic hashing, and multithreaded producer-consumer queues.

---

## Cryptographic Architecture Overview

| Security Requirement | Algorithm / Mechanism | Purpose in Secugraphy |
| :--- | :--- | :--- |
| **Symmetric Block Cipher** | **AES-128** (`MODE_EAX`) | Encrypts and authenticates every channel record (with its sequence number as associated data), every end-to-end message and every stored private key. |
| **Public Key Cryptosystem** | **RSA-2048** (OAEP and PSS), **ECDH P-256** | RSA-PSS signs the handshake; ephemeral ECDH agrees on fresh channel keys per connection; RSA-OAEP wraps each end-to-end message key for its recipient. |
| **Cryptographic Hashing** | **SHA-256**, **HKDF-SHA256**, **PBKDF2-HMAC-SHA256** | Handshake transcript hash and signatures, channel key derivation, salted password hashing (600,000 rounds). |
| **Key Management** | Encrypted keystore, ephemeral keys | Private keys encrypted at rest under a password-derived key; separate client-to-server and server-to-client keys per connection, discarded at disconnect. |
| **Authentication** | Signed ECDH handshake + password | The server proves its identity with its RSA key; the user proves both the password and possession of their private key. |
| **Internet Service Security** | Multithreaded TCP server | Multi-client chat over TCP with worker-thread encryption, replay detection, and limits on line size, idle time, connections and login attempts. |

The design follows the station-to-station pattern (signed Diffie-Hellman), so a recording of a session stays unreadable even if a long-term RSA key is stolen later (forward secrecy). There is no certificate authority; see `docs/SecuGraphy-fix-plan.md` for how pinned keys and server-signed key records replace one (Phases 2 and 3).

---

## Quick Start

### 1. Environment Setup
Requires **Python 3.10 or newer** (the code uses `X | None` type hints) and **PyCryptodome 3.21 or newer** (for `Crypto.Protocol.DH.key_agreement`). Always run commands from the root `Secugraphy/` directory:

```bash
# Create and activate a virtual environment
python -m venv .venv

# Windows (PowerShell / CMD)
.venv\Scripts\activate

# Linux / macOS
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Running the Suite
Open two separate terminals inside `Secugraphy/`:

```bash
# Terminal 1: Start the secure server
python server.py                      # or: python server.py --host 0.0.0.0 --port 9000

# Terminal 2+: Start clients (register or log in)
python client.py                      # or: python client.py --host <server-ip> --port 9000

# Run all tests
python test_suite.py
```

Passwords are read without echo and must be at least 8 characters. If you have `keys/` files from before the 600,000-round PBKDF2 change, delete `keys/` and register again.

Once connected, each client unlocks its own RSA-2048 private key (`keys/<username>_priv.enc`) and communicates using 1-to-1 end-to-end encryption (the server acts as a blind relay and cannot decrypt messages):
- `/users` — list online users
- `/to <username>` — set active recipient for subsequent messages
- `@<username> <message>` — send a direct E2E-encrypted message to `<username>`
- `/quit` — disconnect

---

## Repository Folder Structure & File Responsibilities

```text
Secugraphy/
├── crypto_modules/              # Core cryptographic & security primitives (Modules 1–5)
│   ├── __init__.py              # Marks crypto_modules as an importable Python package
│   ├── config.py                # Shared crypto parameters (key/nonce/tag/salt sizes, RSA bits, PBKDF2 iterations)
│   ├── block_cipher.py          # Module 1: AES-128 (EAX mode) encryption & decryption
│   ├── asymmetric.py            # Module 2: RSA-2048 key generation, encryption & decryption
│   ├── hashing.py               # Module 3: SHA-256 digests & PBKDF2 key derivation
│   ├── signatures.py            # Module 2b: RSA-PSS signatures (SHA-256)
│   ├── key_exchange.py          # Module 4b: Ephemeral ECDH P-256 + HKDF-SHA256 channel keys
│   ├── key_manager.py           # Module 4: Message-key wrapping & password-protected disk keystore
│   └── auth.py                  # Module 5: Salted password registration & user authentication
├── keys/                        # Local keystore: users.json, public keys (*_pub.pem), encrypted private keys (*_priv.enc)
├── protocol.py                  # Shared wire format: JSON lines, MSG records, size limit, message types
├── worker.py                    # Multithreaded EncryptionWorker & DecryptionWorker (record layer with sequence numbers)
├── server.py                    # Module 6 (Host): Multi-client TCP server, handshake handler & message router
├── client.py                    # Module 6 (Client): Interactive CLI for encrypted TCP chat
├── tests/                       # Unit tests per module + integration tests over real sockets (test_e2e.py)
├── docs/                        # SRS, report sources, figures, fix plan and security review
├── test_suite.py                # Runs every tests/test_*.py
├── requirements.txt             # Python dependencies (pycryptodome>=3.21)
└── README.md                    # Project architecture, import rules, and data-flow documentation
```

### Detailed File Breakdown & Function Contracts

#### `crypto_modules/` (Cryptographic & Security Layer)

* **`crypto_modules/__init__.py`**
  * Empty package initialization file ensuring consistent root-relative imports across Windows, Linux, and macOS.

* **`crypto_modules/config.py` — Shared Parameters**
  * **What goes here:** Constants only, no imports: `AES_KEY_LEN`, `AES_NONCE_LEN`, `AES_TAG_LEN`, `RSA_KEY_BITS`, `SALT_LEN`, `PBKDF2_ITERATIONS`. Every crypto module reads its sizes from here so values that must agree (e.g. AES key size = session key size = PBKDF2 output size) can never drift apart.

* **`crypto_modules/block_cipher.py` — Module 1: Block Cipher**
  * **What goes here:** Stateless wrapper functions around `Crypto.Cipher.AES` using `AES.MODE_EAX`. Must instantiate a **new** `AES.new(key, AES.MODE_EAX)` object on every encryption call so each message gets a unique 16-byte nonce.
  * **Key Functions:**
    * `encrypt_aes(key: bytes, plaintext: bytes) -> tuple[bytes, bytes, bytes]`: Returns `(nonce, ciphertext, tag)`.
    * `decrypt_aes(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes`: Verifies `tag` via `decrypt_and_verify()` and returns plaintext (raises `ValueError` if tampered).

* **`crypto_modules/asymmetric.py` — Module 2: Public Key Cryptosystem**
  * **What goes here:** Wrapper functions around `Crypto.PublicKey.RSA` and `Crypto.Cipher.PKCS1_OAEP` for 2048-bit asymmetric key operations. Used exclusively for wrapping/unwrapping small symmetric keys—never for bulk messages.
  * **Key Functions:**
    * `generate_rsa_keypair(bits: int = 2048) -> tuple[bytes, bytes]`: Returns `(private_pem, public_pem)`.
    * `encrypt_rsa(public_pem: bytes, data: bytes) -> bytes`: Encrypts short byte strings (e.g., 16-byte AES session key) using OAEP padding.
    * `decrypt_rsa(private_pem: bytes, ciphertext: bytes) -> bytes`: Decrypts OAEP ciphertext using the private key.

* **`crypto_modules/hashing.py` — Module 3: Hashing & Key Derivation**
  * **What goes here:** SHA-256 payload integrity functions and PBKDF2 password-to-key derivation using `Crypto.Hash.SHA256` and `Crypto.Protocol.KDF.PBKDF2`.
  * **Key Functions:**
    * `sha256_digest(data: bytes) -> str`: Computes the hex-encoded SHA-256 digest of raw bytes.
    * `verify_sha256(data: bytes, expected_hex: str) -> bool`: Performs a constant-time digest check using `hmac.compare_digest`.
    * `derive_key(password: str, salt: bytes, dk_len: int = 16) -> bytes`: Derives a 16-byte AES key from a user password and random salt (`600,000` PBKDF2-HMAC-SHA256 iterations).

* **`crypto_modules/signatures.py` — Module 2b: Digital Signatures**
  * **What goes here:** RSA-PSS over SHA-256 using `Crypto.Signature.pss`.
  * **Key Functions:**
    * `sign_pss(private_pem: bytes, data: bytes) -> bytes`: Returns a 256-byte signature for RSA-2048.
    * `verify_pss(public_pem: bytes, data: bytes, signature: bytes) -> bool`: Never raises on bad input, since signatures come from the network.

* **`crypto_modules/key_exchange.py` — Module 4b: Ephemeral Key Agreement**
  * **What goes here:** Per-connection ECDH on P-256 and HKDF-SHA256.
  * **Key Functions:**
    * `new_ephemeral() -> (EccKey, bytes)` and `new_nonce() -> bytes` (16 bytes).
    * `transcript_hash(client_eph, client_nonce, server_eph, server_nonce) -> bytes`: SHA-256 over `"secugraphy-v2"` and the four length-prefixed values; this is what both sides sign.
    * `derive_session_keys(eph_priv, peer_eph_der, client_nonce, server_nonce, transcript) -> (k_c2s, k_s2c)`: ECDH, then HKDF with salt `client_nonce || server_nonce` and the transcript hash as context.

* **`crypto_modules/key_manager.py` — Module 4: Key Management**
  * **What goes here:** Manages the full cryptographic key lifecycle: generating ephemeral session keys, wrapping them for network transport, and protecting private keys at rest on disk.
  * **Key Functions:**
    * `generate_session_key() -> bytes`: Returns 16 cryptographically secure random bytes (`get_random_bytes(16)`).
    * `wrap_session_key(session_key: bytes, peer_public_pem: bytes) -> bytes`: Encrypts the AES session key with the peer's RSA public key.
    * `unwrap_session_key(wrapped_key: bytes, own_private_pem: bytes) -> bytes`: Decrypts an incoming AES session key with the local RSA private key.
    * `save_encrypted_private_key(filepath: str, private_pem: bytes, password: str) -> None`: Derives a storage key via `derive_key()`, encrypts `private_pem` via `encrypt_aes()`, and writes `salt (16B) + nonce (16B) + tag (16B) + ciphertext` to `keys/`.
    * `load_encrypted_private_key(filepath: str, password: str) -> bytes`: Unpacks `salt`, `nonce`, `tag`, and `ciphertext`, re-derives the AES key, and returns decrypted `private_pem`.

* **`crypto_modules/auth.py` — Module 5: Authentication**
  * **What goes here:** User registration, credential storage (`keys/users.json`), and login verification.
  * **Key Functions:**
    * `register_user(username: str, password: str) -> None`: Generates a 16-byte salt, stores `(salt, password_hash)` in `keys/users.json`, generates an RSA-2048 keypair, saves `keys/<username>_pub.pem`, and saves `keys/<username>_priv.enc`.
    * `verify_user(username: str, password: str) -> bool`: Loads the user's salt and stored hash from `keys/users.json`, recomputes the PBKDF2 digest, and verifies equality in constant time.

#### Root Application & Pipeline Layer

* **`protocol.py` — Shared Wire Format**
  * **What goes here:** `send_json`/`recv_json` (one JSON object per line, lines over `MAX_LINE` = 64 KiB raise `ProtocolError`), `record_to_packet`/`packet_to_record`, the record writer and reader threads, message-type constants and `CLIENT_SIG_LABEL`. Used by both `server.py` and `client.py`.

* **`worker.py` — Multithreaded Cryptographic Workers (Record Layer)**
  * **What goes here:** `EncryptionWorker` and `DecryptionWorker` threads bridging plaintext and ciphertext queues. Each record carries a sequence number authenticated as EAX associated data; the receiver requires exactly `last + 1`. On a live connection a failed tag or a wrong sequence number closes the connection (`on_violation`).

* **`server.py` — Module 6: TCP Server**
  * **What goes here:** Multi-client TCP server (`--host`, `--port`, default `127.0.0.1:9000`). Unlocks `keys/server_priv.enc`, runs the server side of the signed ECDH handshake, checks the password and the user's signature, relays end-to-end envelopes without decrypting them, and enforces the limits: 10-second authentication timeout, 50 concurrent connections, 30-second lockout after 5 failed logins.

* **`client.py` — Module 6: TCP Client**
  * **What goes here:** Terminal application. Registers users locally, runs the client side of the signed handshake (`perform_handshake`), signs the login (`build_auth`), and builds and opens end-to-end envelopes.

* **`keys/` (Runtime Keystore Directory)**
  * Holds `server_pub.pem`, `server_priv.enc`, `users.json`, and registered user key files (`<username>_pub.pem` and `<username>_priv.enc`).

---

## Importing Rules Map

Secugraphy enforces a **strict top-down acyclic dependency hierarchy**. Higher layers import from lower layers; lower layers **never** import from higher layers. All imports must be **root-relative** from `Secugraphy/`.

```text
  [Layer 3: Application]         server.py      client.py      protocol.py (no project imports)
                                     │   \          /   │
                                     │    ▼        ▼    │
  [Layer 2: Pipeline]                │    worker.py     │
                                     │        │         │
                                     ▼        │         ▼
  [Layer 1: Security Control]   crypto_modules/auth.py
                                crypto_modules/key_manager.py
                                crypto_modules/key_exchange.py
                                     │        │         │
                                     ▼        ▼         ▼
  [Layer 0: Primitives]         crypto_modules/block_cipher.py
                                crypto_modules/asymmetric.py
                                crypto_modules/signatures.py
                                crypto_modules/hashing.py
                                     │
                                     ▼
  [Shared Constants]            crypto_modules/config.py   (no imports; any crypto module may import it)
```

### Allowed Import Matrix

| File | May Import From | Forbidden Imports |
| :--- | :--- | :--- |
| `config.py` | Nothing | Any import |
| `block_cipher.py` | `Crypto.Cipher.AES`, `Crypto.Random`, `crypto_modules.config` | Any other project file |
| `asymmetric.py` | `Crypto.PublicKey.RSA`, `Crypto.Cipher.PKCS1_OAEP`, `Crypto.Hash.SHA256`, `crypto_modules.config` | Any other project file |
| `signatures.py` | `Crypto.PublicKey.RSA`, `Crypto.Signature.pss`, `Crypto.Hash.SHA256` | Any other project file |
| `hashing.py` | `Crypto.Hash.SHA256`, `Crypto.Protocol.KDF.PBKDF2`, `hmac`, `crypto_modules.config` | Any other project file |
| `key_exchange.py` | `Crypto.PublicKey.ECC`, `Crypto.Protocol.DH`, `Crypto.Protocol.KDF.HKDF`, `Crypto.Hash.SHA256`, `Crypto.Random`, `crypto_modules.config` | `auth.py`, `worker.py`, `protocol.py`, `server.py`, `client.py` |
| `key_manager.py` | `crypto_modules.block_cipher`, `crypto_modules.asymmetric`, `crypto_modules.hashing`, `crypto_modules.config`, `Crypto.Random` | `auth.py`, `worker.py`, `server.py`, `client.py` |
| `auth.py` | `crypto_modules.hashing`, `crypto_modules.asymmetric`, `crypto_modules.key_manager`, `crypto_modules.config` | `worker.py`, `server.py`, `client.py` |
| `protocol.py` | Standard library only | Any project file |
| `worker.py` | `crypto_modules.block_cipher` | `auth.py`, `key_manager.py`, `server.py`, `client.py` |
| `server.py` | `crypto_modules.*`, `protocol`, `worker` | `client.py` |
| `client.py` | `crypto_modules.*`, `protocol`, `worker` | `server.py` |

### Import Syntax Example
Inside any file (including files inside `crypto_modules/`), always write:
```python
# Correct (root-relative)
from crypto_modules.block_cipher import encrypt_aes, decrypt_aes
from crypto_modules.signatures import sign_pss, verify_pss
from worker import EncryptionWorker, DecryptionWorker

# Incorrect (relative imports break when running scripts directly)
from .block_cipher import encrypt_aes
```

---

## Inter-Module Communication & End-to-End Data Flow

### Stage 1: Offline Registration & At-Rest Key Protection
```text
User (username, password)
  │
  ▼
auth.register_user()
  ├──► hashing.derive_key(password, salt) ──► saves (salt, hash) to keys/users.json
  ├──► asymmetric.generate_rsa_keypair()  ──► saves public key to keys/<user>_pub.pem
  └──► key_manager.save_encrypted_private_key()
         ├──► hashing.derive_key(password, file_salt)
         └──► block_cipher.encrypt_aes(derived_key, private_pem) ──► keys/<user>_priv.enc
```

### Stage 2: Signed ECDH Handshake and Login
Every connection starts with a station-to-station handshake (see `docs/figures/handshake.png`). `h` is the SHA-256 transcript hash from `key_exchange.transcript_hash`.

```text
  client.py                                                         server.py
     │ 1. HELLO {client_eph (P-256), client_nonce}  ───────────────────► │
     │ ◄─────────── 2. SERVER_HELLO {server_eph, server_nonce, server_sig} │  server_sig = RSA-PSS(server key, h)
     ├──► 3. verify server_sig with keys/server_pub.pem (stop on failure)
     ├──► 4. both sides: ECDH + HKDF-SHA256 -> k_c2s, k_s2c; ephemeral private keys discarded
     │ 5. MSG[k_c2s] AUTH {username, password, client_sig} ──────────────► │  client_sig = RSA-PSS(user key, h || "client")
     │                                                                   ├──► 6. PBKDF2 password check + verify client_sig
     │ ◄──────────────────────────────── 7. MSG[k_s2c] AUTH_OK / AUTH_FAIL │
```

A replayed `HELLO` and `AUTH` meet a fresh `server_eph`, so the derived keys differ and the old `AUTH` record fails its EAX tag.

### Stage 3: Multithreaded Record Layer
After the handshake, each side runs an `EncryptionWorker` with its sending key and a `DecryptionWorker` with its receiving key (client: `k_c2s` / `k_s2c`; server the other way round).

```text
SENDER                                                   RECEIVER
  plaintext bytes -> (plaintext_q)                        TCP line -> protocol.packet_to_record
  EncryptionWorker:                                       DecryptionWorker:
    seq = next_seq; next_seq += 1                           decrypt_aes(key, nonce, ct, tag, aad=seq)  -> tamper alert on failure
    encrypt_aes(key, plaintext, aad=seq)                    require seq == expected_seq                -> close on replay/drop/reorder
  (ciphertext_q) -> protocol.record_to_packet -> TCP      (plaintext_q) -> router / display
```

### Stage 4: End-to-End Messages
Inside the channel, a direct message is an `E2E_MSG` envelope: a fresh AES key encrypts the text and is wrapped with the recipient's RSA public key (fetched with `GET_PUBKEY`). The server forwards it unchanged and cannot read it. Phases 2 and 3 add server-signed key records, key pinning and RSA-PSS sender signatures (see `docs/SecuGraphy-fix-plan.md`).

---

## TCP Wire Packet Format

All packets are UTF-8 JSON objects terminated by `\n`, at most 64 KiB, with binary fields base64-encoded.

1. **Client hello (plaintext):**
   ```json
   {"type": "HELLO", "client_eph": "<b64 DER P-256 public key>", "client_nonce": "<b64 16 bytes>"}
   ```
2. **Server hello (plaintext, signed):**
   ```json
   {"type": "SERVER_HELLO", "server_eph": "<b64>", "server_nonce": "<b64>", "server_sig": "<b64 RSA-PSS>"}
   ```
3. **Record (every later packet, both directions):**
   ```json
   {"type": "MSG", "seq": 0, "nonce": "<b64 16B>", "ciphertext": "<b64>", "tag": "<b64 16B>"}
   ```
   There is no plaintext hash field: the EAX tag authenticates the record and its `seq`.
4. **Decrypted record contents:** `AUTH {username, password, client_sig}`, `AUTH_OK`, `AUTH_FAIL {reason}`, `LIST_USERS`, `USERS {users}`, `GET_PUBKEY {username}`, `PUBKEY {username, public_pem}`, `E2E_MSG {to, from, wrapped_key, nonce, ciphertext, tag}`, `ERROR {reason}`.

## What the server can still see

The server cannot read message text, but it does see metadata: who is online, who sends to whom, when, and how large each message is. It also runs the key directory, so until Phase 2 adds key pinning and fingerprint checks, users must trust it to hand out the right public keys.

