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

Passwords are read without echo and must be at least 8 characters. The server keeps its data in `server_data/` and each client in `client_data/<username>/` (both can be moved with `--data-dir`), so client and server can run on different machines. Data from older versions in `keys/` is not used: register again.

**First connection.** The server prints its key fingerprint at startup. A client that has never seen this server shows the fingerprint it received and asks you to confirm that it matches; the key is then pinned in `known_servers.json`, and any later different key stops the connection with a warning.

**Registration** happens over the network: the client generates the RSA-2048 keypair, keeps the private key (encrypted with your password) in `client_data/<username>/`, and sends only the public key with a signature proving it holds the private key. The server stores the password hash and the public key and returns a key record it signed.

Once connected, each client communicates using 1-to-1 end-to-end encryption (the server acts as a blind relay and cannot decrypt messages):
- `/users` — list online users
- `/to <username>` — set active recipient for subsequent messages
- `@<username> <message>` — send a direct E2E-encrypted message to `<username>`
- `/fingerprint` — show your own key fingerprint
- `/verify <username>` — show a safety code; compare it with `<username>` in person or by phone
- `/keys` — list the keys you have pinned
- `/trust <username>` — accept a user's new key after a key-change warning (messages to them are blocked until then)
- `/passwd` — change your password on the server and re-encrypt your local private key
- `/help`, `/quit`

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
│   ├── key_directory.py         # Key fingerprints, server-signed key records, /verify safety codes
│   ├── e2e.py                   # Signed end-to-end envelopes, replay checks, text sanitizing
│   └── auth.py                  # Module 5: Server-side user store (password hashes, public keys, key records)
├── keystore.py                  # Client-side store: own keypair, pinned server keys, pinned peer keys
├── server_data/                 # Created by the server (not in git): server keypair, users.json
├── client_data/<username>/      # Created by each client (not in git): identity keypair, known_servers.json, known_keys.json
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

* **`crypto_modules/auth.py` — Module 5: Authentication (server side)**
  * **What goes here:** The server's user store `server_data/users.json`: per user a salted PBKDF2 hash, the public key, and the server-signed key record. It never holds a private key.
  * **Key Functions:**
    * `register_user(username, password, public_pem, record, record_sig) -> None`: Stores `(salt, password_hash)`, the public key and its signed record. `server.py` has already checked the client's proof that it holds the private key.
    * `verify_user(username: str, password: str) -> bool`: Recomputes the PBKDF2 digest and compares it in constant time.
    * `change_password(username, old, new)`, `load_public_key(username)`, `load_key_record(username) -> (public_pem, record, record_sig)`.

* **`crypto_modules/key_directory.py` — Key Directory**
  * `fingerprint(public_pem)`: SHA-256 of the key's DER encoding. `canonical_json(obj)`: sorted keys, no spaces, so signer and verifier hash the same bytes.
  * `make_key_record`, `sign_key_record`, `verify_key_record`: the record `{username, fingerprint, issued_at}` signed with RSA-PSS by the server; a client accepts another user's key only with a valid record for that name and that key.
  * `safety_code(fp_a, fp_b)`: the 20-digit code `/verify` prints; the same on both sides.

#### Root Application & Pipeline Layer

* **`protocol.py` — Shared Wire Format**
  * **What goes here:** `send_json`/`recv_json` (one JSON object per line, lines over `MAX_LINE` = 64 KiB raise `ProtocolError`), `record_to_packet`/`packet_to_record`, the record writer and reader threads, message-type constants and `CLIENT_SIG_LABEL`. Used by both `server.py` and `client.py`.

* **`worker.py` — Multithreaded Cryptographic Workers (Record Layer)**
  * **What goes here:** `EncryptionWorker` and `DecryptionWorker` threads bridging plaintext and ciphertext queues. Each record carries a sequence number authenticated as EAX associated data; the receiver requires exactly `last + 1`. On a live connection a failed tag or a wrong sequence number closes the connection (`on_violation`).

* **`server.py` — Module 6: TCP Server**
  * **What goes here:** Multi-client TCP server (`--host`, `--port`, default `127.0.0.1:9000`). Unlocks `server_data/server_priv.enc` (`--data-dir`), prints its key fingerprint, answers `GET_SERVER_KEY`, handles `REGISTER` (checks the proof of key possession and signs the key record), runs the server side of the signed ECDH handshake, checks the password and the user's signature, relays end-to-end envelopes without decrypting them, and enforces the limits: 10-second authentication timeout, 50 concurrent connections, 30-second lockout after 5 failed logins.

* **`client.py` — Module 6: TCP Client**
  * **What goes here:** Terminal application. Pins the server key on first use (`fetch_server_key`, `confirm_server_key`), runs the client side of the signed handshake (`perform_handshake`), registers over the network (`build_register`, `check_register_ok`) or logs in (`build_auth`), checks every peer key against its signed record and the pins (`check_pubkey_packet`), and builds and opens end-to-end envelopes.

* **`keystore.py` — Client Store**
  * `ClientStore(username, data_dir)`: the user's encrypted identity keypair, `known_servers.json` and `known_keys.json` (trust on first use, `KEY_NEW` / `KEY_MATCH` / `KEY_CHANGED`).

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

### Stage 1: Registration over the Network & At-Rest Key Protection
```text
client.py                                                        server.py
  keystore.ClientStore.create_identity(password)
    ├──► asymmetric.generate_rsa_keypair()
    └──► key_manager.save_encrypted_private_key() ──► client_data/<user>/identity_priv.enc
  (pin server key, then the signed handshake of Stage 2)
  MSG[k_c2s] REGISTER {username, password, public_pem, client_sig} ──► check client_sig with public_pem
                                                                     ├──► key_directory.make_key_record + sign_key_record
                                                                     └──► auth.register_user ──► server_data/users.json
  check_register_ok (record signed by the pinned key) ◄──── MSG[k_s2c] REGISTER_OK {record, record_sig}
```

### Stage 2: Signed ECDH Handshake and Login
Every connection starts with a station-to-station handshake (see `docs/figures/handshake.png`). `h` is the SHA-256 transcript hash from `key_exchange.transcript_hash`.

```text
  client.py                                                         server.py
     │ 1. HELLO {client_eph (P-256), client_nonce}  ───────────────────► │
     │ ◄─────────── 2. SERVER_HELLO {server_eph, server_nonce, server_sig} │  server_sig = RSA-PSS(server key, h)
     ├──► 3. verify server_sig with the pinned server key (stop on failure)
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
Inside the channel, a direct message is an `E2E_MSG` envelope built by `crypto_modules/e2e.py`: a fresh AES key encrypts the text and is wrapped with the recipient's RSA public key (fetched with `GET_PUBKEY`, and accepted only with a valid server-signed key record and a matching pin). The sender signs every field with RSA-PSS (`sig`, over the canonical JSON of the rest), so the recipient can prove who wrote it.

```text
SENDER (E2ESender.seal)                       SERVER                         RECIPIENT (E2EReceiver.open)
  from, to, session (per login),               drops it if "from" is not       1. sender's pinned key (fetched and pinned on first sight)
  counter (1, 2, ...), ts, msg_id,             the logged-in user ([SPOOF]);   2. RSA-PSS signature, and "to" is me     -> [TAMPER ALERT]
  wrapped_key, nonce, ciphertext, tag          otherwise forwards it           3. ts within 5 min, msg_id unseen,
  sig = RSA-PSS(sender key, all of the above)  unchanged; logs only sender,       counter above the last one            -> [REPLAY]
                                               recipient and size              4. unwrap the key and decrypt            -> [TAMPER ALERT]
                                                                               5. strip control characters, cap at 2,000 characters, print
```

Known limit: message keys are wrapped with long-term RSA keys, so the message layer has no forward secrecy (the channel does). Someone who later steals a user's key file and password can open that user's recorded messages.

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
   Before `HELLO`, a client with no pinned key for this server may send `{"type": "GET_SERVER_KEY"}` and gets `{"type": "SERVER_KEY", "public_pem": "<b64>"}`; it pins the key only after the user confirms the fingerprint.
3. **Record (every later packet, both directions):**
   ```json
   {"type": "MSG", "seq": 0, "nonce": "<b64 16B>", "ciphertext": "<b64>", "tag": "<b64 16B>"}
   ```
   There is no plaintext hash field: the EAX tag authenticates the record and its `seq`.
4. **Decrypted record contents:** `AUTH {username, password, client_sig}`, `REGISTER {username, password, public_pem, client_sig}`, `AUTH_OK`, `REGISTER_OK {record, record_sig}`, `AUTH_FAIL {reason}`, `LIST_USERS`, `USERS {users}`, `GET_PUBKEY {username}`, `PUBKEY {username, public_pem, record, record_sig}`, `PASSWD {old_password, new_password}`, `PASSWD_OK`, `PASSWD_FAIL {reason}`, `E2E_MSG {type, from, to, session, counter, ts, msg_id, wrapped_key, nonce, ciphertext, tag, sig}`, `ERROR {reason}` (with `username` when it answers a `GET_PUBKEY`).

## What the server can still see

The server cannot read message text, but it does see metadata: who is online, who sends to whom, when, and how large each message is. It also runs the key directory, so until Phase 2 adds key pinning and fingerprint checks, users must trust it to hand out the right public keys.

