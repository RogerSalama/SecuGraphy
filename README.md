# Secugraphy

**Secugraphy** is a Python-based hybrid-cryptography communication suite. It protects both **data at rest** (password-encrypted private keys on disk) and **data in transit** (authenticated, end-to-end encrypted TCP messaging) by combining asymmetric key exchange, symmetric stream encryption, cryptographic hashing, and multithreaded producer-consumer queues.

---

## Cryptographic Architecture Overview

| Security Requirement | Algorithm / Mechanism | Purpose in Secugraphy |
| :--- | :--- | :--- |
| **Symmetric Block Cipher** | **AES-128** (`MODE_EAX`) | Fast bulk encryption and authenticated integrity tags for chat messages and stored private keys. |
| **Public Key Cryptosystem** | **RSA-2048** (`PKCS1_OAEP`) | Asymmetric key wrapping to securely exchange ephemeral AES session keys over an untrusted network. |
| **Cryptographic Hashing** | **SHA-256** & **PBKDF2-HMAC-SHA256** | Payload integrity digests (`SHA-256`) and salted password hashing / key derivation (`PBKDF2`). |
| **Key Management** | CSPRNG + Encrypted Keystore | Generates fresh 16-byte AES session keys per connection and encrypts user private keys at rest. |
| **Authentication** | Encrypted Salted PBKDF2 Auth | Verifies user credentials against salted PBKDF2 digests inside the established AES session tunnel. |
| **Internet Service Security** | Multithreaded TCP Socket Protocol | Secures a live multi-client TCP chat application using non-blocking worker queues. |

---

## Quick Start

### 1. Environment Setup
Always run commands from the root `Secugraphy/` directory:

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
python server.py

# Terminal 2+: Start clients (register or log in)
python client.py
```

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
│   ├── hashing.py               # Module 3: SHA-256 integrity digests & PBKDF2 key derivation
│   ├── key_manager.py           # Module 4: Session key generation, RSA wrapping & disk keystore
│   └── auth.py                  # Module 5: Salted password registration & user authentication
├── keys/                        # Local keystore: users.json, public keys (*_pub.pem), encrypted private keys (*_priv.enc)
├── worker.py                    # Multithreaded EncryptionWorker & DecryptionWorker queue pipeline
├── server.py                    # Module 6 (Host): Multi-client TCP server, handshake handler & message router
├── client.py                    # Module 6 (Client): Interactive CLI for encrypted TCP chat
├── requirements.txt             # Python dependencies (pycryptodome)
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

* **`worker.py` — Multithreaded Cryptographic Workers**
  * **What goes here:** Background `threading.Thread` workers (`EncryptionWorker` and `DecryptionWorker`) bridging plain `queue.Queue` buffers to encrypted `queue.Queue` buffers so network I/O never blocks on cryptography.

* **`server.py` — Module 6: TCP Server**
  * **What goes here:** Multi-client TCP socket server (`127.0.0.1:9000`). Unlocks `keys/server_priv.enc` at startup, unwraps each client's AES session key, spawns dedicated worker queues per client, verifies encrypted login credentials, and broadcasts chat messages.

* **`client.py` — Module 6: TCP Client**
  * **What goes here:** Terminal application for users. Handles local registration/login, connects to `server.py`, establishes the ephemeral AES session key, sends encrypted authentication credentials, and runs concurrent threads for sending and printing chat messages.

* **`keys/` (Runtime Keystore Directory)**
  * Holds `server_pub.pem`, `server_priv.enc`, `users.json`, and registered user key files (`<username>_pub.pem` and `<username>_priv.enc`).

---

## Importing Rules Map

Secugraphy enforces a **strict top-down acyclic dependency hierarchy**. Higher layers import from lower layers; lower layers **never** import from higher layers. All imports must be **root-relative** from `Secugraphy/`.

```text
  [Layer 3: Application]         server.py              client.py
                                     │   \              /   │
                                     │    ▼            ▼    │
  [Layer 2: Pipeline]                │      worker.py       │
                                     │          │           │
                                     ▼          │           ▼
  [Layer 1: Security Control]   crypto_modules/auth.py      │
                                crypto_modules/key_manager.py
                                     │          │           │
                                     ▼          ▼           ▼
  [Layer 0: Primitives]         crypto_modules/block_cipher.py
                                crypto_modules/asymmetric.py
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
| `hashing.py` | `Crypto.Hash.SHA256`, `Crypto.Protocol.KDF.PBKDF2`, `hmac`, `crypto_modules.config` | Any other project file |
| `key_manager.py` | `crypto_modules.block_cipher`, `crypto_modules.asymmetric`, `crypto_modules.hashing`, `crypto_modules.config`, `Crypto.Random` | `auth.py`, `worker.py`, `server.py`, `client.py` |
| `auth.py` | `crypto_modules.hashing`, `crypto_modules.asymmetric`, `crypto_modules.key_manager`, `crypto_modules.config` | `worker.py`, `server.py`, `client.py` |
| `worker.py` | `crypto_modules.block_cipher`, `crypto_modules.hashing` | `auth.py`, `key_manager.py`, `server.py`, `client.py` |
| `server.py` | `crypto_modules.asymmetric`, `crypto_modules.auth`, `crypto_modules.key_manager`, `worker` | `client.py` |
| `client.py` | `crypto_modules.auth`, `crypto_modules.key_manager`, `worker` | `server.py` |

### Import Syntax Example
Inside any file (including files inside `crypto_modules/`), always write:
```python
# Correct (root-relative)
from crypto_modules.block_cipher import encrypt_aes, decrypt_aes
from crypto_modules.hashing import sha256_digest, derive_key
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

### Stage 2: Connection Handshake (Session Key Exchange + Encrypted Authentication)
Before any chat message is transmitted, `client.py` and `server.py` establish an encrypted AES tunnel first and then authenticate the user inside that tunnel over a newline-delimited JSON TCP stream:

```text
  client.py                                                       server.py
     │                                                                │
     │ 1. TCP Connect ──────────────────────────────────────────────► │ (loads server_priv.enc)
     │                                                                │
     ├──► key_manager.generate_session_key() -> 16B AES key           │
     ├──► key_manager.wrap_session_key(aes_key, server_pub.pem)       │
     │                                                                │
     │ 2. {"type": "KEY_EXCHANGE", "encrypted_key": "<base64>"} ────► │
     │                                                                ├──► key_manager.unwrap_session_key()
     │ 3. ◄──────────────────────────────── {"type": "READY"} ─────── │      (using server_priv.pem)
     │                                                                │
     ▼                                                                ▼
  [Starts EncryptionWorker & DecryptionWorker]                 [Starts EncryptionWorker & DecryptionWorker]
     │                                                                │
     │ 4. Encrypted MSG({"type": "AUTH", "username": ..., ...}) ────► │
     │                                                                ├──► auth.verify_user()
     │ 5. ◄────────────────────────────── {"type": "AUTH_OK"} ─────── │
```

### Stage 3: Multithreaded Runtime Data Pipeline (Message Transfer)
Once `READY` is received, both `client.py` and `server.py` pass the identical 16-byte `session_key` into their local `EncryptionWorker` and `DecryptionWorker` threads (`worker.py`).

```text
SENDER SIDE (e.g., client.py)
  [CLI Message Input]
         │  raw bytes
         ▼
  (outbound_plaintext_q)
         │
         ▼
  [worker.EncryptionWorker]
     ├──► hashing.sha256_digest(plaintext)          -> hex digest
     └──► block_cipher.encrypt_aes(key, plaintext)  -> (nonce, ciphertext, tag)
         │
         ▼
  (outbound_ciphertext_q)
         │  (nonce, ciphertext, tag, digest)
         ▼
  [Socket Sender Thread] ──► Base64-encode fields into JSON line ──► TCP Socket
                                                                         │
  ═══════════════════════════════════════════════════════════════════════╪═══ (Network)
                                                                         ▼
RECEIVER SIDE (e.g., server.py)                                      TCP Socket
  [Socket Listener Thread] ◄── Read JSON line & Base64-decode fields ────┘
         │  (nonce, ciphertext, tag, digest)
         ▼
  (inbound_ciphertext_q)
         │
         ▼
  [worker.DecryptionWorker]
     ├──► block_cipher.decrypt_aes(key, nonce, ciphertext, tag) -> verifies AEAD tag
     └──► hashing.verify_sha256(plaintext, digest)              -> verifies SHA-256
         │  verified plaintext bytes (or drops packet on tamper alert)
         ▼
  (inbound_plaintext_q)
         │
         ▼
  [Terminal Chat Display]
```

---

## TCP Wire Packet Format

All messages sent over the socket are UTF-8 JSON strings terminated by `\n`, with binary fields Base64-encoded. Packets travel in the following wire order:

1. **Session Key Exchange (Client $\rightarrow$ Server, RSA-OAEP Wrapped):**
   ```json
   {"type": "KEY_EXCHANGE", "encrypted_key": "<base64_rsa_ciphertext>"}
   ```

2. **Tunnel Ready Acknowledgment (Server $\rightarrow$ Client):**
   ```json
   {"type": "READY"}
   ```

3. **Encrypted Envelope (Bidirectional — Used for both `AUTH` and Chat Messages):**
   ```json
   {
     "type": "MSG",
     "nonce": "<base64_16B>",
     "ciphertext": "<base64>",
     "tag": "<base64_16B>",
     "sha256": "<64_char_hex_digest>"
   }
   ```
   * **Decrypted `ciphertext` during Step 3 (Authentication):**
     ```json
     {"type": "AUTH", "username": "alice", "password": "user_password"}
     ```
   * **Decrypted `ciphertext` during Step 4 (Live Chat):**
     * Client $\rightarrow$ Server: raw UTF-8 message string (e.g., `"Hello everyone"`)
     * Server $\rightarrow$ Clients: formatted UTF-8 broadcast string (e.g., `"[alice]: Hello everyone"`)

4. **Authentication Result (Server $\rightarrow$ Client):**
   ```json
   {"type": "AUTH_OK"}
   ```
   *(Or on invalid credentials, immediately before closing the socket:)*
   ```json
   {"type": "AUTH_FAIL", "reason": "Invalid credentials"}
   ```