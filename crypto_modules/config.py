"""Single source of truth for Secugraphy's cryptographic parameters.

Constants only, no imports: every crypto module may import this file
without breaking the layer rules. Changing a value here changes it everywhere.

!!! WARNING: pick these values once and do not change them after real keys exist.
Every *_priv.enc file (server_data/, client_data/<user>/) is laid out as  [salt][nonce][tag][ciphertext]
using the sizes below. If a value marked "BREAKS SAVED FILES" changes, files saved
earlier are read at the wrong byte offsets (or with a different key) and fail with
"MAC check failed", which looks exactly like a wrong password.
Fix after such a change: delete server_data/ and client_data/ and register users again.
Client and server must always run with the same config.py.
"""

# ---------------------------------------------------------------------------
# AES (block_cipher.py) - encrypts chat messages and private key files
# ---------------------------------------------------------------------------

# Length of every AES key, in bytes. 16 bytes = AES-128 (24 = AES-192, 32 = AES-256).
# The same size is used for the session key (key_manager.generate_session_key) and for
# keys made from passwords (hashing.derive_key), so they all fit block_cipher.
# Allowed: 16, 24, 32. Keep 16: the README promises AES-128.
# BREAKS SAVED FILES (the password produces a different key) and needs a client/server match.
AES_KEY_LEN = 16

# Nonce = "number used once": random bytes created fresh for every encryption so that
# encrypting the same message twice gives different ciphertexts. Not secret; it is sent
# with each message and stored in each key file.
# Allowed: any size > 0; 16 is the standard for EAX.
# BREAKS SAVED FILES (changes the byte layout).
AES_NONCE_LEN = 16

# Tag = a tamper seal computed over the ciphertext. Decryption recomputes it and raises
# ValueError if even one bit of the message or file was changed, or the key is wrong.
# Allowed: 2..16 (pycryptodome rejects anything larger). Keep 16 = strongest check.
# BREAKS SAVED FILES (changes the byte layout) and needs a client/server match.
AES_TAG_LEN = 16

# ---------------------------------------------------------------------------
# RSA (asymmetric.py) - locks the AES session key while it travels to the server
# ---------------------------------------------------------------------------

# Size of newly generated RSA key pairs, in bits. Bigger = harder to break but slower.
# A 2048-bit key produces 256-byte ciphertexts and can lock at most 190 bytes.
# Allowed: 2048 or more (3072, 4096). Only affects NEW key pairs; existing keys keep working.
RSA_KEY_BITS = 2048

# ---------------------------------------------------------------------------
# Passwords (hashing.py, key_manager.py, auth.py)
# ---------------------------------------------------------------------------

# Salt = random bytes mixed with a password before hashing, so two users with the same
# password get different hashes and precomputed password tables are useless. Not secret;
# stored next to the hash in users.json and at the start of each key file.
# Allowed: 16 or more.
# BREAKS SAVED FILES (changes the byte layout).
SALT_LEN = 16

# How many times PBKDF2 repeats its hashing to turn a password into a key. Each login or
# key unlock costs this much work, which makes guessing passwords by brute force slow.
# Allowed: any; higher = slower and stronger. 600,000 follows the OWASP recommendation
# for PBKDF2-HMAC-SHA256.
# BREAKS SAVED FILES and all stored password hashes (every login would fail).
# Raised from 100,000: delete server_data/ and client_data/ and register again.
PBKDF2_ITERATIONS = 600_000
