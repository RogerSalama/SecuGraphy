---
title: "SecuGraphy: A Secure Communication Suite in Python"
subtitle: "CSE461 Cryptography and Security — Final Project Report"
author:
  - "Team: [member names and student IDs]"
  - "Ain Shams University, Faculty of Engineering, Computer and Systems Engineering Department"
date: "December 2026"
---

# Abstract

SecuGraphy is a terminal chat application that applies the core building blocks of applied cryptography to a real internet service. Clients connect to a server over TCP, authenticate, and exchange one-to-one messages that only the two users can read. Each connection begins with an ephemeral elliptic-curve Diffie-Hellman (ECDH) exchange on P-256 that both sides sign with long-term RSA-2048 identity keys, a design known as station-to-station. The resulting keys feed an AES-128-EAX record layer with sequence numbers, run by worker threads based on the course skeleton. Messages between users are encrypted end to end with a fresh AES key wrapped by the recipient's RSA key, so the server relays them blind. Passwords are stored as salted PBKDF2-HMAC-SHA256 hashes, and private keys are stored encrypted under a password-derived key.

The project deliberately builds no certificate authority. Instead the RSA identity keys act as a lightweight public key infrastructure in four places: the signed handshake, a pinned server key, server-signed key records with user-visible fingerprints, and RSA-PSS signatures on every message. This report describes the requirements, the design, the implementation of each module, a security analysis against an active network attacker, and the test suite (83 automated tests, all passing at the time of writing). The handshake and record layer are implemented; the key directory and signed messages are specified here and are being built in Phases 2 and 3.

# 1. Introduction

## 1.1 Problem statement

Chat over a network faces an attacker who can read, change, drop, replay and inject packets. A secure chat suite must keep messages confidential, detect any change, prove who is on each end, resist replay, and keep keys and passwords safe on disk. The course specification asks for a "Secure Communication Suite" with six modules: block cipher, public key cryptosystem, hashing, key management, authentication, and internet services security, organised into four phases from design to integration and testing.

## 1.2 Objectives

1. Use AES for all bulk encryption, with authenticated encryption so that tampering is detected.
2. Use public key cryptography (RSA and ECC) to share keys and prove identities without a pre-shared secret.
3. Use SHA-256 for integrity and key derivation, and never expose a hash of a secret.
4. Generate, distribute and store keys safely, and let users check the keys they rely on.
5. Authenticate users with something they know (a password) and something they have (a private key).
6. Apply all of the above to a working multi-client TCP service.

## 1.3 Scope

In scope: a server and terminal clients on one machine or across a network, registration and login, listing online users, and one-to-one end-to-end encrypted messages. Out of scope: X.509 certificates and a certificate authority, group rooms, file transfer, offline message storage and a graphical interface.

## 1.4 Report structure

Section 2 summarises the cryptographic background. Section 3 states the requirements. Section 4 presents the design, Section 5 the implementation of each module, and Section 6 the security analysis. Section 7 covers testing and Section 8 project management. Section 9 concludes. The full Software Requirements Specification is delivered as a separate document (`docs/SRS.md`).

# 2. Background

## 2.1 AES in EAX mode

AES is the standard 128-bit block cipher (FIPS 197). A block cipher needs a mode of operation to encrypt messages of any length. EAX is an authenticated-encryption mode: it combines CTR-mode encryption with an OMAC authentication tag over the nonce, the ciphertext and optional associated data. Decryption checks the tag first, so a changed bit, a wrong key or a wrong associated value is rejected. EAX needs a nonce that is never reused with the same key; SecuGraphy draws a fresh random 16-byte nonce for every encryption.

## 2.2 RSA with OAEP and PSS

RSA-2048 is used in two standard padding schemes from PKCS #1 v2.2 (RFC 8017). OAEP is the randomized padding for encryption and is used only to wrap short AES keys. PSS is the randomized padding for signatures; signing the same data twice gives different signatures, and both verify. RSA is never used to encrypt bulk data.

## 2.3 Elliptic-curve Diffie-Hellman

In ECDH each side picks a random private number and sends the matching public point on the curve; each side combines its private number with the other's public point and gets the same shared secret. With ephemeral keys, made fresh per connection and erased afterwards, a later theft of long-term keys cannot recover old session keys. This property is called forward secrecy. Plain Diffie-Hellman does not authenticate anyone: an attacker in the middle can run one exchange with each side. Signing the exchange with long-term keys closes that gap. That signed construction is the station-to-station (STS) protocol, the idea behind the TLS 1.3 handshake.

## 2.4 SHA-256, HKDF and PBKDF2

SHA-256 (FIPS 180-4) is a collision-resistant hash function. SecuGraphy uses it inside three constructions:

- **Signatures:** RSA-PSS signs the SHA-256 hash of the data.
- **HKDF** (RFC 5869): turns the ECDH shared secret into uniformly random AES keys, bound to the handshake by its salt and context.
- **PBKDF2-HMAC-SHA256** (NIST SP 800-132): turns a password and a random salt into a key or a stored verifier, repeating the hash 600,000 times so that each password guess is slow.

A plain SHA-256 of a low-entropy secret, such as a password, must never be sent in the clear, because an eavesdropper can test guesses against it offline. The security review of the first version found exactly this weakness (Section 6.3).

## 2.5 Trust without a certificate authority

Public keys are only useful if you know whose they are. The web solves this with certificate authorities. Smaller systems use two lighter ideas. Trust on first use (TOFU), used by SSH, saves a peer's key fingerprint the first time and warns if it ever changes. Out-of-band verification, used by Signal's safety numbers, lets two people compare a short code derived from both keys in person or by phone. SecuGraphy combines both with server-signed key records (Section 4.6).

# 3. Requirements

The SRS lists 30 functional and 16 non-functional requirements. This section maps the six user stories of the specification to the features that meet them.

| User story | How SecuGraphy meets it |
| --- | --- |
| Encrypt my messages using a block cipher so they can be securely transmitted. | Every channel record and every end-to-end message is AES-128-EAX encrypted with a fresh nonce. |
| Use public key cryptosystems to securely share keys with my communication partner. | Channel keys come from signed ECDH; each message key is wrapped with the partner's RSA public key (OAEP). |
| Verify the integrity of my received messages using hashing functions. | EAX tags on every record; RSA-PSS signatures over SHA-256 on every message (Phase 3); replay checks. |
| Manage my cryptographic keys securely. | Private keys encrypted at rest; fingerprints, pinning, `/verify`, `/trust`, `/passwd` (Phase 2). |
| Authenticate myself to the system to ensure secure access. | Login requires the password and a signature with the user's private key, inside a handshake that cannot be replayed. |
| Secure my internet services using the provided cryptographic modules. | All of the above applied to a multi-client TCP chat service with denial-of-service limits. |

Key non-functional requirements: confidentiality against the server, detection of any change, replay resistance, forward secrecy for the channel, non-repudiation of messages, and robustness against oversized or malformed input.

**Threat model.** The network attacker controls every packet (the Dolev-Yao model). The server is honest but curious for message content: it relays and runs the key directory but must not read messages, and any key substitution it attempts must be detectable by users. Endpoints are trusted; malware on a user's machine is out of scope.

# 4. System design

## 4.1 Architecture

SecuGraphy is organised in strict layers (Figure 1). Each file may import only from layers below it, which keeps the cryptographic primitives independent of the network code and makes each layer testable on its own. All cryptographic parameters (key, nonce, tag and salt sizes, RSA size, PBKDF2 rounds) live in one constants file, `crypto_modules/config.py`, so values that must agree can never drift apart.

![Figure 1. Layered architecture. Arrows show the allowed import direction.](figures/architecture.png){width=95%}

## 4.2 Components

| Component | Spec module | Responsibility |
| --- | --- | --- |
| `block_cipher.py` | Block cipher | AES-128-EAX encrypt and decrypt, with optional associated data |
| `asymmetric.py` | Public key | RSA-2048 key generation, OAEP encrypt and decrypt |
| `signatures.py` | Public key | RSA-PSS sign and verify over SHA-256 |
| `hashing.py` | Hashing | SHA-256 digests, PBKDF2 key derivation |
| `key_exchange.py` | Key management | Ephemeral P-256 keys, transcript hash, ECDH + HKDF channel keys |
| `key_manager.py` | Key management | Message-key generation and RSA wrapping; password-encrypted keystore |
| `auth.py` | Authentication | Usernames, registration, PBKDF2 password verification, public key lookup |
| `protocol.py` | Internet services | JSON-lines wire format, record packets, line-size limit |
| `worker.py` | Internet services | Encryption and decryption worker threads with sequence numbers |
| `server.py`, `client.py` | Internet services | Handshake, login, routing, user interface |
| `e2e.py`, trust store (planned) | Key management, integrity | Signed envelopes, replay checks, pinned keys (Phases 2–3) |

## 4.3 Concurrency model

The course skeleton defines an `EncryptionWorker` thread that reads plaintext from one queue and writes ciphertext to another. SecuGraphy keeps this pattern and adds a matching `DecryptionWorker`. Each connection on each side has four queues and two workers, plus a socket writer and a socket reader thread, so network input and output never wait on cryptography. Three changes to the skeleton were needed for security: the key is passed in from the handshake instead of being generated inside the worker; a new cipher object, and thus a new nonce, is used for every message instead of reusing one EAX object; and every record carries an authenticated sequence number.

## 4.4 Connection handshake

Figure 2 shows the handshake. The transcript `T` is the label `"secugraphy-v2"` followed by the client's ephemeral key, the client nonce, the server's ephemeral key and the server nonce, each with a 2-byte length prefix so that no two transcripts serialise to the same bytes. `h = SHA-256(T)`.

![Figure 2. Signed ECDH handshake (station-to-station) and login.](figures/handshake.png){width=95%}

1. The client sends `HELLO` with a fresh P-256 public key and 16 random bytes.
2. The server replies with its own fresh key and nonce and `server_sig`, an RSA-PSS signature over `h` with the server's long-term key.
3. The client verifies `server_sig` with the server key it already holds. Failure ends the connection.
4. Both compute the ECDH secret and derive 32 bytes with HKDF-SHA256 (salt: both nonces; context: `h`). The first 16 bytes are the client-to-server key `k_c2s`, the last 16 the server-to-client key `k_s2c`. Ephemeral private keys are then dropped.
5. Inside the channel, the client sends `AUTH` with the username, the password and `client_sig`, an RSA-PSS signature over `h || "client"` with the user's private key. The label stops a client signature from ever being mistaken for a server one.
6. The server accepts only if the PBKDF2 check passes and `client_sig` verifies with the user's registered public key.
7. The server answers `AUTH_OK` or `AUTH_FAIL`, encrypted.

## 4.5 Record layer

After the handshake every packet is a record `{type: "MSG", seq, nonce, ciphertext, tag}`. The sender numbers records 0, 1, 2 and so on and passes the 8-byte number to EAX as associated data, so the number is authenticated without being encrypted. The receiver accepts only `expected + 1`. A replayed, dropped or reordered record is therefore detected, and on a live connection it closes the connection, as TLS does. Because each direction has its own key, a record reflected back to its sender fails its tag. The earlier version also sent a SHA-256 of the plaintext next to each record; it was removed because EAX already authenticates the record and the hash leaked password guesses (Section 6.3).

## 4.6 Public key infrastructure without a certificate authority

The RSA identity keys provide authentication in four places. Each needs only signing and verification, not certificates.

| Use | Signed by | Checked with | What it proves | Status |
| --- | --- | --- | --- | --- |
| Signed handshake | Server key and user key, over the transcript | Server key held by client; user's registered key | Both ends are who they claim; the ECDH values were not swapped | Implemented |
| Pinned server key | None (trust on first use) | Fingerprint saved on first connect and compared with the one the server prints | The client talks to the same server every time, as with SSH host keys | Planned, Phase 2 |
| Server-signed key records | Server key, over `(username, fingerprint, issued_at)` | Pinned server key, then the client's own pin and an out-of-band check | A contact's key came from the directory; a later change is a signed, provable act | Planned, Phase 2 |
| Signed messages | Sender's key, RSA-PSS over each envelope | Sender's pinned key | Who wrote the message and that it was not changed (non-repudiation) | Planned, Phase 3 |

Server-signed records alone cannot stop a dishonest server, which could sign a fake record. Pinning plus out-of-band comparison is what stops it: the `/verify` command shows a short code derived from both users' fingerprints, which they read to each other, the same idea as Signal's safety numbers. A key change for a pinned contact produces a loud warning and blocks messages until the user runs `/trust`.

## 4.7 End-to-end messages

Figure 3 shows a direct message. The sender makes a fresh AES-128 key, encrypts the text with AES-EAX, wraps the key with the recipient's RSA public key (OAEP), and sends the envelope through its channel. The server relays it unchanged through the recipient's channel. Only the recipient's private key can unwrap the message key.

![Figure 3. End-to-end message flow and envelope fields (signature and replay fields planned for Phase 3).](figures/message_flow.png){width=95%}

Phase 3 adds to the envelope a `from` field, a per-login `session` value, an increasing `counter`, a timestamp `ts`, a random `msg_id`, and `sig`, an RSA-PSS signature by the sender over the canonical JSON of all other fields (`sort_keys=True`, no spaces). The receiver checks, in order: the sender's key is pinned and unchanged, the signature verifies, `ts` is within 5 minutes, `msg_id` is new, and `counter` is above the last one seen for that sender session. Only then does it decrypt. Control characters are stripped and text is capped at 2,000 characters before display, so a message cannot fake a second chat line or inject terminal escape codes. The server drops any envelope whose `from` is not the logged-in sender.

## 4.8 Data storage

| Data | Where | Protection |
| --- | --- | --- |
| Password verifier | `users.json` on the server | PBKDF2-HMAC-SHA256, random 16-byte salt per user, 600,000 rounds |
| Server private key | `server_priv.enc` | AES-EAX under a key derived from the server password (own salt) |
| User private key | `<user>_priv.enc` on the client | AES-EAX under a key derived from the user's password (own salt) |
| Public keys and key records | Server directory; client pin files (Phase 2) | Integrity via server signature and client pins |

The salt that protects a private key file is different from the salt of the stored password hash. If they were the same, the stored hash would be exactly the key that unlocks the private key. Phase 2 splits storage into `server_data/` and `client_data/<user>/` so the client and server can run on separate machines and no private key ever leaves its owner's machine.

# 5. Implementation

All code is Python 3.10+ and uses PyCryptodome 3.21+ for every primitive. No cipher is implemented by hand. This section answers the questions the specification poses for each phase.

## 5.1 Block cipher module

*How does the block cipher module work?* `encrypt_aes(key, plaintext, aad)` creates a new `AES.new(key, AES.MODE_EAX, nonce=get_random_bytes(16))` object for every call, feeds the associated data with `update(aad)`, and returns `(nonce, ciphertext, tag)` from `encrypt_and_digest`. `decrypt_aes` rebuilds the cipher from the nonce, feeds the same associated data, and calls `decrypt_and_verify`, which raises `ValueError` if anything was changed. Key length is checked against `AES_KEY_LEN` (16 bytes). The worker threads use it for every record with the sequence number as associated data; the keystore uses it for private key files; the client uses it for every end-to-end message.

## 5.2 Public key cryptosystem module

*What is the role of the public key cryptosystem module?* It provides three things:

- **Key agreement** (`key_exchange.py`): `new_ephemeral()` makes a P-256 key with `ECC.generate`; `import_peer_public` rejects anything that is not a P-256 public point, which blocks invalid-curve attacks; `derive_session_keys` runs `Crypto.Protocol.DH.key_agreement` with an HKDF-SHA256 key derivation function and splits the output into `k_c2s` and `k_s2c`.
- **Signatures** (`signatures.py`): `sign_pss` and `verify_pss` wrap `Crypto.Signature.pss` over SHA-256. Verification returns `False` instead of raising, because signatures arrive from the network.
- **Key wrapping** (`asymmetric.py`, `key_manager.py`): RSA-2048 key generation and OAEP encryption of 16-byte message keys for end-to-end messages.

## 5.3 Hashing module

*How does the hashing module ensure data integrity?* SHA-256 underlies every integrity check in the system: the handshake transcript hash that both sides sign, every RSA-PSS signature, the HKDF key derivation that binds the channel keys to the handshake, and (Phase 2) the key fingerprints that users compare. `derive_key(password, salt)` runs PBKDF2-HMAC-SHA256 for password storage and keystore encryption, and `verify_sha256` uses `hmac.compare_digest` for constant-time comparison. Record integrity itself comes from the EAX tag, which is a keyed check; a plain hash on its own cannot protect against an active attacker, who can simply recompute it.

## 5.4 Key management module

*How does the key management module secure key distribution and storage?*

- **Generation:** all keys and nonces come from the operating system's random generator (`Crypto.Random.get_random_bytes`, `os.urandom`).
- **Distribution:** channel keys are never sent; both sides derive them from ECDH. Message keys travel only wrapped with the recipient's RSA key. Public keys come from the server directory, signed by the server and pinned by clients (Phase 2).
- **Storage:** `save_encrypted_private_key` writes `salt | nonce | tag | ciphertext`, where the AES key is `PBKDF2(password, salt)`. A wrong password and a corrupted file both fail the tag check.
- **Lifetime:** ephemeral ECDH keys live for one handshake; channel keys for one connection; message keys for one message. Phase 2 adds `/fingerprint`, `/keys`, `/verify`, `/trust` and `/passwd` so users can see and manage the keys they rely on.

## 5.5 Authentication module

*What authentication mechanisms are implemented, and how are identities verified?* Three mechanisms work together:

1. **Server authentication:** the client verifies the server's RSA-PSS signature over the transcript with the server public key it holds (pinned on first use in Phase 2). An impostor without the server's private key cannot produce it.
2. **Password authentication:** `verify_user` recomputes PBKDF2 with the user's stored salt and compares in constant time. For an unknown username it still runs PBKDF2 on a dummy salt, so response time does not reveal which users exist. Usernames are limited to 1–32 letters, digits, `_` and `-`, which also keeps them safe as file names. Passwords must be at least 8 characters and are read without echo.
3. **Possession of the private key:** the server verifies `client_sig` against the user's registered public key. A stolen password alone is not enough to log in.

Further protections: a second login for an online user is refused; after 5 failed logins per IP address or username the server waits 30 seconds before checking again; an unauthenticated connection is dropped after 10 seconds.

## 5.6 Internet services security module and integration

*How are the modules integrated, and how does the suite secure internet services?* `server.py` accepts TCP connections (at most 50 at once, guarded by a semaphore) and runs each in its own thread. For each connection it runs the handshake, starts an encryption and a decryption worker with the two direction keys, checks the login, and then routes decrypted requests: `LIST_USERS`, `GET_PUBKEY` and `E2E_MSG`, which it forwards to the recipient's queue without decrypting. `client.py` mirrors this and adds the command loop (`/users`, `/to`, `@user message`, `/quit`). `protocol.py` holds the shared wire format so the two programs cannot drift apart, and caps every line at 64 KiB. Both programs accept `--host` and `--port`, so the service runs across a real network. The data in transit is therefore protected twice: by the channel between each client and the server, and end to end between the two users.

# 6. Security analysis

## 6.1 Attacks and defences

| Attack | Defence | Where |
| --- | --- | --- |
| Eavesdropping on the network | AES-EAX channel; end-to-end encryption on top | Implemented |
| Offline password guessing from captured traffic | No plaintext hash on the wire; password only inside the channel | Implemented |
| Man in the middle on the handshake | Server signs the transcript; client verifies with the held key | Implemented |
| Impostor server | Same signature check; first-use pinning of the server key | Implemented; pinning in Phase 2 |
| Replay of a whole login | Fresh server ephemeral key and nonce change the keys; old `AUTH` fails its tag | Implemented, tested |
| Replay, drop or reorder of records | Authenticated sequence numbers; connection closed | Implemented, tested |
| Reflection of a record to its sender | Separate keys per direction | Implemented, tested |
| Login with a stolen password only | Login also requires a signature with the user's private key | Implemented, tested |
| Later theft of a long-term key | Ephemeral ECDH gives the channel forward secrecy | Implemented |
| Server substitutes a contact's key | Pinned keys, signed key records, `/verify` fingerprints, warning and `/trust` | Phase 2 |
| Forged sender or altered message | RSA-PSS sender signature; server checks `from` | Phase 3 |
| Replay of an end-to-end message | Timestamp window, seen message IDs, per-session counters | Phase 3 |
| Terminal injection (fake lines, escape codes) | Strip control characters, cap length | Phase 3 |
| Denial of service | 64 KiB line cap, 10 s auth timeout, 50 connections, login lockout | Implemented, tested |
| Theft of key files from disk | Private keys encrypted with PBKDF2-derived keys; passwords stored as salted hashes | Implemented |

## 6.2 Known limitations

- **No forward secrecy for messages.** Message keys are wrapped with long-term RSA keys. Someone who later steals a user's key file and password can open that user's recorded messages. The channel itself does have forward secrecy. A full fix would need a ratchet such as Signal's, which is beyond this project.
- **Metadata.** The server sees who is online, who writes to whom, when, and message sizes.
- **First contact.** Trust on first use cannot detect an attack that is already in place at the very first connection. Out-of-band fingerprint comparison covers this, but only if users do it.
- **Endpoint security.** Malware on a user's machine can read messages and keys after they are unlocked.
- **No room messages.** Group messages would reuse the same envelope with one wrapped key per recipient; this is optional work.

## 6.3 Findings fixed from the first version

A security review of the first working version (commit `cf1050c`) reproduced three serious issues, all fixed in Phase 1:

1. Every record carried a cleartext SHA-256 of its plaintext. The login record contains the password in a predictable JSON layout, so an eavesdropper could test password guesses offline against that hash at full SHA-256 speed. The field was removed.
2. A recorded login could be replayed: the client chose the session key and wrapped it with the server's RSA key, so replaying the same two lines reproduced the same session. The signed ECDH handshake makes both sides contribute fresh randomness.
3. Within a session, records could be replayed, reordered or reflected, since there were no sequence numbers and both directions shared one key. Sequence numbers and per-direction keys fix this.

Each fix has an integration test that reproduces the attack against a real server socket (Section 7).

# 7. Testing

## 7.1 Strategy

Testing uses Python's `unittest`, run by `python test_suite.py`. There are two levels:

- **Unit tests** for every module, including negative cases: wrong keys, changed data, malformed input from the network.
- **Integration tests** in `tests/test_e2e.py` that start the real server code on a loopback socket and drive it with real clients or with hand-made packets, to reproduce attacks end to end.

The rule for the fix plan is that each security fix comes with a test that fails on the old version and passes after the fix.

## 7.2 Test inventory

| File | Tests | What it covers |
| --- | --- | --- |
| `test_block_cipher.py` | 6 | Round trip, fresh nonces, tamper and wrong-key rejection, associated data |
| `test_asymmetric.py` | 6 | Key generation, OAEP round trip, randomisation, wrong key |
| `test_signatures.py` | 7 | Sign and verify, randomised signatures, changed data, wrong key, changed signature, malformed input, signing with a public key |
| `test_hashing.py` | 9 | SHA-256 known answers, constant-time verify, PBKDF2 determinism and salt dependence |
| `test_key_exchange.py` | 6 | Both sides derive the same keys, nonce and ephemeral freshness, transcript binding, bad peer keys, short nonces |
| `test_key_manager.py` | 10 | Session keys, wrapping, encrypted keystore, wrong password, corrupt files |
| `test_auth.py` | 12 | Salted records, key files, separate salts, wrong password, unknown user, malformed input, duplicates, username rules, short passwords |
| `test_worker.py` | 14 | Record format, fresh nonces, ordering, tampering, changed sequence number, replay, drop, reorder, no plaintext hash |
| `test_e2e.py` | 13 | Three-user end-to-end isolation and server blindness, offline errors, tampered envelope, duplicate login, replayed login, wrong server key, wrong user key, 1 MB line, idle timeout, login lockout, live record replay, live record reflection, no hash on the wire |
| **Total** | **83** | |

## 7.3 Results

All 83 tests pass on the `phase4-tests-docs` branch with Python 3.13 and PyCryptodome 4.7 on Linux. The saved run is in `docs/test_results.txt`. [Update this paragraph with the final count after Phases 2 and 3 are merged.]

## 7.4 Tests planned for Phases 2 and 3

| Test | Phase |
| --- | --- |
| A key record with a bad server signature is refused | 2 |
| A changed key for a pinned user is refused until `/trust` | 2 |
| A server key different from the pinned one stops the connection | 2 |
| Registration over the network requires proof of the new private key | 2 |
| An envelope with a bad signature is not shown | 3 |
| An envelope with an old counter, a seen message ID or an expired timestamp is not shown | 3 |
| An envelope with `from` set to another user is dropped by the server | 3 |
| Text with a newline and a fake `[bob]:` prefix, or with ANSI escapes, prints as one clean line | 3 |

# 8. Project management

## 8.1 Phases

The work followed the four phases of the specification, mapped onto the project's own development phases:

| Course phase | Deliverables | Where |
| --- | --- | --- |
| 1. Design and planning | Project plan, SRS, design | `docs/SRS.md`, fix plan, Sections 3–4 |
| 2. Cryptographic modules | Block cipher, public key, hashing modules | `block_cipher.py`, `asymmetric.py`, `signatures.py`, `hashing.py`, `key_exchange.py` |
| 3. Key management and authentication | Key management and authentication modules | `key_manager.py`, `auth.py`, handshake, key directory (planned) |
| 4. Integration and testing | Integrated suite, test cases and results | `server.py`, `client.py`, `tests/`, `docs/test_results.txt` |

## 8.2 Version control and review

The code is on GitHub (`RogerSalama/SecuGraphy`). Each feature is built on its own branch with small, focused commits and merged through pull requests after review. A security review of the first working version produced a written list of findings and a fix plan with four phases: the signed handshake and record layer, the key directory, signed end-to-end messages, and tests and documentation.

## 8.3 Schedule

| Dates | Work |
| --- | --- |
| Dec 10–12 | Signed handshake and record layer (done) |
| Dec 12–13 | Network registration and key directory |
| Dec 14 | Signed end-to-end messages |
| Dec 15–17 | Tests, documentation, code freeze |
| Dec 18 | Submission: report, presentation, code |

## 8.4 Team roles

[List each member and their contribution.]

# 9. Conclusion and future work

SecuGraphy applies AES, RSA, ECC and SHA-256 to a working chat service in a way that holds up against an active network attacker. The signed ECDH handshake gives mutual authentication, replay resistance and forward secrecy for the channel; the record layer detects any change, replay or reflection; and end-to-end encryption keeps message content away from the server. The RSA identity keys give the benefits of a public key infrastructure, namely authenticated servers, users and messages, through pinning, signed key records and fingerprints, without the cost of a certificate authority.

Future work: a double-ratchet for message forward secrecy, room messages with one wrapped key per member, hiding message sizes with padding, and a graphical client.

# References

1. CSE461 project specification, "Secure Communication Suite: A Cryptography Application in Python", Ain Shams University, Fall 2026.
2. NIST FIPS 197, *Advanced Encryption Standard (AES)*, 2001 (updated 2023).
3. M. Bellare, P. Rogaway, D. Wagner, "The EAX Mode of Operation", FSE 2004.
4. K. Moriarty et al., RFC 8017, *PKCS #1: RSA Cryptography Specifications Version 2.2*, 2016.
5. NIST FIPS 180-4, *Secure Hash Standard*, 2015.
6. NIST FIPS 186-5, *Digital Signature Standard*, 2023.
7. NIST SP 800-56A Rev. 3, *Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography*, 2018.
8. H. Krawczyk, P. Eronen, RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, 2010.
9. NIST SP 800-132, *Recommendation for Password-Based Key Derivation*, 2010.
10. W. Diffie, P. van Oorschot, M. Wiener, "Authentication and Authenticated Key Exchanges", *Designs, Codes and Cryptography*, 1992.
11. E. Rescorla, RFC 8446, *The Transport Layer Security (TLS) Protocol Version 1.3*, 2018.
12. OWASP, *Password Storage Cheat Sheet* (PBKDF2-HMAC-SHA256 iteration guidance).
13. PyCryptodome documentation, https://www.pycryptodome.org.
