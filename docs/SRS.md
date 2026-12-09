---
title: "SecuGraphy: Software Requirements Specification"
subtitle: "CSE461 Cryptography and Security, Fall 2026"
---

# 1. Introduction

## 1.1 Purpose

This document specifies the requirements for SecuGraphy, a secure terminal chat suite written in Python for the CSE461 group project "Secure Communication Suite: A Cryptography Application in Python". It is the Phase 1 (Design and Planning) deliverable of the course specification and the reference against which the Phase 4 tests are written.

## 1.2 Scope

SecuGraphy is a client-server chat application. Users register, log in to a server over TCP, and exchange private one-to-one messages. The suite protects:

- **Data in transit:** an authenticated, encrypted channel between each client and the server, and end-to-end encrypted messages between users that the server relays without being able to read.
- **Data at rest:** private keys stored on disk encrypted under a password-derived key, and passwords stored only as salted PBKDF2 hashes.

Out of scope: a certificate authority or X.509 certificates, group (room) messaging, file transfer, a graphical interface, and message history stored on the server.

## 1.3 Definitions

| Term | Meaning |
| --- | --- |
| AES-EAX | AES block cipher in EAX mode: encryption plus an authentication tag in one step |
| RSA-OAEP | RSA encryption with OAEP padding, used to wrap short symmetric keys |
| RSA-PSS | RSA signatures with the probabilistic signature scheme |
| ECDH | Elliptic-curve Diffie-Hellman key agreement, here on the NIST P-256 curve |
| HKDF | HMAC-based key derivation function (RFC 5869), here with SHA-256 |
| PBKDF2 | Password-based key derivation function 2, here HMAC-SHA256 |
| Fingerprint | SHA-256 of a public key in DER form, shown as groups of hex characters |
| Pinning | Saving a peer's key fingerprint on first use and refusing a different key later |
| Envelope | One end-to-end encrypted message, as relayed by the server |
| TOFU | Trust on first use |

## 1.4 References

1. CSE461 project specification, Ain Shams University, Fall 2026.
2. SecuGraphy fix plan (`docs/SecuGraphy-fix-plan.md`) and security review (`docs/SecuGraphy-review.md`).
3. NIST SP 800-38 series (block cipher modes), FIPS 197 (AES), FIPS 180-4 (SHA-256), FIPS 186-5 (digital signatures), NIST SP 800-56A (key establishment), NIST SP 800-132 (PBKDF2).
4. RFC 8017 (PKCS #1 v2.2: OAEP and PSS), RFC 5869 (HKDF).

# 2. Overall description

## 2.1 Product perspective

SecuGraphy is a standalone application made of two programs, `server.py` and `client.py`, built on a package of cryptographic modules (`crypto_modules/`) and a multithreaded worker pipeline (`worker.py`) based on the course skeleton code. It uses the PyCryptodome library for all primitives and does not implement any cipher by hand.

## 2.2 Product functions

1. Generate and store an RSA-2048 identity key pair per user and per server.
2. Register a user and log in with a password and proof of the user's private key.
3. Set up an encrypted, authenticated client-server channel with fresh keys per connection.
4. List online users and fetch a user's public key from the server's key directory.
5. Send and receive one-to-one end-to-end encrypted, signed messages.
6. Show and compare key fingerprints so users can detect a substituted key.
7. Detect and report tampering, replay and spoofing.

## 2.3 User classes

| Class | Description |
| --- | --- |
| Chat user | Runs `client.py`, registers once, then logs in and chats. Needs no cryptography knowledge but should compare fingerprints with contacts. |
| Server operator | Runs `server.py`, sets the server keystore password, and shares the server fingerprint with users out of band. |
| Developer or grader | Runs the test suite and reads the logs. |

## 2.4 Operating environment

- Python 3.10 or newer (the code uses `X | None` type hints).
- PyCryptodome 3.21 or newer (needed for `Crypto.Protocol.DH.key_agreement`).
- Windows, Linux or macOS; client and server on the same machine or on different machines on one network.

## 2.5 Constraints and assumptions

- Only vetted library primitives are used; no home-made cryptography.
- No certificate authority: trust in public keys comes from first-use pinning and out-of-band fingerprint checks, as in SSH and Signal.
- The server is trusted to relay messages and run the key directory, but it must not be able to read message content, and key substitution by the server must be detectable.
- The network is fully controlled by the attacker (Dolev-Yao model): it can read, drop, replay, reorder and change any packet.

# 3. Functional requirements

Status: **Done** is on `main`; **Phase 1** is the signed handshake now on the `phase1-signed-handshake` branch; **Planned (P2/P3)** is designed in this document and the fix plan and will be built in Phases 2 and 3.

## 3.1 Block cipher module (spec feature 1)

| ID | Requirement | Status |
| --- | --- | --- |
| FR-1.1 | Encrypt every message with AES-128 in EAX mode and a fresh random 16-byte nonce per encryption. | Done |
| FR-1.2 | Reject any ciphertext whose EAX tag does not verify, and report a tamper alert. | Done |
| FR-1.3 | Bind a per-record sequence number to each channel record as EAX associated data. | Phase 1 |

## 3.2 Public key cryptosystem module (spec feature 2)

| ID | Requirement | Status |
| --- | --- | --- |
| FR-2.1 | Generate RSA-2048 key pairs for the server and every user. | Done |
| FR-2.2 | Wrap each end-to-end message key with the recipient's RSA public key using OAEP. | Done |
| FR-2.3 | Sign and verify with RSA-PSS over SHA-256. | Phase 1 |
| FR-2.4 | Agree on channel keys with ephemeral ECDH on P-256. | Phase 1 |

## 3.3 Hashing module (spec feature 3)

| ID | Requirement | Status |
| --- | --- | --- |
| FR-3.1 | Use SHA-256 for signatures, the handshake transcript hash, HKDF and key fingerprints. | Phase 1, P2 |
| FR-3.2 | Store passwords as PBKDF2-HMAC-SHA256 hashes with a random 16-byte salt and 600,000 iterations. | Phase 1 |
| FR-3.3 | Never send a hash of plaintext in the clear. | Phase 1 |

## 3.4 Key management module (spec feature 4)

| ID | Requirement | Status |
| --- | --- | --- |
| FR-4.1 | Store each private key encrypted with AES-EAX under a key derived from the owner's password. | Done |
| FR-4.2 | Derive two independent channel keys per connection (client-to-server and server-to-client) and discard the ephemeral private keys after use. | Phase 1 |
| FR-4.3 | Pin the server's public key on first connection and refuse a different key later. | Planned (P2) |
| FR-4.4 | Sign each user's key record (username, fingerprint, issue time) with the server key at registration. | Planned (P2) |
| FR-4.5 | Pin each contact's key on first use, warn on a change, and block messages until the user runs `/trust`. | Planned (P2) |
| FR-4.6 | Provide `/fingerprint`, `/verify`, `/keys` and `/passwd` commands. | Planned (P2) |
| FR-4.7 | Keep server data and each client's data in separate folders so the private key never leaves the client. | Planned (P2) |

## 3.5 Authentication module (spec feature 5)

| ID | Requirement | Status |
| --- | --- | --- |
| FR-5.1 | Authenticate the server to the client by an RSA-PSS signature over the handshake transcript. | Phase 1 |
| FR-5.2 | Authenticate the user by password (PBKDF2 check) and by an RSA-PSS signature with the user's private key. | Phase 1 |
| FR-5.3 | Send credentials only inside the encrypted channel. | Done |
| FR-5.4 | Reject a second login for a user who is already online. | Done |
| FR-5.5 | Register users over the network with a `REGISTER` request that proves possession of the new private key. | Planned (P2) |
| FR-5.6 | Slow down guessing: 30-second delay after 5 failed logins per IP address or username. | Phase 1 |

## 3.6 Internet services security module (spec feature 6)

| ID | Requirement | Status |
| --- | --- | --- |
| FR-6.1 | Run a multi-client TCP server with per-client encryption and decryption worker threads. | Done |
| FR-6.2 | Relay end-to-end envelopes without decrypting them. | Done |
| FR-6.3 | Sign each envelope with the sender's key (RSA-PSS) and check it on receipt. | Planned (P3) |
| FR-6.4 | Reject replayed envelopes: timestamp within 5 minutes, unseen message ID, increasing counter per sender session. | Planned (P3) |
| FR-6.5 | Drop envelopes whose `from` field is not the logged-in sender. | Planned (P3) |
| FR-6.6 | Strip control characters and cap displayed text at 2,000 characters. | Planned (P3) |
| FR-6.7 | Accept `--host` and `--port` options so client and server can run on different machines. | Phase 1 |

# 4. Non-functional requirements

## 4.1 Security

| ID | Requirement |
| --- | --- |
| NFR-S1 | Confidentiality: no party other than the two users can read a message; the server sees only metadata (who talks to whom, when, sizes). |
| NFR-S2 | Integrity: any change to a channel record or envelope is detected and the item is dropped. |
| NFR-S3 | Replay resistance: a recorded handshake, login or record cannot be replayed successfully. |
| NFR-S4 | Forward secrecy for the channel: theft of a long-term RSA key does not expose recorded sessions. |
| NFR-S5 | Non-repudiation of messages: the recipient holds a signature that only the sender's key could produce. |
| NFR-S6 | No password-equivalent value is ever sent in the clear or written to logs. |

## 4.2 Robustness and availability

| ID | Requirement |
| --- | --- |
| NFR-R1 | Lines longer than 64 KiB close the connection. |
| NFR-R2 | An unauthenticated connection idle for 10 seconds is dropped. |
| NFR-R3 | At most 50 concurrent connections. |
| NFR-R4 | A malformed packet from one client never crashes the server or affects other clients. |

## 4.3 Usability, portability and maintainability

| ID | Requirement |
| --- | --- |
| NFR-U1 | Passwords are read without echo (`getpass`). |
| NFR-U2 | Errors are reported as one clear line (for example, server not running, missing key). |
| NFR-P1 | Runs unchanged on Windows, Linux and macOS with Python 3.10+. |
| NFR-M1 | Crypto parameters live in one file (`crypto_modules/config.py`). |
| NFR-M2 | Modules follow a strict layered import order with no cycles. |
| NFR-M3 | Every module has unit tests, and every security fix has an integration test that fails before the fix. |

# 5. User stories and acceptance criteria

| User story (from the spec) | Acceptance criteria | Requirements |
| --- | --- | --- |
| Encrypt my messages using a block cipher so they can be securely transmitted. | A captured channel record or envelope reveals nothing about the text; changing one bit causes a tamper alert. | FR-1.1, FR-1.2 |
| Use public key cryptosystems to securely share keys with my communication partner. | Each message key is wrapped with the partner's RSA key; channel keys come from signed ECDH. | FR-2.2, FR-2.4, FR-4.2 |
| Verify the integrity of received messages using hashing functions. | Altered, replayed or forged messages are not displayed and raise an alert. | FR-3.1, FR-6.3, FR-6.4 |
| Manage my cryptographic keys securely. | Private key is encrypted at rest; I can view fingerprints, verify a contact, see pinned keys and change my password. | FR-4.1, FR-4.5, FR-4.6 |
| Authenticate myself to the system to ensure secure access. | Login needs the right password and the matching private key; a replayed login fails. | FR-5.1, FR-5.2, FR-5.6 |
| Secure my internet services using the provided modules. | Two machines on one network can register and chat with all the above protections. | FR-6.1, FR-6.7, FR-4.7 |

# 6. External interfaces

## 6.1 User interface

Terminal client commands: `/users`, `/to <user>`, `@<user> <message>`, `/quit`, and after Phase 2: `/fingerprint`, `/verify <user>`, `/keys`, `/trust <user>`, `/passwd`.

## 6.2 Communication interface

TCP, one JSON object per line. Handshake messages `HELLO` and `SERVER_HELLO` are plaintext but signed; every later packet is a `MSG` record `{type, seq, nonce, ciphertext, tag}` encrypted with the direction's channel key. Inside the channel: `AUTH`, `AUTH_OK`, `AUTH_FAIL`, `LIST_USERS`, `USERS`, `GET_PUBKEY`, `PUBKEY`, `E2E_MSG`, `ERROR`, and after Phase 2 `GET_SERVER_KEY`, `REGISTER`, `REGISTER_OK`.

## 6.3 Software interface

PyCryptodome: `Crypto.Cipher.AES`, `Crypto.Cipher.PKCS1_OAEP`, `Crypto.Signature.pss`, `Crypto.PublicKey.RSA`, `Crypto.PublicKey.ECC`, `Crypto.Protocol.DH`, `Crypto.Protocol.KDF` (HKDF, PBKDF2), `Crypto.Hash.SHA256`, `Crypto.Random`.
