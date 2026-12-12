# 2. Cryptography

Status: accepted

## Decisions

**Passwords are hashed, never encrypted.** A login only needs to verify a password, never recover it, so a one-way, memory-hard function is the right tool. Argon2id with a unique random salt per user, parameters above the OWASP baseline (`m=47104 KiB, t=2, p=1`), stored in the PHC encoded format so the parameters travel with the hash and can be raised later. A successful login with outdated parameters rehashes automatically. A semaphore limits concurrent hashing to two, bounding memory to about 92 MiB.

**Session and API tokens** are 32 bytes from `crypto/rand`. Only the SHA-256 hash is stored, so a database leak does not yield usable tokens. A fast hash is sufficient because the input already has 256 bits of entropy. Comparisons use `hmac.compare_digest`.

**Secrets saved through the UI** (webhook URLs, SMTP passwords) must be recoverable to be used, so they are encrypted with AES-256-GCM, a fresh random 96-bit nonce per value, and a 32-byte master key supplied through an environment variable or key file, never stored in the database. If no key is configured on a first run (no users yet), the setup page generates one, saves it to the key file and shows it once; after that `serve` refuses to start without the key. The format is `v1:` plus base64 so a future algorithm or key id can be introduced without ambiguity. `rotate-key` re-encrypts all values.

**Transport.** When Expirivo terminates TLS it requires TLS 1.3 and leaves group selection to OpenSSL, so hybrid post-quantum key exchange is used when the linked OpenSSL supports it. Reverse proxy setups are documented.

**Out of scope on purpose.** No RSA or other asymmetric encryption for data at rest, and no custom cryptography. Only `cryptography` (AES-GCM) and `argon2-cffi` (Argon2id) are used, plus the standard library (`secrets`, `hashlib`, `hmac`).

## Where post-quantum cryptography applies

- **In transit:** key exchange is the exposure that matters ("harvest now, decrypt later"), and the hybrid ML-KEM exchange protects it with no configuration.
- **At rest:** AES-256 and SHA-256 are considered adequate against known quantum attacks (Grover's algorithm halves the effective strength, leaving 128 bits for AES-256). Argon2id is unaffected in practice. There is no asymmetric encryption at rest to replace.
- Usernames and emails are plaintext for lookup; protect the file with host-level disk encryption and permissions.

## Consequences

Losing the master key makes saved channel secrets unrecoverable (re-enter them). Rotating needs both keys briefly.
