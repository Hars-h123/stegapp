# Security Policy — StegApp 2.0

This document describes the threat model, the controls implemented, and the
limitations you should understand before relying on StegApp.

---

## 1. Threat model

### In scope

| Threat | Control |
|---|---|
| Someone intercepts the encoded image | Content is AES-256-GCM ciphertext; without the password it is unreadable |
| Someone guesses passwords offline | Argon2id (32 MiB, t=3) makes each guess expensive |
| Someone modifies the image or payload | GCM tag plus SHA-256 digest detect any change; nothing is released |
| Someone learns *what kind* of file is hidden | Filename, MIME type and length live **inside** the ciphertext |
| Malicious upload (fake image, bomb, traversal) | Magic-byte + real-decode validation, pixel ceilings, token-based paths |
| Cross-site request forgery | Origin/Referer enforcement on every state-changing request |
| Content injection into the page | Strict CSP, no inline scripts, no third-party origins, `textContent` only |
| Link enumeration | 256-bit random download tokens |
| Denial of service by upload size | Streamed byte ceilings plus Flask `MAX_CONTENT_LENGTH` |
| Denial of service by request flooding | Per-IP sliding-window rate limits |

### Out of scope

- **Forensic steganalysis.** LSB embedding is statistically detectable with
  enough samples. StegApp hides content from ordinary inspection, not from a
  dedicated analyst.
- **Endpoint compromise.** Malware or a keylogger on the user's device defeats
  any server-side control.
- **Password recovery.** There is none, by design.
- **Compromised hosting.** If the server itself is compromised while a payload
  is in memory, plaintext could be observed. Self-host if this matters.
- **Traffic analysis.** The existence of a request, its size and timing are
  visible to the host.

---

## 2. Cryptographic construction

### Cipher

AES-256-GCM via `cryptography.hazmat.primitives.ciphers.aead.AESGCM`.
No cryptographic primitive is implemented by hand anywhere in this project.

### Key derivation

```
key = Argon2id(password, salt, time_cost=3, memory=32 MiB, parallelism=1, len=32)
```

If `argon2-cffi` is unavailable, `scrypt` (N=2¹⁵, r=8, p=1) is used instead. The
identifier and all parameters travel in the payload header, so a decoder always
knows which function and which cost to apply — and changing the server defaults
never breaks previously generated images.

### Salt and nonce

- 16-byte salt from `os.urandom`, fresh per payload.
- 12-byte nonce from `os.urandom`, fresh per payload.

Because the key is derived from a per-payload random salt, **each key encrypts
exactly one message**. Nonce reuse under a given key — the failure mode that
breaks AES-GCM catastrophically (recovering the authentication subkey) — cannot
occur.

### Associated data

The container header (magic, KDF id, KDF parameters, salt, nonce) is passed as
AAD. Tampering with any negotiation parameter therefore invalidates the tag
instead of steering decryption toward a weakened configuration.

### Integrity

Two layers:

1. **GCM tag (16 bytes)** — cryptographic authentication of the whole container.
2. **SHA-256 of the original content** — stored inside the ciphertext, compared
   with `hmac.compare_digest` after decryption. Catches bugs and truncation.

### Container layout

```
[4]  magic  b"SGX2"
[2]  header length (uint16 BE)
[N]  header JSON: {"v":2,"kdf":"argon2id","p":{...},"s":"<b64 salt>","n":"<b64 nonce>"}
[..] AES-256-GCM ciphertext ‖ 16-byte tag        AAD = magic ‖ hdr_len ‖ header
```

Inner record (the plaintext):

```
[1]  kind (1 = text, 2 = file)
[1]  flags (bit0 = zlib-compressed)
[2]  filename length (BE)
[N]  filename (UTF-8)
[2]  MIME length (BE)
[N]  MIME (UTF-8, lowercase)
[8]  content length (BE)
[32] SHA-256 of the uncompressed content
[..] content (possibly zlib-compressed)
```

Every length field is bounds-checked against the actual buffer before use, so a
hostile payload cannot cause an over-read or an unbounded allocation.

---

## 3. Upload hardening

| Control | Implementation |
|---|---|
| Size ceiling | Streamed read with a hard cap; `MAX_CONTENT_LENGTH` at the WSGI layer. `Content-Length` is never trusted. |
| Format validation | Magic bytes (`PNG`, `JPEG`, `WEBP`, …) **plus** a full `Image.open` + `load()`. |
| Extension policy | Allow-list for secrets; executables (`exe`, `dll`, `scr`, `msi`, `vbs`, `jar`, …) are refused. |
| Filename policy | Unicode NFKC normalisation, basename extraction, control-character removal, `..` collapse, Windows reserved names, 180-character cap. |
| Pixel ceiling | `Image.MAX_IMAGE_PIXELS` plus explicit side-length limits. |
| Path isolation | User-supplied names never become filesystem paths. Artifacts are stored under a 64-hex-character token. |
| Decompression bombs | Pillow's `DecompressionBombError` is caught and reported as a validation failure. |

---

## 4. HTTP hardening

| Header | Value |
|---|---|
| `Content-Security-Policy` | `default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self'; connect-src 'self'; media-src 'self' blob:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'` |
| `X-Frame-Options` | `DENY` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Permissions-Policy` | camera, microphone, geolocation, payment, USB disabled |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` (HTTPS only) |
| `Cache-Control` | `no-store, max-age=0` on every API, download and share response |
| `X-Robots-Tag` | `noindex, nofollow` on tokenised URLs |

The CSP has **no** `'unsafe-eval'` and **no** inline `script-src` allowance.
Page configuration is delivered through `data-*` attributes rather than an
inline `<script>` block, which is verified by a test.

### CSRF

State-changing requests are rejected (HTTP 403) unless `Origin` or `Referer`
is same-origin. Requests with neither header (scripts, curl) are permitted
because the API is stateless and authorised by the payload password, not by an
ambient cookie. No cookies are used for authentication.

### Downloads

- Served with `Content-Disposition: attachment`.
- Recovered files send `Content-Security-Policy: default-src 'none'; sandbox`, so
  an uploaded HTML file cannot execute in this origin even if opened "inline".
- Tokens are 256-bit random; invalid or malformed tokens return 404 without
  distinguishing "wrong" from "expired".

---

## 5. Secrets and logging

- Passwords are never logged, never stored, never placed in a URL, cookie or
  session, and never returned in a response body.
- Hidden content is never written to a log line.
- `STEGAPP_SECRET_KEY` comes from the environment (or is randomly generated per
  boot, which is safe because no sessions are used).
- Error responses are uniform; stack traces go to the server log only.
- A wrong password and a tampered payload produce *identical* client-facing
  messages. This prevents an attacker from using the response as a password
  oracle.

---

## 6. Legacy format (StegApp 1.x)

Images created before 2.0 are still readable, but the old format:

- derived the key as `base64url(sha256(password))` — **no salt**, so identical
  passwords produce identical keys and rainbow tables apply;
- used Fernet (AES-128-CBC + HMAC-SHA256) rather than AES-256-GCM.

This is a **read-only compatibility path**. New content is never written in the
old format. Re-encode anything important.

---

## 7. Operational notes

- **Ephemeral storage.** Artifacts live on disk under `STEGAPP_STORAGE_DIR` with
  a TTL and an oldest-first eviction cap. On ephemeral hosts they disappear with
  the container; that is intended.
- **Rate limits** are per-process. Behind multiple workers each enforces its own
  counter, which is a reasonable trade-off versus introducing a shared cache.
- **Key derivation cost** is ~50–150 ms per encode/decode. Raise the Argon2
  memory cost for stronger resistance if your host has headroom.

---

## 8. Reporting a vulnerability

If you find a security issue, please open a private security advisory on the
repository rather than a public issue, and include:

1. A description and a reproduction.
2. The affected endpoint or module.
3. The impact you believe it has.

Please allow reasonable time for a fix before public disclosure.

---

## 9. Verification checklist

Run the automated suite, which encodes these claims as executable tests:

```bash
python -m pytest tests -q
```

Relevant tests:

| Claim | Test |
|---|---|
| Wrong password rejected | `test_crypto.py::TestAuthentication::test_wrong_password_is_rejected` |
| Every ciphertext byte authenticated | `test_crypto.py::TestAuthentication::test_every_ciphertext_byte_is_authenticated` |
| Header authenticated via AAD | `test_crypto.py::TestAuthentication::test_header_is_authenticated_as_aad` |
| Metadata not visible in container | `test_crypto.py::TestContainerProperties::test_metadata_is_encrypted` |
| Files recover byte-for-byte | `test_api.py::TestFileIntegrity::test_file_hash_survives_roundtrip` |
| Traversal rejected | `test_security.py::TestPathTraversal` |
| Executables refused | `test_security.py::TestUploadLimits::test_executable_secret_rejected` |
| CSP strict, no inline scripts | `test_security.py::TestSecurityHeaders` |
| CSRF guard active | `test_security.py::TestCsrfGuard` |
| No traceback leakage | `test_security.py::TestErrorHandling` |
| Tokens unguessable and isolated | `test_storage.py::TestTokens`, `TestIsolation` |
