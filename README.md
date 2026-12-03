# StegApp

**Hide an encrypted message or file inside an ordinary photograph.**

StegApp combines authenticated encryption with least-significant-bit (LSB)
steganography: your content is first encrypted with AES-256-GCM using a key
derived from your password, then embedded bit by bit into the pixels of a cover
image. The resulting PNG looks like the original photo. Only someone with the
password — and the untouched PNG — can recover the content.

- Live demo: <https://stegapp.onrender.com/>
- No accounts, no database, no tracking
- Text messages and arbitrary files (PDF, DOCX, JPG, PNG, MP3, MP4, ZIP, …)
- Recovered files are verified with SHA-256 and returned byte-for-byte

---

## Table of contents

1. [Features](#features)
2. [How it works](#how-it-works)
3. [Project layout](#project-layout)
4. [Installation](#installation)
5. [Running locally](#running-locally)
6. [Running the tests](#running-the-tests)
7. [Configuration](#configuration)
8. [Deploying to Render](#deploying-to-render)
9. [API reference](#api-reference)
10. [Security model](#security-model)
11. [Known limitations](#known-limitations)
12. [Troubleshooting](#troubleshooting)

---

## Features

| Area | What it does |
|---|---|
| **Encoding** | Upload a cover image or pick a bundled sample; hide a text message or a file; strength-checked password; live capacity meter; download a lossless PNG. |
| **Decoding** | Upload an encoded image, enter the password, see the recovered text or download the recovered file. |
| **Correctness** | Capacity is computed from the *real* encrypted size (headers, tag, salt included) before any pixels change. Nothing is silently truncated. |
| **Integrity** | Every payload carries a SHA-256 digest of the original bytes. A mismatch is reported as corruption, never as success. |
| **Sharing** | Unguessable share link, copy-to-clipboard, Gmail compose link, and a server-rendered QR code. Links expire automatically. |
| **UI** | Dark charcoal interface with cyan accents, light theme, keyboard-accessible, responsive from 320 px to 4K, and a proper state machine: idle → validating → processing → success / failure. |
| **Deployment** | Runs on Render (free tier) with cold-start handling, or anywhere Gunicorn runs. |

---

## How it works

### The payload pipeline

```
plaintext/file
   │  frame: kind │ flags │ filename │ MIME │ length │ SHA-256 │ (zlib content)
   ▼
inner record
   │  key = KDF(password, 16-byte random salt)   ← Argon2id (or scrypt)
   │  nonce = 12 random bytes
   │  AAD = magic ‖ header(JSON: kdf params, salt, nonce)
   ▼
AES-256-GCM container   [SGX2][hdr_len][header][ciphertext ‖ tag]
   │
   ▼
LSB frame               [SGF2][version][flags][length] + payload bits
   │
   ▼
lossless PNG
```

Two design decisions matter most:

1. **A fresh salt and nonce for every payload** means the derived key is used
   exactly once. Key/nonce reuse — the classic way implementations of AES-GCM
   fail catastrophically — is structurally impossible here.
2. **The GCM tag is verified before anything is released.** A wrong password
   and a tampered image produce the same message on purpose, so an attacker
   cannot use the error to confirm a password guess.

### Where the bits go

The 10-byte frame header occupies the first 80 colour channels in order, so the
decoder can find it without a key. The payload bits are then placed by a
**seeded coprime-stride walk** over the remaining channels, seeded from a CRC-32
of the frame header (so it costs zero extra capacity). The effect: modifications
spread across the whole image, and a naive "read the first N LSBs" tool returns
garbage rather than your content.

### Why output is always PNG

JPEG and WebP are lossy and discard exactly the low-order information a payload
lives in. Re-saving, resizing, cropping or screenshotting an encoded image
destroys the payload — and StegApp tells you so explicitly instead of returning
damaged data.

Read [`/how-it-works`](templates/how_it_works.html) in the running app for the
illustrated walkthrough.

---

## Project layout

```
stegapp/
  __init__.py        application factory, sample discovery
  config.py          environment-driven configuration (safe production defaults)
  crypto.py          AES-256-GCM container, Argon2id/scrypt/PBKDF2 KDF
  steg.py            LSB engine: frame v2, seeded walk, capacity math
  legacy.py          read-only decoder for StegApp 1.x images
  validation.py      untrusted-upload validation, filename sanitising, MIME sniffing
  storage.py         token-addressed artifact store with TTL and eviction
  security.py        security headers, same-origin guard, rate limiting
  errors.py          uniform JSON/page error handling
  routes/
    pages.py         HTML pages
    api.py           /api/* JSON endpoints
    files.py         /download, /s, /qr, robots.txt, favicon

templates/           Jinja2 templates (base, landing, encode, decode, share, …)
static/css/app.css   design system (custom properties, dark + light themes)
static/js/           theme.js, common.js (fetch/cold-start), encode.js, decode.js
tests/               pytest suite (crypto, steg, api, security, storage, ui)
app.py               WSGI entry point
```

There is no monolithic `app.py`: routing, the steganography engine, the
cryptography, validation, storage and presentation are all separate modules.

---

## Installation

Requirements: **Python 3.10+** (3.12 recommended), pip, and a C toolchain only
if a wheel is unavailable for your platform.

```bash
git clone https://github.com/Hars-h123/stegapp.git
cd stegapp

python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

Copy the configuration example:

```bash
cp .env.example .env               # optional; every value has a safe default
```

---

## Running locally

```bash
# Development server with auto-reload on http://localhost:5000
STEGAPP_ENV=development python app.py

# or
make run
```

Then open <http://localhost:5000>.

> **Testing from a phone on the same Wi-Fi:** the dev server binds to `0.0.0.0`,
> so browse to `http://<your-laptop-ip>:5000`. Note that filesystem paths, share
> links and download tokens are all server-side, so any device that can reach the
> server can collect its own downloads.

Production-style run with Gunicorn:

```bash
gunicorn "app:app" --worker-class gthread --workers 2 --threads 4 --timeout 120
```

---

## Running the tests

```bash
pip install -r requirements-dev.txt
python -m pytest tests -q                 # 185 tests
python -m pytest tests -q -k integrity    # a subset
make coverage                             # with a coverage report
```

The suite covers:

| File | Focus |
|---|---|
| `test_crypto.py` | Round-trips, every-byte authentication, indistinguishable failures, KDF parameter abuse, size limits |
| `test_steg.py` | Exact capacity, one-byte-over rejection, RGBA alpha preservation, single-bit-only modification, tamper/resize/JPEG detection, scattering |
| `test_api.py` | Text + 9 real file types with SHA-256 comparison, download headers and MIME, failure paths, legacy images |
| `test_security.py` | Filename traversal, magic-byte validation, size and pixel ceilings, executable refusal, CSP, CSRF guard, rate limiting, no traceback leakage |
| `test_storage.py` | 256-bit tokens, per-artifact isolation, expiry and eviction |
| `test_ui.py` | Success panels hidden on load, no inline scripts, template/API field agreement, accessibility and responsive rules |

A note on the file-integrity tests: they compute `sha256(original)`, encode,
decode, fetch the download and assert `sha256(recovered) == sha256(original)`
and `recovered_bytes == original_bytes`. That comparison is the reason the
"byte-for-byte" claim can be made honestly.

---

## Configuration

All settings come from environment variables. See [`.env.example`](.env.example)
for the annotated list. The important ones:

| Variable | Default | Purpose |
|---|---|---|
| `STEGAPP_SECRET_KEY` | random per boot | Flask signing key. **Set it in production.** |
| `STEGAPP_ENV` | `production` | `development` enables the debugger. |
| `STEGAPP_SECURE_COOKIES` | `0` | Set to `1` when served over HTTPS. |
| `STEGAPP_MAX_REQUEST_BYTES` | 48 MB | Whole-request ceiling. |
| `STEGAPP_MAX_COVER_BYTES` | 20 MB | Cover image ceiling. |
| `STEGAPP_MAX_SECRET_BYTES` | 32 MB | Hidden file ceiling. |
| `STEGAPP_MAX_IMAGE_PIXELS` | 40 MP | Decompression-bomb guard. |
| `STEGAPP_STORAGE_DIR` | system temp | Where pending downloads live. |
| `STEGAPP_ARTIFACT_TTL` | 3600 s | Download link lifetime. |
| `STEGAPP_MAX_ARTIFACTS` | 400 | Store size before oldest-first eviction. |
| `STEGAPP_RATE_ENCODE` / `_DECODE` | 12 / 30 per minute | Per-IP write limits. |
| `STEGAPP_PUBLIC_BASE_URL` | derived from request | Force the origin used in share links. |

Generate a production secret:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

---

## Deploying to Render

### Option A — Blueprint (recommended)

1. Push this repository to GitHub.
2. In Render: **New → Blueprint**, pick the repository. Render reads
   [`render.yaml`](render.yaml) and creates the service, generating
   `STEGAPP_SECRET_KEY` for you.
3. Wait for the build. The health check hits `/api/health`.

### Option B — Manual web service

| Setting | Value |
|---|---|
| Environment | Python 3 |
| Build command | `pip install --upgrade pip && pip install -r requirements.txt` |
| Start command | `web: gunicorn "app:app" --worker-class gthread --workers 2 --threads 4 --timeout 120 --graceful-timeout 30 --access-logfile - --error-logfile -` (see [`Procfile`](Procfile)) |
| Health check path | `/api/health` |
| Environment variables | `STEGAPP_SECRET_KEY` (generate), `STEGAPP_SECURE_COOKIES=1`, `PYTHON_VERSION=3.12.3` |

### Things specific to Render

- **Cold starts.** The free tier sleeps after inactivity. The first request
  waits for the container to boot, which can produce a gateway error. The
  front-end detects this, retries the request, and shows "The server is waking
  up" instead of reporting a failed encode. The JSON API is idempotent from the
  client's perspective, so a retry is safe.
- **Ephemeral disk.** Files written to the container's filesystem vanish on
  redeploy, restart or spin-down. That is exactly what a temporary download link
  should do, and the TTL makes the intent explicit. Users are told to save the
  PNG immediately. **Do not** treat the share link as permanent storage.
- **Key derivation cost.** Argon2id at 32 MiB / 3 iterations takes roughly
  50–150 ms, which fits comfortably in the 512 MB free instance. Lower
  `STEGAPP_ARGON2_MEMORY_KIB` if you hit memory limits — existing images still
  decode, because parameters travel inside each payload.
- **`PORT`.** Gunicorn binds Render's `$PORT` automatically when you use the
  provided start command.

---

## API reference

All endpoints return `{"ok": true, ...}` on success and
`{"ok": false, "error": "...", "code": "..."}` on failure.
Content type: `application/json` for the API, `text/html` for pages and
downloads.

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Landing page |
| `GET` | `/encode` | Encoding workspace |
| `GET` | `/decode` | Decoding workspace |
| `GET` | `/how-it-works`, `/security` | Documentation pages |
| `GET` | `/api/health` | Liveness probe |
| `GET` | `/api/config` | Cipher, KDF, limits, sample gallery |
| `POST` | `/api/capacity` | Capacity + projected payload for a cover image |
| `POST` | `/api/encode` | Encrypt and embed; returns download/share/QR URLs |
| `POST` | `/api/decode` | Verify and decrypt; returns text or a download URL |
| `GET` | `/download/<token>` | Download an artifact (`?inline=1` for images) |
| `GET` | `/s/<token>` | Human-friendly share landing page |
| `GET` | `/qr/<token>.svg` | Server-rendered QR code |

**`POST /api/capacity`** — multipart form:

```
image_source = sample | upload
sample_img   = sample1.png          (when image_source=sample)
image        = <file>               (when image_source=upload)
secret_type  = text | file          (optional, improves the estimate)
secret_name  = document.pdf         (optional)
secret_size  = 12345                (optional, bytes)
```

Response:

```json
{
  "ok": true,
  "capacity": {
    "width": 1500, "height": 996, "pixels": 1494000,
    "capacity_bytes": 560213, "capacity_kb": 547.1, "capacity_mb": 0.53,
    "overhead_bytes": 214, "content_bytes": 12345,
    "payload_hint_bytes": 12559, "remaining_bytes": 547654,
    "utilization": 0.0224, "fits": true, "frame_bytes": 10
  }
}
```

**`POST /api/encode`** — multipart form:
`image_source`, `sample_img` or `image`, `secret_type`, `message` or
`secret_file`, `password`.

**`POST /api/decode`** — multipart form: `image`, `password`.

Error codes: `invalid_upload`, `weak_password`, `capacity_exceeded`,
`no_payload`, `unreadable_payload`, `payload_too_large`, `rate_limited`,
`request_too_large`, `not_found`, `forbidden`, `internal_error`.

---

## Security model

Full detail is on the `/security` page of the running app and in
[`SECURITY.md`](SECURITY.md). The short version:

- **AES-256-GCM**, authenticated; tag verified before any plaintext is released.
- **Argon2id** (3 iterations, 32 MiB, 1 lane), with **scrypt** fallback; the
  algorithm and its parameters travel inside each payload.
- **Random 16-byte salt and 12-byte nonce per payload** — one key, one use.
- **SHA-256 of the original bytes** stored inside the ciphertext and re-checked
  after decryption.
- Passwords are never logged, stored, put in a URL, or reflected in a response.
- Uploads are validated by **magic bytes plus a real decode**, not by filename
  or browser-supplied `Content-Type`; byte ceilings are enforced while reading.
- Downloads are served as attachments from **256-bit random tokens**, never from
  user-supplied filenames, with `no-store` caching and a sandboxing CSP.
- Strict CSP (`script-src 'self'`, no inline scripts, no CDN), `X-Frame-Options:
  DENY`, `nosniff`, `Referrer-Policy: no-referrer`, HSTS over HTTPS,
  same-origin enforcement for writes, per-IP rate limiting, and uniform error
  messages that never leak stack traces.

---

## Known limitations

These are stated plainly rather than hidden:

1. **Not robust to image processing.** Resizing, cropping, re-compressing as
   JPEG or screenshotting destroys the payload. The decoder reports this; it
   never returns broken data. Transfer the PNG as a *file*, not as a photo.
2. **Statistically detectable.** LSB embedding leaves a signature that a
   forensic analyst with many samples can find. StegApp conceals content from
   ordinary inspection, not from dedicated steganalysis.
3. **Password is the only boundary.** There is no recovery, no hint, no backdoor.
   A weak password is guessable offline; Argon2id just makes it expensive.
4. **Ephemeral downloads.** Share links point at server-side files that expire
   (and disappear on redeploy on ephemeral hosts). Save your PNG.
5. **Legacy 1.x images** still decode for compatibility, but that old format
   used salted-less key derivation and Fernet (AES-128-CBC). Re-encode anything
   important.
6. **Not an audited secure messenger.** Prefer Signal or similar when your
   threat model includes a well-resourced adversary.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "No StegApp payload found" | The image was resized, cropped, re-saved or is simply not a StegApp image. Use the original PNG. |
| "Wrong password, or this image's hidden data is damaged" | Case-sensitive password mismatch, or the file was altered. Retry with the exact password. |
| "This content needs N bytes but the cover image can hide only M" | Pick a larger cover, or shrink the file. The capacity meter shows this before you submit. |
| 413 "That upload is too large" | Raise `STEGAPP_MAX_REQUEST_BYTES`, or upload a smaller file. |
| 429 "Too many requests" | Rate limit. Wait a moment; adjust `STEGAPP_RATE_ENCODE` for your own deployment. |
| Argon2 missing on install | StegApp falls back to scrypt automatically and says so on `/api/config`. Install `argon2-cffi` to use Argon2id. |
| Render sleeps and the first encode fails | The front-end retries and shows "waking up". Reload if it still fails after ~60 s. |
| QR code is blank | `/qr` needs `segno` or `qrcode`; both are in `requirements.txt`. Check the install log. |

---

## License

Released for educational and practical use. No warranty is provided; evaluate
the threat model for your own deployment.
