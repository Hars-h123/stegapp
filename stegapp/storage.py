"""Short-lived artifact store for encoded images and recovered files.

Every artifact is addressed by 256 bits of randomness and is served through
``/download/<token>`` (or ``/s/<token>`` for the share landing page).  Nothing
user supplied ever becomes a filesystem path.

The store is intentionally filesystem-backed: it is dependency free, works
with multiple gunicorn workers (atomic ``os.replace``), and needs no paid
infrastructure.  On hosts with an ephemeral disk (Render) artifacts survive
for the lifetime of the container -- which is exactly the intent for a
transfer that is meant to be collected immediately -- and the TTL sweep makes
the "temporary" guarantee explicit.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Literal, Optional

TOKEN_BYTES = 32
TOKEN_LEN = TOKEN_BYTES * 2  # hex


class ArtifactNotFound(Exception):
    """The token is unknown, expired or already swept."""


@dataclass(frozen=True)
class Artifact:
    token: str
    kind: Literal["steg", "file"]
    filename: str
    mime: str
    size: int
    created_at: float
    expires_at: float

    @property
    def is_expired(self) -> bool:
        return time.time() >= self.expires_at


def _is_valid_token(token: str) -> bool:
    if not isinstance(token, str) or len(token) != TOKEN_LEN:
        return False
    return all(c in "0123456789abcdef" for c in token)


class ArtifactStore:
    """Token -> artifact metadata + blob, with TTL and a size cap."""

    def __init__(self, root: str | Path, ttl_seconds: int = 3600, max_items: int = 400):
        self.root = Path(root)
        self.ttl = int(ttl_seconds)
        self.max_items = int(max_items)
        self._lock = threading.RLock()
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / "blobs").mkdir(exist_ok=True)
        (self.root / "meta").mkdir(exist_ok=True)
        self._sweep()

    # -- paths -------------------------------------------------------------
    def _blob_path(self, token: str) -> Path:
        return self.root / "blobs" / token

    def _meta_path(self, token: str) -> Path:
        return self.root / "meta" / f"{token}.json"

    # -- write -------------------------------------------------------------
    def put(self, *, kind: str, filename: str, mime: str, data: bytes) -> Artifact:
        if kind not in ("steg", "file"):
            raise ValueError("invalid artifact kind")
        token = secrets.token_hex(TOKEN_BYTES)
        now = time.time()
        artifact = Artifact(
            token=token,
            kind=kind,  # type: ignore[arg-type]
            filename=filename,
            mime=mime,
            size=len(data),
            created_at=now,
            expires_at=now + self.ttl,
        )
        blob = self._blob_path(token)
        meta = self._meta_path(token)

        with self._lock:
            self._enforce_capacity()
            tmp = blob.with_suffix(".part")
            with open(tmp, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, blob)  # atomic

            tmpmeta = meta.with_suffix(".part")
            with open(tmpmeta, "w", encoding="utf-8") as fh:
                json.dump(asdict(artifact), fh)
            os.replace(tmpmeta, meta)
        return artifact

    # -- read --------------------------------------------------------------
    def get(self, token: str) -> Artifact:
        if not _is_valid_token(token):
            raise ArtifactNotFound("Invalid link.")
        meta_path = self._meta_path(token)
        try:
            with open(meta_path, "r", encoding="utf-8") as fh:
                record = json.load(fh)
            artifact = Artifact(**record)
        except (FileNotFoundError, json.JSONDecodeError, TypeError):
            raise ArtifactNotFound("This link is invalid or has expired.") from None

        if artifact.is_expired:
            self.delete(token)
            raise ArtifactNotFound("This link has expired.")
        if not self._blob_path(token).is_file():
            raise ArtifactNotFound("This link has expired.")
        return artifact

    def read_bytes(self, token: str) -> bytes:
        artifact = self.get(token)
        try:
            return self._blob_path(token).read_bytes()
        except FileNotFoundError:
            raise ArtifactNotFound("This link has expired.") from None

    # -- delete / housekeeping --------------------------------------------
    def delete(self, token: str) -> None:
        if not _is_valid_token(token):
            return
        with self._lock:
            for path in (self._blob_path(token), self._meta_path(token)):
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass

    def _entries(self) -> list:
        out = []
        for meta in (self.root / "meta").glob("*.json"):
            token = meta.stem
            try:
                with open(meta, "r", encoding="utf-8") as fh:
                    record = json.load(fh)
                out.append((record.get("created_at", 0), token))
            except (OSError, json.JSONDecodeError):
                out.append((0, token))
        out.sort()
        return out

    def _enforce_capacity(self) -> None:
        entries = self._entries()
        while entries and len(entries) >= self.max_items:
            _created, token = entries.pop(0)
            self._remove_files(token)

    def sweep(self) -> int:
        return self._sweep()

    def _sweep(self) -> int:
        removed = 0
        now = time.time()
        for meta in (self.root / "meta").glob("*.json"):
            try:
                with open(meta, "r", encoding="utf-8") as fh:
                    record = json.load(fh)
                expired = float(record.get("expires_at", 0)) <= now
            except (OSError, json.JSONDecodeError, TypeError, ValueError):
                expired = True
            if expired:
                self._remove_files(meta.stem)
                removed += 1
        for part in self.root.rglob("*.part"):
            try:
                part.unlink()
            except OSError:
                pass
        return removed

    def _remove_files(self, token: str) -> None:
        for path in (self._blob_path(token), self._meta_path(token)):
            try:
                path.unlink()
            except FileNotFoundError:
                pass

    @property
    def count(self) -> int:
        return len(list((self.root / "meta").glob("*.json")))
