"""Storage tests: token entropy, isolation, expiry, and eviction."""

from __future__ import annotations

import time

import pytest

from stegapp.storage import ArtifactNotFound, ArtifactStore


@pytest.fixture()
def store(tmp_path):
    return ArtifactStore(root=tmp_path / "store", ttl_seconds=60, max_items=5)


class TestTokens:
    def test_token_is_256_bits_of_hex(self, store):
        artifact = store.put(kind="file", filename="a.txt", mime="text/plain", data=b"x")
        assert len(artifact.token) == 64
        int(artifact.token, 16)  # valid hex

    def test_tokens_are_unique(self, store):
        tokens = {
            store.put(kind="file", filename="a.txt", mime="text/plain", data=b"x").token
            for _ in range(50)
        }
        assert len(tokens) == 50

    def test_invalid_tokens_are_rejected(self, store):
        for bad in ["", "short", "z" * 64, "../../etc/passwd", "A" * 64]:
            with pytest.raises(ArtifactNotFound):
                store.get(bad)


class TestIsolation:
    def test_each_artifact_reads_back_its_own_bytes(self, store):
        first = store.put(kind="file", filename="a.bin", mime="application/octet-stream",
                          data=b"first-payload")
        second = store.put(kind="file", filename="b.bin", mime="application/octet-stream",
                           data=b"second-payload")
        assert store.read_bytes(first.token) == b"first-payload"
        assert store.read_bytes(second.token) == b"second-payload"

    def test_no_user_filename_reaches_disk(self, store):
        artifact = store.put(
            kind="file", filename="../../evil.sh", mime="text/plain", data=b"x"
        )
        # The on-disk name is the token, never the supplied name.
        files = [p.name for p in (store.root / "blobs").iterdir()]
        assert files == [artifact.token]

    def test_metadata_roundtrip(self, store):
        artifact = store.put(kind="steg", filename="image.png", mime="image/png", data=b"\x89PNG")
        loaded = store.get(artifact.token)
        assert loaded.kind == "steg"
        assert loaded.filename == "image.png"
        assert loaded.mime == "image/png"
        assert loaded.size == 4

    def test_delete_removes_both_files(self, store):
        artifact = store.put(kind="file", filename="a.txt", mime="text/plain", data=b"x")
        store.delete(artifact.token)
        assert not (store.root / "blobs" / artifact.token).exists()
        assert not (store.root / "meta" / f"{artifact.token}.json").exists()
        with pytest.raises(ArtifactNotFound):
            store.get(artifact.token)


class TestExpiry:
    def test_expired_artifact_is_unreadable(self, tmp_path):
        store = ArtifactStore(root=tmp_path / "s", ttl_seconds=0, max_items=10)
        artifact = store.put(kind="file", filename="a.txt", mime="text/plain", data=b"x")
        time.sleep(0.02)
        with pytest.raises(ArtifactNotFound):
            store.get(artifact.token)

    def test_sweep_removes_expired_entries(self, tmp_path):
        store = ArtifactStore(root=tmp_path / "s", ttl_seconds=0, max_items=10)
        store.put(kind="file", filename="a.txt", mime="text/plain", data=b"x")
        time.sleep(0.02)
        removed = store.sweep()
        assert removed >= 1
        assert store.count == 0

    def test_live_entries_survive_sweep(self, tmp_path):
        store = ArtifactStore(root=tmp_path / "s", ttl_seconds=600, max_items=10)
        artifact = store.put(kind="file", filename="a.txt", mime="text/plain", data=b"x")
        store.sweep()
        assert store.get(artifact.token).filename == "a.txt"


class TestCapacityEviction:
    def test_oldest_entries_are_evicted(self, tmp_path):
        store = ArtifactStore(root=tmp_path / "s", ttl_seconds=600, max_items=3)
        tokens = []
        for index in range(6):
            tokens.append(
                store.put(
                    kind="file", filename=f"{index}.txt", mime="text/plain",
                    data=str(index).encode(),
                ).token
            )
            time.sleep(0.005)
        assert store.count <= 3
        # The newest entry must still be readable.
        assert store.get(tokens[-1]).filename == "5.txt"

    def test_bad_kind_rejected(self, store):
        with pytest.raises(ValueError):
            store.put(kind="script", filename="a", mime="text/plain", data=b"x")
