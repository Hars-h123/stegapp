"""Steganography engine tests: frame integrity, capacity, and hostile images."""

from __future__ import annotations

import io

import numpy as np
import pytest
from PIL import Image

from stegapp import crypto, steg
from tests.conftest import make_image, noisy_image


def container(payload=b"payload-bytes", password="Passw0rd!x"):
    return crypto.encrypt(
        crypto.Secret(
            kind=crypto.KIND_TEXT, content=payload, filename="m.txt", mime="text/plain"
        ),
        password,
    )


class TestRoundTrip:
    def test_payload_recovers_exactly(self, noisy_cover):
        blob = container(payload=b"the quick brown fox")
        result = steg.encode(noisy_cover, blob)
        assert result.data.startswith(b"\x89PNG")
        assert steg.read_frame(result.data).payload == blob

    def test_output_is_a_valid_png(self, noisy_cover):
        result = steg.encode(noisy_cover, container())
        image = Image.open(io.BytesIO(result.data))
        assert image.format == "PNG"
        assert image.size == (320, 320)

    def test_rgba_alpha_is_preserved(self):
        cover = make_image(200, 200, mode="RGBA", colour=(10, 20, 30, 180))
        result = steg.encode(cover, container())
        decoded = steg.load_image(result.data)
        assert decoded.mode == "RGBA"
        assert decoded.getpixel((0, 0))[3] == 180
        assert decoded.getpixel((150, 90))[3] == 180

    def test_single_bit_change_in_rgb(self):
        """Embedding must only ever alter the least significant bit."""
        flat = make_image(120, 120, colour=(120, 130, 140))
        result = steg.encode(flat, container(payload=b"x" * 30))
        before = np.array(Image.open(io.BytesIO(flat)).convert("RGB"), dtype=np.int16)
        after = np.array(Image.open(io.BytesIO(result.data)).convert("RGB"), dtype=np.int16)
        delta = np.abs(before - after)
        assert delta.max() <= 1, "embedding changed more than the LSB"

    @pytest.mark.parametrize("mode", ["RGB", "RGBA", "L", "P"])
    def test_various_cover_modes(self, mode):
        cover = make_image(200, 200, mode=mode)
        blob = container(payload=b"mode test")
        result = steg.encode(cover, blob)
        assert steg.read_frame(result.data).payload == blob

    def test_jpeg_cover_is_accepted(self):
        cover = make_image(300, 300, fmt="JPEG", quality=92)
        blob = container()
        result = steg.encode(cover, blob)
        assert steg.read_frame(result.data).payload == blob


class TestCapacity:
    def test_exact_fit_succeeds(self):
        cover = noisy_image(120, 120)
        info = steg.inspect_image(cover)
        payload = b"\xa5" * info.capacity_bytes
        result = steg.encode(cover, payload)
        assert len(steg.read_frame(result.data).payload) == info.capacity_bytes

    def test_one_byte_over_is_rejected(self):
        cover = noisy_image(120, 120)
        info = steg.inspect_image(cover)
        with pytest.raises(steg.CapacityError):
            steg.encode(cover, b"\x00" * (info.capacity_bytes + 1))

    def test_capacity_matches_formula(self):
        info = steg.inspect_image(noisy_image(100, 200))
        expected = (100 * 200 * 3 - steg.FRAME_HEADER_LEN * 8) // 8
        assert info.capacity_bytes == expected

    def test_reported_capacity_is_truthful(self):
        """Never claim capacity that encode() then refuses."""
        cover = noisy_image(64, 64)
        info = steg.inspect_image(cover)
        steg.encode(cover, b"z" * info.capacity_bytes)  # must not raise

    def test_empty_payload_rejected(self):
        with pytest.raises(steg.StegError):
            steg.encode(noisy_image(80, 80), b"")

    def test_tiny_image_has_no_capacity(self):
        cover = make_image(4, 4)
        info = steg.inspect_image(cover)
        assert info.capacity_bytes == 0
        with pytest.raises(steg.CapacityError):
            steg.encode(cover, b"x")


class TestFailureModes:
    def test_image_without_payload(self):
        with pytest.raises(steg.NoPayloadError):
            steg.read_frame(noisy_image(100, 100))

    def test_flat_image_without_payload(self):
        with pytest.raises(steg.NoPayloadError):
            steg.read_frame(make_image(100, 100))

    def test_non_image_bytes(self):
        with pytest.raises(steg.CorruptImageError):
            steg.read_frame(b"<html>definitely not an image</html>")

    def test_empty_bytes(self):
        with pytest.raises(steg.CorruptImageError):
            steg.load_image(b"")

    def test_truncated_png(self, noisy_cover):
        result = steg.encode(noisy_cover, container())
        with pytest.raises(steg.CorruptImageError):
            steg.read_frame(result.data[:60])

    def test_tampered_payload_fails_authentication(self, noisy_cover):
        blob = container(payload=b"tamper me")
        result = steg.encode(noisy_cover, blob)

        image = steg.load_image(result.data)
        arr = np.array(image)
        flat = arr[:, :, :3].reshape(-1).copy()

        header = steg._pack_bits(flat[: steg.FRAME_HEADER_LEN * 8] & 1)
        seed = steg._seed_from_header(header)
        positions = steg._walk_indices(
            seed, steg.FRAME_HEADER_LEN * 8, len(blob) * 8, flat.size
        )
        flat[positions[len(positions) // 2]] ^= 1
        arr[:, :, :3] = flat.reshape(arr.shape[:2] + (3,))

        buffer = io.BytesIO()
        Image.fromarray(arr, "RGB").save(buffer, "PNG")

        frame = steg.read_frame(buffer.getvalue())
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt(frame.payload, "Passw0rd!x", 10_000_000)

    def test_resized_image_loses_payload(self, noisy_cover):
        result = steg.encode(noisy_cover, container())
        shrunk = steg.load_image(result.data).resize((160, 160), Image.LANCZOS)
        buffer = io.BytesIO()
        shrunk.save(buffer, "PNG")
        with pytest.raises(steg.NoPayloadError):
            steg.read_frame(buffer.getvalue())

    def test_jpeg_recompression_loses_payload(self, noisy_cover):
        result = steg.encode(noisy_cover, container())
        buffer = io.BytesIO()
        steg.load_image(result.data).save(buffer, "JPEG", quality=90)
        with pytest.raises(steg.NoPayloadError):
            steg.read_frame(buffer.getvalue())

    def test_header_length_lie_is_rejected(self, noisy_cover):
        """A frame that declares more data than the image holds must be refused."""
        import struct

        blob = container(payload=b"short")
        result = steg.encode(noisy_cover, blob)

        header = struct.pack(steg.FRAME_HEADER_FIELDS, steg.MAGIC, steg.VERSION, 0, 999_999)
        bits = np.unpackbits(np.frombuffer(header, dtype=np.uint8))

        image = steg.load_image(result.data)
        arr = np.array(image)
        flat = arr[:, :, :3].reshape(-1).copy()
        flat[: len(bits)] = (flat[: len(bits)] & 0xFE) | bits
        arr[:, :, :3] = flat.reshape(arr.shape[:2] + (3,))

        buffer = io.BytesIO()
        Image.fromarray(arr, "RGB").save(buffer, "PNG")
        with pytest.raises(steg.NoPayloadError):
            steg.read_frame(buffer.getvalue())

    def test_bad_frame_version_is_rejected(self, noisy_cover):
        import struct

        blob = container()
        result = steg.encode(noisy_cover, blob)
        header = struct.pack(steg.FRAME_HEADER_FIELDS, steg.MAGIC, 9, 0, len(blob))
        bits = np.unpackbits(np.frombuffer(header, dtype=np.uint8))

        image = steg.load_image(result.data)
        arr = np.array(image)
        flat = arr[:, :, :3].reshape(-1).copy()
        flat[: len(bits)] = (flat[: len(bits)] & 0xFE) | bits
        arr[:, :, :3] = flat.reshape(arr.shape[:2] + (3,))

        buffer = io.BytesIO()
        Image.fromarray(arr, "RGB").save(buffer, "PNG")
        with pytest.raises(steg.NoPayloadError):
            steg.read_frame(buffer.getvalue())


class TestScattering:
    def test_payload_is_not_contiguous(self, noisy_cover):
        """The payload must not sit in the first N channels (that would be trivial to find)."""
        blob = container(payload=b"scatter me please")
        result = steg.encode(noisy_cover, blob)

        image = steg.load_image(result.data)
        flat = np.array(image)[:, :, :3].reshape(-1)
        naive = steg._pack_bits(flat[80 : 80 + len(blob) * 8] & 1)
        assert naive != blob, "payload was written contiguously"

    def test_positions_are_unique_and_in_range(self):
        total = 5000
        positions = steg._walk_indices(1234, 80, 3000, total)
        assert positions.min() >= 80
        assert positions.max() < total
        assert len(np.unique(positions)) == len(positions)

    def test_different_lengths_use_different_walks(self):
        a = steg._walk_indices(steg._seed_from_header(b"AAAA"), 80, 100, 5000)
        b = steg._walk_indices(steg._seed_from_header(b"BBBB"), 80, 100, 5000)
        assert not np.array_equal(a, b)

    def test_walk_covers_whole_image(self):
        """Long payloads must reach pixels far from the origin."""
        cover = noisy_image(200, 200)
        info = steg.inspect_image(cover)
        blob = b"\x5a" * (info.capacity_bytes // 2)
        result = steg.encode(cover, blob)

        flat_before = np.array(Image.open(io.BytesIO(cover)).convert("RGB")).reshape(-1)
        flat_after = np.array(steg.load_image(result.data)).reshape(-1)
        changed = np.nonzero(flat_before != flat_after)[0]
        # The last changed channel should be in the far half of the image.
        assert changed.max() > flat_before.size * 0.4
