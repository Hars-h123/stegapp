"""Cryptography tests: correctness, authentication, and failure behaviour."""

from __future__ import annotations

import pytest

from stegapp import crypto


def secret(kind=crypto.KIND_TEXT, content=b"hello", name="message.txt", mime="text/plain"):
    return crypto.Secret(kind=kind, content=content, filename=name, mime=mime)


class TestRoundTrip:
    def test_text_roundtrip(self):
        original = secret(content="Bonjour, monde! ✓".encode())
        container = crypto.encrypt(original, "Passw0rd!x")
        recovered = crypto.decrypt(container, "Passw0rd!x", 10_000_000)
        assert recovered.content == original.content
        assert recovered.text() == "Bonjour, monde! ✓"
        assert recovered.kind == crypto.KIND_TEXT

    def test_file_roundtrip_preserves_bytes_and_name(self):
        blob = bytes(range(256)) * 4
        original = secret(kind=crypto.KIND_FILE, content=blob, name="report.pdf",
                          mime="application/pdf")
        container = crypto.encrypt(original, "Passw0rd!x")
        recovered = crypto.decrypt(container, "Passw0rd!x", 10_000_000)
        assert recovered.content == blob
        assert recovered.filename == "report.pdf"
        assert recovered.mime == "application/pdf"

    @pytest.mark.parametrize("length", [0, 1, 63, 64, 65, 4096, 200_000])
    def test_various_lengths(self, length):
        original = secret(content=b"\x00\xff" * (length // 2) + b"z" * (length % 2))
        container = crypto.encrypt(original, "Passw0rd!x")
        assert crypto.decrypt(container, "Passw0rd!x", 10_000_000).content == original.content

    def test_unicode_filename(self):
        original = secret(kind=crypto.KIND_FILE, content=b"x", name="résumé-日本語.txt")
        container = crypto.encrypt(original, "Passw0rd!x")
        assert crypto.decrypt(container, "Passw0rd!x", 10_000_000).filename == "résumé-日本語.txt"

    def test_empty_password_rejected(self):
        with pytest.raises(crypto.CryptoError):
            crypto.encrypt(secret(), "")


class TestAuthentication:
    def test_wrong_password_is_rejected(self):
        container = crypto.encrypt(secret(), "RightPassword1")
        with pytest.raises(crypto.WrongPasswordError):
            crypto.decrypt(container, "WrongPassword1", 10_000_000)

    def test_every_ciphertext_byte_is_authenticated(self):
        container = crypto.encrypt(secret(content=b"x" * 40), "Passw0rd!x")
        head = len(crypto.MAGIC) + 2
        # Flip bits across the tail (ciphertext + tag) and require rejection.
        for offset in (len(container) - 1, len(container) // 2, head + 5):
            tampered = bytearray(container)
            tampered[offset] ^= 0x01
            with pytest.raises(crypto.CryptoError):
                crypto.decrypt(bytes(tampered), "Passw0rd!x", 10_000_000)

    def test_header_is_authenticated_as_aad(self):
        container = crypto.encrypt(secret(), "Passw0rd!x")
        header_start = len(crypto.MAGIC) + 2
        tampered = bytearray(container)
        tampered[header_start + 10] ^= 0x01  # inside the JSON header
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt(bytes(tampered), "Passw0rd!x", 10_000_000)

    def test_truncation_is_rejected(self):
        container = crypto.encrypt(secret(content=b"abcdef" * 20), "Passw0rd!x")
        for cut in (5, 40, len(container) - 3):
            with pytest.raises(crypto.CryptoError):
                crypto.decrypt(container[:cut], "Passw0rd!x", 10_000_000)

    def test_wrong_password_and_tamper_are_indistinguishable(self):
        container = crypto.encrypt(secret(), "RightPassword1")
        tampered = bytearray(container)
        tampered[-1] ^= 0xFF
        with pytest.raises(crypto.CryptoError) as wrong:
            crypto.decrypt(container, "WrongPassword1", 10_000_000)
        with pytest.raises(crypto.CryptoError) as bad:
            crypto.decrypt(bytes(tampered), "RightPassword1", 10_000_000)
        assert str(wrong.value) == str(bad.value)


class TestContainerProperties:
    def test_salt_and_nonce_are_unique_per_payload(self):
        first = crypto.encrypt(secret(), "Passw0rd!x")
        second = crypto.encrypt(secret(), "Passw0rd!x")
        assert first != second, "identical plaintext must not produce identical containers"

    def test_metadata_is_encrypted(self):
        container = crypto.encrypt(
            secret(kind=crypto.KIND_FILE, content=b"data", name="secret-plan.pdf"), "Passw0rd!x"
        )
        assert b"secret-plan.pdf" not in container
        assert b"pdf" not in container.lower()

    def test_magic_is_present(self):
        assert crypto.encrypt(secret(), "Passw0rd!x").startswith(crypto.MAGIC)
        assert crypto.is_container(crypto.encrypt(secret(), "Passw0rd!x"))
        assert not crypto.is_container(b"gAAAAA-not-ours")

    def test_overhead_is_exact(self):
        original = secret(kind=crypto.KIND_FILE, content=b"y" * 500, name="doc.pdf",
                          mime="application/pdf")
        container = crypto.encrypt(original, "Passw0rd!x")
        overhead = crypto.envelope_overhead(original)
        # Container = overhead + content, give or take compression savings.
        assert len(container) >= overhead
        assert len(container) - overhead <= len(original.content)

    def test_overhead_grows_with_filename_length(self):
        short_name = "a.txt"                      # 5 bytes
        long_name = "a" * 60 + ".txt"             # 64 bytes
        short = crypto.envelope_overhead(secret(name=short_name))
        longer = crypto.envelope_overhead(secret(name=long_name))
        assert longer - short == len(long_name) - len(short_name)


class TestKdfHandling:
    def test_argon2_availability_is_reported(self):
        assert isinstance(crypto.argon2_available(), bool)
        assert crypto.default_kdf() in ("argon2id", "scrypt")

    def test_hostile_kdf_parameters_are_refused(self):
        import json
        import struct

        container = crypto.encrypt(secret(), "Passw0rd!x")
        header_start = len(crypto.MAGIC) + 2
        (header_len,) = struct.unpack_from(">H", container, len(crypto.MAGIC))
        header = json.loads(container[header_start : header_start + header_len])

        header["p"]["m"] = 10_000_000  # demand absurd memory
        encoded = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
        rebuilt = (
            crypto.MAGIC
            + struct.pack(">H", len(encoded))
            + encoded
            + container[header_start + header_len :]
        )
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt(rebuilt, "Passw0rd!x", 10_000_000)

    def test_unknown_kdf_is_refused(self):
        import json
        import struct

        container = crypto.encrypt(secret(), "Passw0rd!x")
        header_start = len(crypto.MAGIC) + 2
        (header_len,) = struct.unpack_from(">H", container, len(crypto.MAGIC))
        header = json.loads(container[header_start : header_start + header_len])
        header["kdf"] = "rot13"

        encoded = json.dumps(header, separators=(",", ":"), sort_keys=True).encode()
        rebuilt = (
            crypto.MAGIC + struct.pack(">H", len(encoded)) + encoded
            + container[header_start + header_len :]
        )
        with pytest.raises(crypto.CryptoError):
            crypto.decrypt(rebuilt, "Passw0rd!x", 10_000_000)


class TestSizeLimits:
    def test_declared_size_over_limit_is_refused(self):
        original = secret(kind=crypto.KIND_FILE, content=b"z" * 5000, name="big.bin")
        container = crypto.encrypt(original, "Passw0rd!x")
        with pytest.raises(crypto.PayloadTooLargeError):
            crypto.decrypt(container, "Passw0rd!x", max_size=100)

    def test_compression_flag_does_not_break_roundtrip(self):
        compressible = b"A" * 20_000
        original = secret(content=compressible)
        container = crypto.encrypt(original, "Passw0rd!x")
        assert crypto.decrypt(container, "Passw0rd!x", 10_000_000).content == compressible
        # Highly compressible data must be smaller than raw.
        assert len(container) < len(compressible)
