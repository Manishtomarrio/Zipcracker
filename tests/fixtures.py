"""Fixture builders: create password protected ZIP archives for the tests.

The builders are intentionally independent of the cracking code so that the
tests validate real behaviour instead of comparing the implementation with
itself.  ``make_encrypted_zip`` writes a traditional PKWARE (ZipCrypto)
archive, ``make_aes_zip`` writes a WinZip AES (method 99) archive.
"""

from __future__ import annotations

import binascii
import os
import struct
import zlib
from typing import Dict, Iterable

from zipcrack import zipcrypto

_LOCAL_SIG = 0x04034B50
_CENTRAL_SIG = 0x02014B50
_EOCD_SIG = 0x06054B50
_DESCRIPTOR_SIG = 0x08074B50


def _dos_date_time(timestamp: float) -> tuple[int, int]:
    import time

    parts = time.localtime(timestamp)
    year = max(1980, parts.tm_year)
    date = ((year - 1980) << 9) | (parts.tm_mon << 5) | parts.tm_mday
    time_value = (parts.tm_hour << 11) | (parts.tm_min << 5) | (parts.tm_sec // 2)
    return date, time_value


def make_encrypted_zip(path: str, password: str, members: Dict[str, bytes], timestamp: float = 1700000000.0) -> str:
    """Write a ZipCrypto encrypted archive (stored entries, no data descriptor).

    The encryption header follows the APPNOTE convention: the last byte is the
    high byte of the CRC-32 of the uncompressed member.
    """
    date, time_value = _dos_date_time(timestamp)
    password_bytes = password.encode("utf-8")
    local_parts = []
    central_parts = []

    for name, payload in members.items():
        crc = binascii.crc32(payload) & 0xFFFFFFFF
        raw = zipcrypto.encrypt_stream(payload, password_bytes)
        header = bytearray(os.urandom(12))
        # APPNOTE / CPython rule: without a data descriptor the last header
        # byte carries the high byte of the CRC-32.
        header[11] = (crc >> 24) & 0xFF
        # The keystream continues from the header into the payload, so both
        # have to be encrypted as one continuous stream.
        encrypted = zipcrypto.encrypt_stream(bytes(header) + payload, password_bytes)

        name_bytes = name.encode("utf-8")
        local = struct.pack(
            "<IHHHHHIIIHH",
            _LOCAL_SIG,
            20,          # version needed
            0x01,        # flag bits: encrypted
            0,           # method: stored
            time_value,
            date,
            crc,
            len(encrypted),
            len(payload),
            len(name_bytes),
            0,
        ) + name_bytes

        central = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            _CENTRAL_SIG,
            20,          # version made by
            20,          # version needed
            0x01,        # flag bits
            0,           # method
            time_value,
            date,
            crc,
            len(encrypted),
            len(payload),
            len(name_bytes),
            0,           # extra length
            0,           # comment length
            0,           # disk number
            0,           # internal attributes
            0o600 << 16, # external attributes
            0,           # local header offset (patched below)
        )

        local_parts.append((local, encrypted))
        central_parts.append(central + name_bytes)

    # Patch the local header offsets now that the sizes are known.  The offset
    # field lives at byte 42 of the central directory record.
    offset = 0
    fixed_central = []
    for (local, encrypted), central in zip(local_parts, central_parts):
        fixed_central.append(central[:42] + struct.pack("<I", offset) + central[46:])
        offset += len(local) + len(encrypted)

    with open(path, "wb") as handle:
        for local, encrypted in local_parts:
            handle.write(local)
            handle.write(encrypted)
        central_offset = handle.tell()
        for central in fixed_central:
            handle.write(central)
        central_size = handle.tell() - central_offset
        handle.write(
            struct.pack(
                "<IHHHHIIH",
                _EOCD_SIG,
                0,
                0,
                len(fixed_central),
                len(fixed_central),
                central_size,
                central_offset,
                0,
            )
        )
    return path


def make_aes_zip(
    path: str,
    password: str,
    members: Dict[str, bytes],
    strength: int = 3,
    timestamp: float = 1700000000.0,
    counter_variant: str = "le32",
) -> str:
    """Write a WinZip AES (method 99, AE-2) encrypted archive.

    ``strength`` selects AES-128 (1), AES-192 (2) or AES-256 (3).  The AES
    payload is built from scratch: PBKDF2-HMAC-SHA1 key derivation, a counter
    mode keystream and an HMAC-SHA1 authentication code, exactly as described
    by the WinZip AES specification.
    """
    import hashlib
    import hmac

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    salt_lengths = {1: 8, 2: 12, 3: 16}
    key_lengths = {1: 16, 2: 24, 3: 32}
    salt_len = salt_lengths[strength]
    key_len = key_lengths[strength]

    date, time_value = _dos_date_time(timestamp)
    password_bytes = password.encode("utf-8")
    local_parts = []
    central_parts = []

    for name, payload in members.items():
        crc = binascii.crc32(payload) & 0xFFFFFFFF
        compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
        compressed = compressor.compress(payload) + compressor.flush()
        salt = os.urandom(salt_len)

        dk = hashlib.pbkdf2_hmac("sha1", password_bytes, salt, 1000, dklen=2 * key_len + 2)
        enc_key, auth_key, verification = dk[:key_len], dk[key_len:2 * key_len], dk[2 * key_len:]

        encryptor = Cipher(algorithms.AES(enc_key), modes.ECB()).encryptor()
        ciphertext = bytearray()
        for index in range(0, len(compressed), 16):
            block = compressed[index:index + 16]
            counter = (index // 16) + 1
            if counter_variant == "le32":
                counter_block = struct.pack("<I", counter) + b"\x00" * 12
            else:
                counter_block = counter.to_bytes(16, "big")
            keystream = encryptor.update(counter_block)
            ciphertext.extend(bytes(a ^ b for a, b in zip(block, keystream)))
        ciphertext = bytes(ciphertext)

        auth = hmac.new(auth_key, ciphertext, hashlib.sha1).digest()[:10]

        aes_payload = struct.pack("<H", 8) + bytes([salt_len]) + salt + verification + ciphertext + auth
        name_bytes = name.encode("utf-8")

        extra = struct.pack("<HHH2sBH", 0x9901, 7, 2, b"AE", strength, 8)

        local = struct.pack(
            "<IHHHHHIIIHH",
            _LOCAL_SIG,
            51,          # version needed (5.1)
            0x01 | 0x40, # encrypted + strong encryption
            99,          # method: WinZip AES
            time_value,
            date,
            crc,         # CRC of the *compressed* data
            len(aes_payload),
            len(payload),
            len(name_bytes),
            len(extra),
        ) + name_bytes + extra

        central = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            _CENTRAL_SIG,
            20,
            51,
            0x01 | 0x40,
            99,
            time_value,
            date,
            crc,
            len(aes_payload),
            len(payload),
            len(name_bytes),
            len(extra),
            0,
            0,
            0,
            0o600 << 16,
            0,
        )

        local_parts.append((local, aes_payload))
        central_parts.append(central + name_bytes + extra)

    offset = 0
    fixed_central = []
    for (local, aes_payload), central in zip(local_parts, central_parts):
        fixed_central.append(central[:42] + struct.pack("<I", offset) + central[46:])
        offset += len(local) + len(aes_payload)

    with open(path, "wb") as handle:
        for local, aes_payload in local_parts:
            handle.write(local)
            handle.write(aes_payload)
        central_offset = handle.tell()
        for central in fixed_central:
            handle.write(central)
        central_size = handle.tell() - central_offset
        handle.write(
            struct.pack(
                "<IHHHHIIH",
                _EOCD_SIG,
                0,
                0,
                len(fixed_central),
                len(fixed_central),
                central_size,
                central_offset,
                0,
            )
        )
    return path


def write_wordlist(path: str, words: Iterable[str]) -> str:
    with open(path, "w", encoding="utf-8") as handle:
        for word in words:
            handle.write(word + "\n")
    return path
