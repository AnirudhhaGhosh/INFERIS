import os
import struct
import zlib
from pathlib import Path
from typing import Any

from inferis.core.crypto import decrypt_payload, encrypt_payload

MAGIC = b"INFR"
VERSION = 1

FLAG_ENCRYPTED = 0x01
FLAG_SCATTERED = 0x02

# 26-byte Preamble layout (big-endian):
#   4s  : magic marker (b"INFR")
#   B   : format version (1)
#   B   : flags bitmask (encrypted / scattered)
#   16s : scatter_salt for CSPRNG bit positioning
#   I   : body_length in bytes (uint32)
PREAMBLE_FORMAT = ">4sBB16sI"
PREAMBLE_SIZE = struct.calcsize(PREAMBLE_FORMAT)  # 26 bytes


def bytes_to_bits(data: bytes) -> list[int]:
    """Convert raw bytes into a list of bits (MSB first per byte)."""
    bits: list[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def bits_to_bytes(bits: list[int]) -> bytes:
    """Convert a list of bits (length divisible by 8) back into raw bytes."""
    if len(bits) % 8 != 0:
        raise ValueError("Bit stream length must be a multiple of 8.")
    out = bytearray()
    for i in range(0, len(bits), 8):
        byte_val = 0
        for bit in bits[i : i + 8]:
            byte_val = (byte_val << 1) | (bit & 1)
        out.append(byte_val)
    return bytes(out)


def pack_payload(
    payload_bytes: bytes,
    filename: str,
    password: str | None = None,
    encrypt: bool = False,
    scattered: bool = True,
) -> tuple[bytes, bytes, bytes]:
    """
    Package a payload into a 26-byte Preamble + Body with filename and CRC32.
    Returns: (preamble_bytes, body_bytes, scatter_salt)
    """
    if encrypt and not password:
        raise ValueError("Encryption requires a password.")

    safe_name = Path(filename).name.encode("utf-8")
    if len(safe_name) > 65535:
        raise ValueError("Payload filename is too long.")

    crc = zlib.crc32(payload_bytes) & 0xFFFFFFFF

    # Inner body: [name_len (2B)][filename][payload_len (4B)][crc32 (4B)][payload]
    inner_body = (
        struct.pack(">H", len(safe_name))
        + safe_name
        + struct.pack(">II", len(payload_bytes), crc)
        + payload_bytes
    )

    flags = FLAG_SCATTERED if scattered else 0
    if encrypt:
        flags |= FLAG_ENCRYPTED
        body_bytes = encrypt_payload(inner_body, password)  # type: ignore[arg-type]
    else:
        body_bytes = inner_body

    scatter_salt = os.urandom(16)
    preamble = struct.pack(
        PREAMBLE_FORMAT,
        MAGIC,
        VERSION,
        flags,
        scatter_salt,
        len(body_bytes),
    )
    return preamble, body_bytes, scatter_salt


def parse_preamble(preamble_bytes: bytes) -> dict[str, Any]:
    """Validate and unpack the 26-byte INFERIS preamble."""
    if len(preamble_bytes) != PREAMBLE_SIZE:
        raise ValueError(
            f"Expected {PREAMBLE_SIZE}-byte preamble, got {len(preamble_bytes)}."
        )

    magic, version, flags, scatter_salt, body_length = struct.unpack(
        PREAMBLE_FORMAT, preamble_bytes
    )
    if magic != MAGIC:
        raise ValueError("No valid INFERIS payload marker found in this file.")
    if version != VERSION:
        raise ValueError(f"Unsupported INFERIS payload version: {version}.")

    return {
        "version": version,
        "flags": flags,
        "encrypted": bool(flags & FLAG_ENCRYPTED),
        "scattered": bool(flags & FLAG_SCATTERED),
        "scatter_salt": scatter_salt,
        "body_length": body_length,
    }


def unpack_body(
    body_bytes: bytes,
    encrypted: bool,
    password: str | None = None,
) -> tuple[str, bytes, int]:
    """
    Decrypt (if needed), parse metadata, and verify the CRC32 integrity checksum.
    Returns: (safe_filename, payload_bytes, crc32_value)
    """
    if encrypted:
        if not password:
            raise ValueError("Payload is encrypted. Provide --password to extract it.")
        inner_body = decrypt_payload(body_bytes, password)
    else:
        inner_body = body_bytes

    if len(inner_body) < 10:
        raise ValueError("Corrupted payload body or incorrect password.")

    (name_len,) = struct.unpack(">H", inner_body[:2])
    offset = 2 + name_len
    if len(inner_body) < offset + 8:
        raise ValueError("Corrupted payload header or incorrect password.")

    try:
        raw_name = inner_body[2:offset].decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Corrupted filename metadata or incorrect password.") from exc

    payload_len, expected_crc = struct.unpack(">II", inner_body[offset : offset + 8])
    payload_start = offset + 8
    payload_end = payload_start + payload_len

    if len(inner_body) < payload_end:
        raise ValueError("Truncated payload data or incorrect password.")

    payload_bytes = inner_body[payload_start:payload_end]
    actual_crc = zlib.crc32(payload_bytes) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        raise ValueError(
            "Integrity check failed (CRC32 mismatch). File may be corrupted or wrong password used."
        )

    # Path(raw_name).name strips directory paths to prevent path-traversal attacks
    safe_name = Path(raw_name).name or "extracted_payload.bin"
    return safe_name, payload_bytes, actual_crc