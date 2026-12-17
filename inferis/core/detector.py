from pathlib import Path
from typing import Any


# Known file header signatures (magic bytes)
MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"\xff\xd8\xff", "JPEG"),
    (b"BM", "BMP"),
    (b"%PDF-", "PDF"),
    (b"PK\x03\x04", "ZIP"),  # Also used by DOCX, XLSX, etc.
]

# Map file extensions to their expected format names
EXTENSION_MAP: dict[str, str] = {
    ".png": "PNG",
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".bmp": "BMP",
    ".wav": "WAV",
    ".pdf": "PDF",
    ".zip": "ZIP",
    ".docx": "DOCX",
    ".txt": "TXT",
}


def detect_format(file_path: Path) -> str:
    """Identify a file's true format using magic bytes instead of its extension."""
    data = file_path.read_bytes()
    if not data:
        return "EMPTY"

    # Special check for WAV: starts with 'RIFF' and has 'WAVE' at bytes 8..12
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "WAV"

    # Check standard magic byte prefixes
    for signature, fmt in MAGIC_SIGNATURES:
        if data.startswith(signature):
            # Distinguish DOCX from generic ZIP if it has a .docx extension
            if fmt == "ZIP" and file_path.suffix.lower() == ".docx":
                return "DOCX"
            return fmt

    # Fallback: check if the file is valid UTF-8 plain text
    try:
        data.decode("utf-8")
        return "TXT"
    except UnicodeDecodeError:
        return "UNKNOWN"


def check_appended_data(file_path: Path, detected_format: str) -> dict[str, Any]:
    """Check for suspicious trailing bytes after a file's official EOF marker."""
    data = file_path.read_bytes()
    total_size = len(data)

    if detected_format == "PNG":
        # PNG files end with the 12-byte IEND chunk (length + 'IEND' + 4-byte CRC)
        iend_index = data.rfind(b"IEND")
        if iend_index != -1:
            expected_end = iend_index + 8  # 4 bytes for 'IEND' + 4 bytes for CRC
            trailing = total_size - expected_end
            return {
                "has_appended_data": trailing > 0,
                "trailing_bytes": max(0, trailing),
                "eof_marker": "IEND",
            }

    elif detected_format == "JPEG":
        # JPEG files end with the 2-byte EOI marker: 0xFF 0xD9
        eoi_index = data.rfind(b"\xff\xd9")
        if eoi_index != -1:
            expected_end = eoi_index + 2
            trailing = total_size - expected_end
            return {
                "has_appended_data": trailing > 0,
                "trailing_bytes": max(0, trailing),
                "eof_marker": "FFD9",
            }

    elif detected_format == "PDF":
        # PDF files end with %%EOF (optionally followed by a newline)
        eof_index = data.rfind(b"%%EOF")
        if eof_index != -1:
            expected_end = eof_index + 5
            trailing_data = data[expected_end:].strip()
            return {
                "has_appended_data": len(trailing_data) > 0,
                "trailing_bytes": len(trailing_data),
                "eof_marker": "%%EOF",
            }

    return {
        "has_appended_data": False,
        "trailing_bytes": 0,
        "eof_marker": None,
    }


def inspect_file(file_path: Path) -> dict[str, Any]:
    """Run full core forensic detection on a file and return a structured report."""
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    detected_format = detect_format(path)
    ext = path.suffix.lower()
    expected_format = EXTENSION_MAP.get(ext, "UNKNOWN")
    extension_mismatch = (
        expected_format != "UNKNOWN"
        and detected_format != "UNKNOWN"
        and expected_format != detected_format
    )

    appended_info = check_appended_data(path, detected_format)

    return {
        "file_name": path.name,
        "file_size_bytes": path.stat().st_size,
        "extension": ext or "(none)",
        "detected_format": detected_format,
        "extension_mismatch": extension_mismatch,
        "appended_data": appended_info,
    }