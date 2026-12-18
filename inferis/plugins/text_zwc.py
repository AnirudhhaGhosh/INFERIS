from pathlib import Path  # Handles file paths cleanly across Windows and Linux
from typing import Any  # Lets us type-hint dictionaries that hold mixed value types

from inferis.core.crypto import generate_scattered_indices  # Our CSPRNG shuffler for scrambling bit order
from inferis.core.framing import (  # Our shared envelope/framing helpers from core/framing.py
    PREAMBLE_SIZE,  # Fixed 26-byte size of the INFERIS header preamble
    bits_to_bytes,  # Converts a list of 0/1 bits back into raw bytes
    bytes_to_bits,  # Converts raw bytes into a list of 0/1 bits
    pack_payload,  # Wraps payload + filename + CRC32 + optional AES-GCM encryption
    parse_preamble,  # Reads and validates the 26-byte INFERIS preamble
    unpack_body,  # Decrypts (if needed), verifies CRC32, and extracts filename + bytes
)
from inferis.core.plugin_base import BasePlugin  # Mandatory blueprint every plugin must inherit from

ZWC_ZERO = "\u200b"  # Unicode Zero-Width Space (invisible), represents binary bit 0
ZWC_ONE = "\u200c"  # Unicode Zero-Width Non-Joiner (invisible), represents binary bit 1

TRACKED_ZWC: dict[str, str] = {  # Map of common invisible Unicode chars for forensic reporting
    "\u200b": "U+200B Zero-Width Space (ZWSP)",  # Standard invisible space character
    "\u200c": "U+200C Zero-Width Non-Joiner (ZWNJ)",  # Invisible character preventing ligatures
    "\u200d": "U+200D Zero-Width Joiner (ZWJ)",  # Invisible character joining emojis/letters
    "\ufeff": "U+FEFF Byte Order Mark (BOM)",  # Invisible marker sometimes hidden in text
    "\u2060": "U+2060 Word Joiner (WJ)",  # Invisible marker preventing line breaks
    "\u200e": "U+200E Left-to-Right Mark (LRM)",  # Invisible text-direction control mark
    "\u200f": "U+200F Right-to-Left Mark (RLM)",  # Invisible text-direction control mark
}

CYRILLIC_HOMOGLYPHS: dict[str, str] = {  # Lookalike Cyrillic letters that mimic English Latin letters
    "\u0430": "a",  # Cyrillic small 'а' looks identical to Latin 'a'
    "\u0435": "e",  # Cyrillic small 'е' looks identical to Latin 'e'
    "\u043e": "o",  # Cyrillic small 'о' looks identical to Latin 'o'
    "\u0440": "p",  # Cyrillic small 'р' looks identical to Latin 'p'
    "\u0441": "c",  # Cyrillic small 'с' looks identical to Latin 'c'
    "\u0445": "x",  # Cyrillic small 'х' looks identical to Latin 'x'
    "\u0456": "i",  # Cyrillic small 'і' looks identical to Latin 'i'
    "\u0410": "A",  # Cyrillic capital 'А' looks identical to Latin 'A'
    "\u0412": "B",  # Cyrillic capital 'В' looks identical to Latin 'B'
    "\u0415": "E",  # Cyrillic capital 'Е' looks identical to Latin 'E'
    "\u041a": "K",  # Cyrillic capital 'К' looks identical to Latin 'K'
    "\u041c": "M",  # Cyrillic capital 'М' looks identical to Latin 'M'
    "\u041d": "H",  # Cyrillic capital 'Н' looks identical to Latin 'H'
    "\u041e": "O",  # Cyrillic capital 'О' looks identical to Latin 'O'
    "\u0420": "P",  # Cyrillic capital 'Р' looks identical to Latin 'P'
    "\u0421": "C",  # Cyrillic capital 'С' looks identical to Latin 'C'
    "\u0422": "T",  # Cyrillic capital 'Т' looks identical to Latin 'T'
    "\u0425": "X",  # Cyrillic capital 'Х' looks identical to Latin 'X'
}


class TextZWCPlugin(BasePlugin):  # Define our Text plugin by inheriting from BasePlugin
    """Forensic analyzer and zero-width character steganography plugin for plain text."""  # Plugin summary

    name = "Text Zero-Width & Forensics (TXT)"  # Human-readable name shown by 'inferis plugins'
    supported_formats = ("TXT",)  # Tells PluginRegistry to route TXT files here (comma makes it a tuple)
    supports_embedding = True  # Tells CLI that embed() and extract() are supported for TXT

    def _read_utf8(self, file_path: Path) -> str:  # Helper to read text safely as UTF-8
        """Read a file as UTF-8 text or raise a clean error if decoding fails."""  # Helper docstring
        try:  # Attempt UTF-8 decoding
            return file_path.read_text(encoding="utf-8")  # Load full file contents as a Python string
        except UnicodeDecodeError as exc:  # Catch binary or non-UTF-8 files cleanly
            raise ValueError(f"File '{file_path.name}' is not valid UTF-8 text.") from exc  # Return clear message

    def _extract_zwc_bits(self, text: str) -> list[int]:  # Helper to recover hidden 0/1 bits from text
        """Pull every ZWC_ZERO and ZWC_ONE character out in exact reading order."""  # Helper docstring
        bits: list[int] = []  # Empty list that will hold recovered 0 and 1 integers
        for ch in text:  # Walk through every single character in the string
            if ch == ZWC_ZERO:  # Check if character is our bit-0 marker (\u200b)
                bits.append(0)  # Record binary bit 0
            elif ch == ZWC_ONE:  # Check if character is our bit-1 marker (\u200c)
                bits.append(1)  # Record binary bit 1
        return bits  # Return the ordered list of extracted bits

    def analyze(self, file_path: Path) -> dict[str, Any]:  # Mandatory forensic inspection method
        """Inspect text for invisible chars, homoglyphs, trailing whitespace, and INFERIS markers."""  # Docstring
        text = self._read_utf8(file_path)  # Read the entire text file safely as UTF-8

        zwc_counts: dict[str, int] = {}  # Stores count of each invisible character type found
        for ch, label in TRACKED_ZWC.items():  # Check every invisible char in our tracking map
            count = text.count(ch)  # Count how many times this invisible char appears
            if count > 0:  # Only include characters that actually exist in the file
                zwc_counts[label] = count  # Record label and count in the report dictionary

        homoglyph_counts: dict[str, int] = {}  # Stores count of each Cyrillic lookalike found
        for ch, latin_twin in CYRILLIC_HOMOGLYPHS.items():  # Check every lookalike Cyrillic letter
            count = text.count(ch)  # Count how many times this lookalike appears
            if count > 0:  # Only include lookalikes actually spotted in the text
                label = f"U+{ord(ch):04X} (looks like '{latin_twin}')"  # Format Unicode code point + Latin twin
                homoglyph_counts[label] = count  # Save count under that readable label

        trailing_ws_lines = 0  # Counts how many lines end with extra spaces or tabs
        trailing_ws_chars = 0  # Counts total trailing spaces and tabs across all lines
        for line in text.splitlines():  # Loop through each line (newline endings already removed)
            trimmed = line.rstrip(" \t")  # Remove spaces and tabs strictly from the right end
            extra = len(line) - len(trimmed)  # Measure how many trailing spaces/tabs were removed
            if extra > 0:  # Check if this line actually had trailing whitespace
                trailing_ws_lines += 1  # Increment suspicious line counter
                trailing_ws_chars += extra  # Add this line's extra whitespace count to the total

        total_zwc = sum(zwc_counts.values())  # Sum all detected invisible characters
        zwc_bits = self._extract_zwc_bits(text)  # Extract bits made specifically from ZWC_ZERO/ZWC_ONE
        preamble_bit_count = PREAMBLE_SIZE * 8  # 26 bytes * 8 bits = 208 bits needed for preamble

        inferis_detected = False  # Assume no INFERIS payload is hidden until verified
        inferis_encrypted: bool | None = None  # Will hold True/False if a valid preamble is found

        if len(zwc_bits) >= preamble_bit_count:  # Make sure enough ZWC bits exist for a preamble
            first_bytes = bits_to_bytes(zwc_bits[:preamble_bit_count])  # Convert first 208 bits to 26 bytes
            try:  # Try parsing those bytes as an INFERIS preamble
                meta = parse_preamble(first_bytes)  # Validate b"INFR" magic marker and version
                inferis_detected = True  # Marker matched—INFERIS payload detected!
                inferis_encrypted = meta["encrypted"]  # Record whether body is AES-256-GCM encrypted
            except ValueError:  # Normal text or non-INFERIS ZWCs will fail here
                inferis_detected = False  # Confirm no valid INFERIS marker was found

        return {  # Return full forensic report dictionary to cli.py
            "line_count": len(text.splitlines()),  # Total number of lines in the file
            "character_count": len(text),  # Total characters including invisible ones
            "visible_character_count": len(text) - total_zwc,  # Characters remaining without tracked ZWCs
            "total_zero_width_count": total_zwc,  # Total invisible Unicode characters spotted
            "zero_width_characters": zwc_counts if zwc_counts else "None found",  # Breakdown by invisible char
            "encoded_zwc_bits_found": len(zwc_bits),  # Count of bit-encoding chars (\u200b / \u200c)
            "total_homoglyph_count": sum(homoglyph_counts.values()),  # Total lookalike Cyrillic letters
            "homoglyphs_found": homoglyph_counts if homoglyph_counts else "None found",  # Homoglyph breakdown
            "trailing_whitespace_lines": trailing_ws_lines,  # Lines with extra trailing spaces/tabs
            "total_trailing_whitespace_chars": trailing_ws_chars,  # Total trailing spaces/tabs count
            "inferis_signature_detected": inferis_detected,  # True if valid b"INFR" preamble found
            "inferis_payload_encrypted": inferis_encrypted,  # True/False/None depending on detection
        }

    def embed(  # Method to hide a secret file inside a plain UTF-8 text carrier
        self,  # Reference to this plugin instance
        carrier_path: Path,  # Path to the clean cover text file
        payload_path: Path,  # Path to the secret file we want to hide
        output_path: Path,  # Path where the new stego text file will be saved
        password: str | None = None,  # Optional password for bit scattering and encryption
        encrypt: bool = False,  # Whether to lock the payload with AES-256-GCM
    ) -> dict[str, Any]:  # Returns a summary dictionary of the embedding operation
        """Embed a payload inside text using zero-width characters and CSPRNG bit permutation."""  # Docstring
        carrier_text = self._read_utf8(carrier_path)  # Read the original cover text as UTF-8
        clean_text = "".join(  # Strip any old bit-encoding ZWCs so they cannot corrupt our new payload
            ch for ch in carrier_text if ch not in (ZWC_ZERO, ZWC_ONE)  # Keep every non-bit character
        )
        if not clean_text:  # Guard against empty cover text files
            raise ValueError("Carrier text file is empty (no visible characters).")  # Stop cleanly

        payload_bytes = payload_path.read_bytes()  # Read the secret file as raw bytes
        preamble, body, scatter_salt = pack_payload(  # Wrap payload in 26-byte preamble + CRC32 + optional AES-GCM
            payload_bytes=payload_bytes,  # Raw bytes of secret file
            filename=payload_path.name,  # Original filename so extractor can restore it
            password=password,  # Password used if encrypt=True
            encrypt=encrypt,  # Enable/disable AES-256-GCM encryption
            scattered=True,  # Mark preamble flag showing body bits are CSPRNG-permuted
        )

        preamble_bits = bytes_to_bits(preamble)  # Convert 26-byte preamble to 208 individual bits
        body_bits = bytes_to_bits(body)  # Convert body bytes into individual 0/1 bits

        scattered_order = generate_scattered_indices(  # Generate a CSPRNG permutation of all body bit positions
            total_slots=len(body_bits),  # Pool size equals exact number of body bits
            required_slots=len(body_bits),  # Pick every position once (a full shuffle, zero duplicates)
            password=password,  # Password seeds the CSPRNG (or default seed if omitted)
            salt=scatter_salt,  # Fresh 16-byte salt stored inside the preamble
        )
        permuted_body_bits = [0] * len(body_bits)  # Pre-allocate list for the shuffled body bits
        for original_idx, dest_idx in enumerate(scattered_order):  # Pair each original index with its target slot
            permuted_body_bits[dest_idx] = body_bits[original_idx]  # Place each bit into its shuffled destination

        all_bits = preamble_bits + permuted_body_bits  # Put sequential preamble first, then shuffled body bits
        zwc_chars = [ZWC_ONE if bit == 1 else ZWC_ZERO for bit in all_bits]  # Convert each bit into an invisible char

        total_chars = len(clean_text)  # Number of visible/base characters in the cover text
        total_zwc = len(zwc_chars)  # Total invisible characters we need to weave in
        base_chunk = total_zwc // total_chars  # Minimum number of invisible chars placed after each base char
        remainder = total_zwc % total_chars  # Extra 1 invisible char given to the first 'remainder' positions

        out_parts: list[str] = []  # Collect output pieces in a list (much faster than repeated string +=)
        cursor = 0  # Tracks where we are inside zwc_chars so reading order stays 100% intact
        for pos in range(total_chars):  # Walk through every character of the cover text
            out_parts.append(clean_text[pos])  # Add the original visible character first
            chunk_size = base_chunk + (1 if pos < remainder else 0)  # Compute how many ZWCs follow this char
            if chunk_size > 0:  # Only slice if there is at least one ZWC to insert here
                out_parts.append("".join(zwc_chars[cursor : cursor + chunk_size]))  # Insert ordered ZWC slice
                cursor += chunk_size  # Advance cursor past the slice we just inserted

        stego_text = "".join(out_parts)  # Join all visible and invisible pieces into the final text
        output_path.parent.mkdir(parents=True, exist_ok=True)  # Create output folder if it doesn't exist yet
        output_path.write_text(stego_text, encoding="utf-8", newline="\n")  # Save as clean UTF-8 (LF line endings)

        return {  # Return clean summary dictionary to cli.py
            "status": "Embedding successful",  # Confirmation label
            "carrier": str(carrier_path),  # Path to original cover text file
            "output": str(output_path),  # Path to newly created stego text file
            "payload_filename": payload_path.name,  # Original name of hidden file
            "payload_size_bytes": len(payload_bytes),  # Original byte size of hidden file
            "invisible_chars_inserted": total_zwc,  # Total zero-width chars woven into the text
            "visible_chars_in_carrier": total_chars,  # Original character count left untouched
            "encrypted": encrypt,  # Whether AES-256-GCM encryption was used
            "scattered": True,  # Confirms CSPRNG bit permutation was applied
        }

    def extract(  # Method to recover a hidden payload from a stego text file
        self,  # Reference to this plugin instance
        carrier_path: Path,  # Path to the stego text file
        output_dir: Path,  # Folder where the recovered secret file will be saved
        password: str | None = None,  # Password used during embedding (if any)
    ) -> dict[str, Any]:  # Returns a summary dictionary of the extraction
        """Extract and verify a zero-width character payload from a UTF-8 text file."""  # Docstring
        stego_text = self._read_utf8(carrier_path)  # Read the stego text file safely as UTF-8
        all_bits = self._extract_zwc_bits(stego_text)  # Pull out every \u200b (0) and \u200c (1) in order

        preamble_bit_count = PREAMBLE_SIZE * 8  # Preamble always occupies the first 208 bits
        if len(all_bits) < preamble_bit_count:  # Guard against files with too few or no invisible chars
            raise ValueError("No valid INFERIS zero-width payload found in this text file.")  # Stop cleanly

        preamble_bytes = bits_to_bytes(all_bits[:preamble_bit_count])  # Convert first 208 bits into 26 bytes
        meta = parse_preamble(preamble_bytes)  # Validate b"INFR" marker, version, flags, salt, and body length

        body_bit_count = meta["body_length"] * 8  # Exact number of hidden body bits to extract
        body_end = preamble_bit_count + body_bit_count  # End index of the body inside all_bits
        if len(all_bits) < body_end:  # Guard against truncated or edited stego text files
            raise ValueError("Payload is truncated or corrupted (missing zero-width characters).")  # Stop cleanly

        raw_body_bits = all_bits[preamble_bit_count:body_end]  # Slice out just the encoded body bits

        if meta["scattered"]:  # Check if body bits were permuted by CSPRNG during embed()
            scattered_order = generate_scattered_indices(  # Recreate the exact same permutation using salt + password
                total_slots=body_bit_count,  # Must match len(body_bits) from embed()
                required_slots=body_bit_count,  # Must match len(body_bits) from embed()
                password=password,  # Must match password used during embed()
                salt=meta["scatter_salt"],  # Salt pulled straight from the 26-byte preamble
            )
            body_bits = [raw_body_bits[dest_idx] for dest_idx in scattered_order]  # Undo permutation back to original order
        else:  # Fallback if an unscattered payload is ever passed in
            body_bits = raw_body_bits  # Use extracted bits directly in sequential order

        body_bytes = bits_to_bytes(body_bits)  # Reassemble body bits back into raw bytes
        safe_name, payload_bytes, crc32_val = unpack_body(  # Decrypt (if encrypted), parse name, check CRC32
            body_bytes=body_bytes,  # Raw body bytes extracted from the text file
            encrypted=meta["encrypted"],  # Flag read from preamble indicating AES-GCM encryption
            password=password,  # Password for AES-GCM decryption
        )

        output_dir.mkdir(parents=True, exist_ok=True)  # Ensure output directory exists before writing
        extracted_path = output_dir / safe_name  # Build safe file path using original filename
        extracted_path.write_bytes(payload_bytes)  # Write recovered secret bytes to disk

        return {  # Return extraction summary dictionary to cli.py
            "status": "Extraction successful",  # Confirmation label
            "carrier": str(carrier_path),  # Path to stego text file
            "extracted_file": str(extracted_path),  # Full path to restored secret file
            "recovered_size_bytes": len(payload_bytes),  # Byte size of recovered payload
            "encrypted": meta["encrypted"],  # Whether AES-GCM decryption ran
            "crc32_verified": f"0x{crc32_val:08X}",  # Verified checksum formatted in hex
        }