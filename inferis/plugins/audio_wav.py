import struct  # Unpacks the 4-byte RIFF chunk size from the WAV header
import wave  # Python standard library module for reading and writing WAV files
from pathlib import Path  # Clean cross-platform file path handling
from typing import Any  # Lets us type-hint dictionaries with mixed value types

import numpy as np  # Fast numerical arrays for audio math and LSB bit operations

from inferis.core.crypto import generate_scattered_indices  # Our CSPRNG shuffler for scattering bits
from inferis.core.framing import (  # Our shared envelope/framing helpers from core/framing.py
    PREAMBLE_SIZE,  # Fixed 26-byte size of the INFERIS header preamble
    bits_to_bytes,  # Converts a list of 0/1 bits back into raw bytes
    bytes_to_bits,  # Converts raw bytes into a list of 0/1 bits
    pack_payload,  # Wraps payload + filename + CRC32 + optional AES-GCM encryption
    parse_preamble,  # Reads and validates the 26-byte INFERIS preamble
    unpack_body,  # Decrypts (if needed), verifies CRC32, and restores filename + bytes
)
from inferis.core.plugin_base import BasePlugin  # Mandatory blueprint every plugin must inherit from


class AudioWAVPlugin(BasePlugin):  # Define our Audio plugin by inheriting from BasePlugin
    """Forensic analyzer and LSB steganography plugin for 16-bit PCM WAV audio."""  # Plugin summary

    name = "Audio LSB (16-bit PCM WAV)"  # Human-readable name shown by 'inferis plugins'
    supported_formats = ("WAV",)  # Tells PluginRegistry to route WAV files here (comma makes it a tuple)
    supports_embedding = True  # Tells CLI that embed() and extract() are enabled for WAV

    def _load_wav_pcm16(self, file_path: Path) -> tuple[wave._wave_params, np.ndarray]:  # Shared WAV loader helper
        """Open a WAV file, verify 16-bit uncompressed PCM, and return params plus writable uint16 samples."""  # Docstring
        try:  # Catch invalid or unsupported WAV files cleanly
            with wave.open(str(file_path), "rb") as wf:  # Open WAV in binary read mode (auto-closes on exit)
                params = wf.getparams()  # Grab namedtuple: (nchannels, sampwidth, framerate, nframes, comptype, compname)
                if params.comptype != "NONE":  # Reject compressed audio formats that break raw PCM LSBs
                    raise ValueError(f"Unsupported WAV compression '{params.comptype}'; need uncompressed PCM.")  # Stop cleanly
                if params.sampwidth != 2:  # Ensure sample width is 2 bytes (16-bit per sample)
                    raise ValueError(  # Reject 8-bit, 24-bit, or 32-bit files with a clear message
                        f"Only 16-bit PCM WAV is supported (got {params.sampwidth * 8}-bit)."  # Show actual bit depth
                    )
                raw_frames = wf.readframes(params.nframes)  # Read all audio frame bytes from the data chunk
        except wave.Error as exc:  # Convert low-level wave module errors into clean ValueError messages
            raise ValueError(f"Failed to read WAV file '{file_path.name}': {exc}") from exc  # Re-raise clearly

        u16_samples = np.frombuffer(raw_frames, dtype="<u2").copy()  # View bytes as writable little-endian uint16 array
        return params, u16_samples  # Return header parameters alongside the editable sample bit array

    def _check_riff_trailing_bytes(self, file_path: Path) -> dict[str, Any]:  # Helper to detect bytes appended past RIFF end
        """Compare actual file size against the size declared in bytes 4..8 of the RIFF header."""  # Docstring
        actual_size = file_path.stat().st_size  # Read total file size on disk without loading whole audio into RAM
        with file_path.open("rb") as f:  # Open file strictly to read the first 12 header bytes
            header = f.read(12)  # Bytes 0..4='RIFF', 4..8=chunk_size, 8..12='WAVE'

        if len(header) == 12 and header[:4] == b"RIFF" and header[8:12] == b"WAVE":  # Confirm valid RIFF WAVE header
            (chunk_size,) = struct.unpack("<I", header[4:8])  # Unpack 4-byte little-endian unsigned RIFF payload size
            expected_end = 8 + chunk_size  # Official container end = 8-byte RIFF prefix + declared chunk size
            trailing = actual_size - expected_end  # Extra bytes sitting outside the official WAV container
            return {  # Return structured trailing-byte result
                "has_trailing_bytes": trailing > 0,  # True if hidden data was tacked past the RIFF boundary
                "trailing_bytes": max(0, trailing),  # Exact count of trailing bytes (never negative)
                "expected_riff_end_offset": expected_end,  # Byte offset where the RIFF container should stop
            }

        return {  # Fallback if header did not match standard RIFF WAVE
            "has_trailing_bytes": False,  # Cannot flag trailing bytes without a valid RIFF size field
            "trailing_bytes": 0,  # Zero trailing bytes reported
            "expected_riff_end_offset": None,  # No RIFF boundary offset available
        }

    def analyze(self, file_path: Path) -> dict[str, Any]:  # Mandatory forensic inspection method
        """Inspect WAV metadata, amplitude stats, LSB randomness, RIFF tail bytes, and INFERIS markers."""  # Docstring
        params, u16_samples = self._load_wav_pcm16(file_path)  # Load validated 16-bit PCM parameters and sample bits
        i16_samples = u16_samples.view("<i2")  # Reinterpret the same bits as signed integers (-32768 to 32767)

        total_slots = int(u16_samples.size)  # Total number of 16-bit samples across all channels
        duration_sec = (  # Compute audio clip length in seconds
            round(params.nframes / params.framerate, 3) if params.framerate > 0 else 0.0  # Guard against zero sample rate
        )
        raw_capacity_bytes = max(0, (total_slots // 8) - PREAMBLE_SIZE)  # Max usable bytes after the 26-byte preamble

        if total_slots > 0:  # Only run sample math when the audio file contains at least one sample
            floats = i16_samples.astype(np.float64)  # Convert to float64 to avoid int16 overflow on -32768 or squares
            rms_amplitude = round(float(np.sqrt(np.mean(floats ** 2))), 2)  # Root-mean-square average loudness
            peak_amplitude = int(np.max(np.abs(floats)))  # Loudest single sample magnitude (max possible is 32768)
            clipped_samples = int(np.sum((i16_samples == 32767) | (i16_samples == -32768)))  # Samples hitting max limits
            silence_ratio = round(float(np.mean(i16_samples == 0)), 4)  # Fraction of samples that are exactly zero
            lsb_plane = u16_samples & 1  # Extract just the least significant bit (0 or 1) of every sample
            lsb_ones_ratio = round(float(np.mean(lsb_plane)), 4)  # Fraction of LSBs equal to 1 (0.50 = balanced 0s & 1s)
            if total_slots > 1:  # Need at least 2 neighboring samples to measure bit flips
                lsb_transition_rate = round(float(np.mean(lsb_plane[:-1] != lsb_plane[1:])), 4)  # Rate adjacent LSBs flip
            else:  # Single-sample edge case
                lsb_transition_rate = 0.0  # No adjacent neighbor exists
        else:  # Empty audio file fallback values
            rms_amplitude = 0.0  # Zero loudness for empty audio
            peak_amplitude = 0  # Zero peak for empty audio
            clipped_samples = 0  # Zero clipped samples
            silence_ratio = 0.0  # No samples to measure silence
            lsb_ones_ratio = 0.0  # No LSBs available
            lsb_transition_rate = 0.0  # No transitions available

        inferis_detected = False  # Assume no INFERIS payload is hidden until verified
        inferis_encrypted: bool | None = None  # Will store True/False if a valid preamble is found
        preamble_bit_count = PREAMBLE_SIZE * 8  # 26 bytes * 8 bits = 208 bits reserved for preamble

        if total_slots >= preamble_bit_count:  # Ensure audio clip is long enough to hold a preamble
            first_bits = [int(u16_samples[i] & 1) for i in range(preamble_bit_count)]  # Read first 208 sample LSBs
            try:  # Attempt to parse those bits as an INFERIS header
                meta = parse_preamble(bits_to_bytes(first_bits))  # Check for b"INFR" magic marker and version
                inferis_detected = True  # Marker matched—an INFERIS payload is present!
                inferis_encrypted = meta["encrypted"]  # Record whether hidden body uses AES-256-GCM
            except ValueError:  # Normal audio files will fail the "INFR" check and land here
                inferis_detected = False  # Confirm no INFERIS marker found

        riff_tail_info = self._check_riff_trailing_bytes(file_path)  # Check for extra bytes past the RIFF chunk end

        return {  # Return full forensic report dictionary to cli.py
            "channels": params.nchannels,  # 1 = mono, 2 = stereo, etc.
            "sample_rate_hz": params.framerate,  # Samples per second (e.g., 44100 Hz)
            "bit_depth": params.sampwidth * 8,  # Bits per sample (always 16 for this plugin)
            "total_frames": params.nframes,  # Number of multi-channel time steps in the clip
            "total_samples": total_slots,  # Total individual 16-bit samples (frames * channels)
            "duration_seconds": duration_sec,  # Audio duration in seconds
            "raw_lsb_capacity_bytes": raw_capacity_bytes,  # Max payload bytes fit in 1-bit sample LSBs
            "audio_statistics": {  # Nested dictionary of signal-level forensic stats
                "rms_amplitude": rms_amplitude,  # Average energy/loudness
                "peak_amplitude": peak_amplitude,  # Highest absolute sample value
                "clipped_samples": clipped_samples,  # Count of samples pinned at -32768 or 32767
                "exact_zero_silence_ratio": silence_ratio,  # Share of exact-zero samples (can drop with LSB noise)
                "lsb_ones_ratio": lsb_ones_ratio,  # Share of 1-bits in LSB plane
                "lsb_transition_rate": lsb_transition_rate,  # How often neighboring LSBs switch between 0 and 1
            },
            "riff_container_check": riff_tail_info,  # Reports trailing bytes hidden after declared RIFF size
            "inferis_signature_detected": inferis_detected,  # True if valid b"INFR" preamble found in LSBs
            "inferis_payload_encrypted": inferis_encrypted,  # True/False/None depending on detection
        }

    def embed(  # Method to hide a secret payload inside a 16-bit PCM WAV file
        self,  # Reference to this plugin instance
        carrier_path: Path,  # Path to the clean cover WAV file
        payload_path: Path,  # Path to the secret file we want to hide
        output_path: Path,  # Path where the new stego WAV file will be saved
        password: str | None = None,  # Optional password for scattering and encryption
        encrypt: bool = False,  # Whether to lock the payload with AES-256-GCM
    ) -> dict[str, Any]:  # Returns a summary dictionary of the embedding operation
        """Embed a payload into 16-bit WAV LSBs using a sequential preamble and scattered body."""  # Docstring
        if output_path.suffix.lower() != ".wav":  # Block saving as lossy audio like .mp3 which wipes LSBs
            raise ValueError("Output audio file must have a lossless .wav extension.")  # Reject non-WAV output

        params, u16_samples = self._load_wav_pcm16(carrier_path)  # Load validated 16-bit PCM params and samples
        orig_floats = u16_samples.view("<i2").astype(np.float64)  # Save original signed values for SNR calculation

        payload_bytes = payload_path.read_bytes()  # Read the entire secret file as raw bytes
        preamble, body, scatter_salt = pack_payload(  # Build 26-byte preamble + CRC32 + optional AES-GCM body
            payload_bytes=payload_bytes,  # Raw secret bytes to embed
            filename=payload_path.name,  # Original filename so extract() can restore it
            password=password,  # Password used if encrypt=True
            encrypt=encrypt,  # Enable/disable AES-256-GCM encryption
            scattered=True,  # Mark preamble flag showing body bits are CSPRNG-scattered
        )

        preamble_bits = bytes_to_bits(preamble)  # Convert 26-byte preamble into 208 individual bits
        body_bits = bytes_to_bits(body)  # Convert body bytes into individual 0/1 bits

        preamble_bit_count = len(preamble_bits)  # Number of sample slots reserved at the start (208)
        remaining_slots = len(u16_samples) - preamble_bit_count  # Remaining samples available for body bits

        if len(body_bits) > remaining_slots:  # Ensure secret payload fits inside this WAV clip
            max_bytes = max(0, remaining_slots // 8)  # Calculate max body bytes this clip can hold
            raise ValueError(  # Stop cleanly with a clear capacity message
                f"Carrier WAV is too short: payload body needs {len(body)} bytes, "  # Required body size
                f"but audio only holds {max_bytes} bytes."  # Available space after preamble
            )

        for i, bit in enumerate(preamble_bits):  # Loop through each of the 208 preamble bits
            u16_samples[i] = (int(u16_samples[i]) & 0xFFFE) | bit  # Clear lowest bit (& 0xFFFE) and insert our bit

        scattered_indices = generate_scattered_indices(  # Pick random-looking, collision-free sample positions
            total_slots=remaining_slots,  # Total positions available after preamble
            required_slots=len(body_bits),  # Exact number of body bits to embed
            password=password,  # Password seeds the CSPRNG (or default seed if omitted)
            salt=scatter_salt,  # Fresh 16-byte random salt stored inside the preamble
        )

        for bit, slot_offset in zip(body_bits, scattered_indices):  # Pair each body bit with its scattered slot
            sample_idx = preamble_bit_count + slot_offset  # Shift slot index past the 208 preamble samples
            u16_samples[sample_idx] = (int(u16_samples[sample_idx]) & 0xFFFE) | bit  # Replace only that sample's LSB

        stego_floats = u16_samples.view("<i2").astype(np.float64)  # Convert modified samples to float64 for SNR math
        signal_power = float(np.mean(orig_floats ** 2))  # Average squared amplitude of the original audio
        noise_power = float(np.mean((orig_floats - stego_floats) ** 2))  # Average squared change introduced by LSBs
        if signal_power > 0 and noise_power > 0:  # Guard against division by zero or log10(0)
            snr_db: float | None = round(10.0 * float(np.log10(signal_power / noise_power)), 2)  # SNR in decibels
        else:  # Silent cover or zero bits actually flipped
            snr_db = None  # SNR ratio is undefined in this edge case

        output_path.parent.mkdir(parents=True, exist_ok=True)  # Create output directory automatically if missing
        with wave.open(str(output_path), "wb") as out_wf:  # Open new output WAV file in binary write mode
            out_wf.setnchannels(params.nchannels)  # Copy original channel count (mono/stereo)
            out_wf.setsampwidth(params.sampwidth)  # Copy original sample width (2 bytes = 16-bit)
            out_wf.setframerate(params.framerate)  # Copy original sample rate (e.g., 44100 Hz)
            out_wf.setcomptype(params.comptype, params.compname)  # Keep uncompressed PCM format matching cover
            out_wf.writeframes(u16_samples.tobytes())  # Write raw little-endian sample bytes (header auto-patched)

        capacity_used = ((preamble_bit_count + len(body_bits)) / len(u16_samples)) * 100  # % of samples modified

        return {  # Return clean embedding summary dictionary to cli.py
            "status": "Embedding successful",  # Confirmation label
            "carrier": str(carrier_path),  # Path to original cover WAV file
            "output": str(output_path),  # Path to newly generated stego WAV file
            "payload_filename": payload_path.name,  # Name of hidden file
            "payload_size_bytes": len(payload_bytes),  # Original size of hidden file
            "encrypted": encrypt,  # Whether AES-256-GCM encryption was used
            "scattered": True,  # Confirms CSPRNG bit scattering was used
            "capacity_used_percent": round(capacity_used, 4),  # Percentage of WAV sample LSBs consumed
            "snr_db": snr_db,  # Signal-to-Noise Ratio measuring how clean the stego audio stayed
        }

    def extract(  # Method to recover a hidden payload from a stego 16-bit PCM WAV file
        self,  # Reference to this plugin instance
        carrier_path: Path,  # Path to the stego WAV file containing hidden data
        output_dir: Path,  # Directory where recovered payload file will be written
        password: str | None = None,  # Password used during embedding (if any)
    ) -> dict[str, Any]:  # Returns a summary dictionary of the extraction
        """Extract and verify a hidden payload from a 16-bit PCM WAV file."""  # Docstring
        _, u16_samples = self._load_wav_pcm16(carrier_path)  # Load raw 16-bit sample values from stego WAV

        preamble_bit_count = PREAMBLE_SIZE * 8  # Preamble always occupies the first 208 sample LSBs
        if len(u16_samples) < preamble_bit_count:  # Guard against extremely short/invalid audio files
            raise ValueError("WAV file is too short to contain an INFERIS preamble.")  # Stop cleanly

        preamble_bits = [int(u16_samples[i] & 1) for i in range(preamble_bit_count)]  # Read first 208 LSBs
        meta = parse_preamble(bits_to_bytes(preamble_bits))  # Unpack and verify b"INFR", flags, salt, body length

        body_bit_count = meta["body_length"] * 8  # Total hidden body bits to pull out
        remaining_slots = len(u16_samples) - preamble_bit_count  # Total slots available after preamble

        if body_bit_count > remaining_slots:  # Guard against corrupted length values inside preamble
            raise ValueError("Corrupted preamble: declared payload exceeds WAV capacity.")  # Stop cleanly

        if meta["scattered"]:  # Check if body bits were scattered using CSPRNG
            scattered_indices = generate_scattered_indices(  # Recreate exact same scatter order from salt + password
                total_slots=remaining_slots,  # Must match remaining_slots from embed()
                required_slots=body_bit_count,  # Exact number of body bits to read
                password=password,  # Must match password used during embed()
                salt=meta["scatter_salt"],  # Salt pulled straight from the 26-byte preamble
            )
            body_bits = [int(u16_samples[preamble_bit_count + idx] & 1) for idx in scattered_indices]  # Read scattered LSBs
        else:  # Fallback if an unscattered payload is ever extracted
            body_bits = [int(u16_samples[preamble_bit_count + i] & 1) for i in range(body_bit_count)]  # Read sequentially

        body_bytes = bits_to_bytes(body_bits)  # Convert extracted bits back into raw body bytes
        safe_name, payload_bytes, crc32_val = unpack_body(  # Decrypt (if needed), check filename & CRC32 checksum
            body_bytes=body_bytes,  # Raw body bytes pulled from audio LSBs
            encrypted=meta["encrypted"],  # Flag read from preamble indicating AES-GCM encryption
            password=password,  # Password for AES-GCM decryption
        )

        output_dir.mkdir(parents=True, exist_ok=True)  # Ensure output folder exists before saving
        extracted_path = output_dir / safe_name  # Build safe file path using sanitized original filename
        extracted_path.write_bytes(payload_bytes)  # Write recovered secret bytes to disk

        return {  # Return extraction summary dictionary to cli.py
            "status": "Extraction successful",  # Confirmation label
            "carrier": str(carrier_path),  # Path to stego WAV file
            "extracted_file": str(extracted_path),  # Full path where secret file was restored
            "recovered_size_bytes": len(payload_bytes),  # Byte size of recovered secret
            "encrypted": meta["encrypted"],  # Whether AES-256-GCM decryption ran
            "crc32_verified": f"0x{crc32_val:08X}",  # Verified checksum formatted in standard hex
        }