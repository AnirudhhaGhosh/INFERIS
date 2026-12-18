from pathlib import Path  # Handles file paths cleanly across Windows and Linux
from typing import Any  # Lets us type-hint dictionaries that hold mixed value types

import numpy as np  # Fast numerical arrays for reading/editing pixel math and bit planes
from PIL import Image  # Pillow library for opening, converting, and saving PNG/BMP images

from inferis.core.crypto import generate_scattered_indices  # Our CSPRNG shuffler for scattering bits
from inferis.core.framing import (  # Our shared envelope/framing helpers from core/framing.py
    PREAMBLE_SIZE,  # Fixed 26-byte size of the INFERIS header preamble
    bits_to_bytes,  # Converts a list of 0/1 bits back into raw bytes
    bytes_to_bits,  # Converts raw bytes into a list of 0/1 bits
    pack_payload,  # Wraps payload + filename + CRC32 + optional AES-GCM encryption
    parse_preamble,  # Reads and validates the 26-byte INFERIS preamble
    unpack_body,  # Decrypts (if needed), verifies CRC32, and extracts filename + bytes
)
from inferis.core.plugin_base import BasePlugin  # The mandatory blueprint every plugin inherits from


class ImageLSBPlugin(BasePlugin):  # Define our Image plugin by inheriting from BasePlugin
    """Forensic analyzer and RGB LSB steganography plugin for PNG and BMP images."""  # Plugin description

    name = "Image LSB (PNG/BMP)"  # Human-readable name shown by 'inferis plugins'
    supported_formats = ("PNG", "BMP")  # Tells PluginRegistry to route PNG and BMP files here
    supports_embedding = True  # Tells CLI that embed() and extract() are enabled for this plugin

    def analyze(self, file_path: Path) -> dict[str, Any]:  # Mandatory forensic inspection method
        """Inspect image metadata, RGB channel stats, LSB planes, and INFERIS markers."""  # Method docstring
        with Image.open(file_path) as img:  # Open the image safely (auto-closes file when done)
            original_mode = img.mode  # Record original color mode (e.g., RGB, RGBA, L, P)
            width, height = img.size  # Read image width and height in pixels
            image_format = img.format or "UNKNOWN"  # Read format name detected by Pillow
            raw_metadata = dict(img.info)  # Copy any embedded metadata/text chunks from image header
            rgb_img = img.convert("RGB")  # Convert to standard 3-channel RGB for uniform analysis
            pixels = np.array(rgb_img, dtype=np.uint8)  # Load pixels as a (height, width, 3) grid of 0-255 numbers

        clean_metadata: dict[str, Any] = {}  # Create a JSON-safe dictionary for metadata
        for key, value in raw_metadata.items():  # Loop through every metadata field found in the header
            if isinstance(value, bytes):  # Check if a metadata field contains raw binary bytes
                clean_metadata[str(key)] = f"<binary data: {len(value)} bytes>"  # Summarize bytes so JSON won't crash
            elif isinstance(value, (str, int, float, bool)):  # Check if value is already JSON-friendly
                clean_metadata[str(key)] = value  # Store the value directly
            else:  # Handle tuples or special Pillow objects (like DPI pairs)
                clean_metadata[str(key)] = str(value)  # Convert to readable text string

        channel_stats: dict[str, dict[str, float]] = {}  # Dictionary to store stats for R, G, and B
        channel_names = ("red", "green", "blue")  # Labels matching array axis indices 0, 1, and 2

        for idx, ch_name in enumerate(channel_names):  # Loop over index 0 (red), 1 (green), 2 (blue)
            channel = pixels[:, :, idx]  # Slice out the 2D grid for just this single color channel
            lsb_plane = channel & 1  # Keep only the last bit (0 or 1) of every pixel in this channel
            ones_ratio = float(np.mean(lsb_plane))  # Calculate fraction of LSBs that are 1 (0.50 = equal 0s & 1s)
            if lsb_plane.shape[1] > 1:  # Make sure image is at least 2 pixels wide before comparing neighbors
                transitions = float(np.mean(lsb_plane[:, :-1] != lsb_plane[:, 1:]))  # Measure how often side-by-side LSBs flip
            else:  # Fallback if image is only 1 pixel wide
                transitions = 0.0  # No horizontal neighbors exist to compare

            channel_stats[ch_name] = {  # Save forensic numbers for this color channel
                "mean_intensity": round(float(np.mean(channel)), 2),  # Average brightness (0-255)
                "std_deviation": round(float(np.std(channel)), 2),  # Spread/contrast of pixel values
                "lsb_ones_ratio": round(ones_ratio, 4),  # Ratio of 1-bits in LSB plane (~0.50 can indicate hidden data)
                "lsb_transition_rate": round(transitions, 4),  # Bit flip rate (~0.50 looks like random noise/encrypted data)
            }

        flat_pixels = pixels.flatten()  # Flatten the 3D pixel grid into a single 1D list of channel bytes
        total_slots = len(flat_pixels)  # Total number of 1-bit hiding slots (width * height * 3)
        raw_capacity_bytes = max(0, (total_slots // 8) - PREAMBLE_SIZE)  # Usable bytes left after the 26-byte preamble

        inferis_detected = False  # Assume no INFERIS payload is hidden until proven otherwise
        inferis_encrypted: bool | None = None  # Will store True/False if an INFERIS header is found
        preamble_bit_count = PREAMBLE_SIZE * 8  # 26 bytes * 8 bits = 208 bits needed for preamble

        if total_slots >= preamble_bit_count:  # Ensure image is big enough to hold a preamble
            first_bits = [int(flat_pixels[i] & 1) for i in range(preamble_bit_count)]  # Read the first 208 LSBs
            try:  # Try parsing those bits as an INFERIS preamble
                meta = parse_preamble(bits_to_bytes(first_bits))  # Check for the b"INFR" magic marker
                inferis_detected = True  # Marker matched—an INFERIS payload is present!
                inferis_encrypted = meta["encrypted"]  # Record whether the hidden payload is AES-GCM encrypted
            except ValueError:  # Normal images will fail the "INFR" check and land here
                inferis_detected = False  # No INFERIS marker found

        return {  # Return complete forensic analysis dictionary to cli.py
            "image_format": image_format,  # Format name (PNG or BMP)
            "dimensions": f"{width}x{height}",  # Pixel width by height
            "original_color_mode": original_mode,  # Original Pillow color mode
            "total_pixels": width * height,  # Total pixel count
            "raw_lsb_capacity_bytes": raw_capacity_bytes,  # Maximum bytes that fit in 1-bit RGB LSB
            "metadata_fields": clean_metadata if clean_metadata else "None found",  # Header metadata/comments
            "inferis_signature_detected": inferis_detected,  # True if an INFERIS header was spotted in LSBs
            "inferis_payload_encrypted": inferis_encrypted,  # True/False/None depending on detection
            "channel_statistics": channel_stats,  # Per-channel mean, std, LSB ratio, and transition rate
        }

    def embed(  # Method to hide a secret payload inside a PNG or BMP image
        self,  # Reference to this plugin instance
        carrier_path: Path,  # Path to the clean cover image
        payload_path: Path,  # Path to the secret file we want to hide
        output_path: Path,  # Path where the new stego image will be saved
        password: str | None = None,  # Optional password for scattering and/or encryption
        encrypt: bool = False,  # Whether to lock the payload with AES-256-GCM
    ) -> dict[str, Any]:  # Returns a summary dictionary of the embedding operation
        """Embed a payload into RGB LSBs using a sequential preamble and scattered body."""  # Method docstring
        out_ext = output_path.suffix.lower()  # Grab lowercase file extension of output path
        if out_ext not in (".png", ".bmp"):  # Prevent saving as lossy JPEG which destroys LSB bits
            raise ValueError("Output image must have a lossless .png or .bmp extension.")  # Reject lossy output formats

        with Image.open(carrier_path) as img:  # Open the original cover image
            rgb_img = img.convert("RGB")  # Convert to 3-channel RGB so every pixel has 3 byte slots
            pixels = np.array(rgb_img, dtype=np.uint8)  # Convert image into an editable NumPy array

        original_shape = pixels.shape  # Remember (height, width, 3) so we can rebuild the image later
        flat_pixels = pixels.flatten()  # Flatten pixel array into a 1D list of single color bytes

        payload_bytes = payload_path.read_bytes()  # Read the entire secret file as raw bytes
        preamble, body, scatter_salt = pack_payload(  # Build 26-byte preamble + (optionally encrypted) body
            payload_bytes=payload_bytes,  # Raw secret bytes to hide
            filename=payload_path.name,  # Original filename so extractor can restore it
            password=password,  # Password used if encrypt=True
            encrypt=encrypt,  # Enable/disable AES-256-GCM encryption
            scattered=True,  # Mark preamble flag showing body bits are CSPRNG-scattered
        )

        preamble_bits = bytes_to_bits(preamble)  # Convert 26-byte preamble into 208 individual 0/1 bits
        body_bits = bytes_to_bits(body)  # Convert body bytes into individual 0/1 bits

        preamble_bit_count = len(preamble_bits)  # Number of slots reserved at start (208)
        remaining_slots = len(flat_pixels) - preamble_bit_count  # Slots available after preamble for the body

        if len(body_bits) > remaining_slots:  # Check if payload is too large to fit inside this image
            max_bytes = max(0, remaining_slots // 8)  # Calculate max body bytes that could fit
            raise ValueError(  # Stop cleanly with a helpful capacity error
                f"Carrier image is too small: payload body needs {len(body)} bytes, "  # Bytes required
                f"but image only holds {max_bytes} bytes."  # Bytes available
            )

        for i, bit in enumerate(preamble_bits):  # Loop through each of the 208 preamble bits
            flat_pixels[i] = (int(flat_pixels[i]) & 0xFE) | bit  # Clear last bit (& 0xFE) and insert our bit (| bit)

        scattered_indices = generate_scattered_indices(  # Pick random-looking, collision-free positions for body
            total_slots=remaining_slots,  # Total positions available after the preamble
            required_slots=len(body_bits),  # Exact number of body bits we need to place
            password=password,  # Password seeds the CSPRNG (or default seed if no password)
            salt=scatter_salt,  # Fresh random 16-byte salt stored inside the preamble
        )

        for bit, slot_offset in zip(body_bits, scattered_indices):  # Pair each body bit with its scattered slot
            pixel_idx = preamble_bit_count + slot_offset  # Shift index past the 208 preamble slots
            flat_pixels[pixel_idx] = (int(flat_pixels[pixel_idx]) & 0xFE) | bit  # Replace only the LSB of that color byte

        stego_pixels = flat_pixels.reshape(original_shape)  # Fold the 1D array back into (height, width, 3)
        stego_img = Image.fromarray(stego_pixels, mode="RGB")  # Turn the NumPy array back into a Pillow RGB image
        save_format = "BMP" if out_ext == ".bmp" else "PNG"  # Choose exact lossless writer matching extension
        output_path.parent.mkdir(parents=True, exist_ok=True)  # Create output folder automatically if missing
        stego_img.save(output_path, format=save_format)  # Save the brand-new stego image (original stays untouched)

        capacity_used = ((preamble_bit_count + len(body_bits)) / len(flat_pixels)) * 100  # Compute % of image LSBs used

        return {  # Return a clean summary dictionary to cli.py
            "status": "Embedding successful",  # Confirmation message
            "carrier": str(carrier_path),  # Path to original cover image
            "output": str(output_path),  # Path to newly created stego image
            "output_format": save_format,  # Lossless format used (PNG or BMP)
            "payload_filename": payload_path.name,  # Name of hidden file
            "payload_size_bytes": len(payload_bytes),  # Original size of hidden file
            "encrypted": encrypt,  # Whether AES-256-GCM encryption was enabled
            "scattered": True,  # Confirms CSPRNG bit scattering was used
            "capacity_used_percent": round(capacity_used, 2),  # Percentage of image LSB capacity consumed
        }

    def extract(  # Method to recover a hidden payload from a stego PNG or BMP image
        self,  # Reference to this plugin instance
        carrier_path: Path,  # Path to the stego image containing hidden data
        output_dir: Path,  # Directory where the recovered payload file will be written
        password: str | None = None,  # Password used during embedding (if any)
    ) -> dict[str, Any]:  # Returns a summary dictionary of the extraction
        """Extract and verify a hidden payload from a PNG or BMP carrier image."""  # Method docstring
        with Image.open(carrier_path) as img:  # Open the stego image safely
            rgb_img = img.convert("RGB")  # Convert to 3-channel RGB matching how we embedded
            flat_pixels = np.array(rgb_img, dtype=np.uint8).flatten()  # Flatten all RGB bytes into a 1D array

        preamble_bit_count = PREAMBLE_SIZE * 8  # Preamble always occupies the first 208 LSBs
        if len(flat_pixels) < preamble_bit_count:  # Guard against tiny/invalid images
            raise ValueError("Image is too small to contain an INFERIS preamble.")  # Stop with clear error

        preamble_bits = [int(flat_pixels[i] & 1) for i in range(preamble_bit_count)]  # Read first 208 LSBs
        meta = parse_preamble(bits_to_bytes(preamble_bits))  # Unpack and verify b"INFR", flags, salt, and body length

        body_bit_count = meta["body_length"] * 8  # Total number of hidden body bits to read
        remaining_slots = len(flat_pixels) - preamble_bit_count  # Total slots available after preamble

        if body_bit_count > remaining_slots:  # Guard against corrupted length values
            raise ValueError("Corrupted preamble: declared payload exceeds image capacity.")  # Stop cleanly

        if meta["scattered"]:  # Check if bits were scattered using CSPRNG
            scattered_indices = generate_scattered_indices(  # Recreate the exact same sequence of scattered slots
                total_slots=remaining_slots,  # Must match the exact remaining_slots from embed()
                required_slots=body_bit_count,  # Exact number of bits to pull out
                password=password,  # Must match the password used during embed()
                salt=meta["scatter_salt"],  # Salt read straight from the preamble
            )
            body_bits = [int(flat_pixels[preamble_bit_count + idx] & 1) for idx in scattered_indices]  # Read scattered LSBs
        else:  # Fallback in case an older/unscattered payload is ever extracted
            body_bits = [int(flat_pixels[preamble_bit_count + i] & 1) for i in range(body_bit_count)]  # Read sequentially

        body_bytes = bits_to_bytes(body_bits)  # Reassemble extracted bits back into raw body bytes
        safe_name, payload_bytes, crc32_val = unpack_body(  # Decrypt (if encrypted), parse filename, check CRC32
            body_bytes=body_bytes,  # Raw body bytes pulled from the image
            encrypted=meta["encrypted"],  # Flag read from preamble telling us if AES-GCM was used
            password=password,  # Password for AES-GCM decryption
        )

        output_dir.mkdir(parents=True, exist_ok=True)  # Make sure destination directory exists
        extracted_path = output_dir / safe_name  # Build safe output file path using original filename
        extracted_path.write_bytes(payload_bytes)  # Write recovered secret bytes to disk

        return {  # Return extraction summary to cli.py
            "status": "Extraction successful",  # Confirmation message
            "carrier": str(carrier_path),  # Path to stego image
            "extracted_file": str(extracted_path),  # Full path where secret file was restored
            "recovered_size_bytes": len(payload_bytes),  # Size of restored secret file
            "encrypted": meta["encrypted"],  # Whether decryption was performed
            "crc32_verified": f"0x{crc32_val:08X}",  # Verified checksum in standard hex format
        }