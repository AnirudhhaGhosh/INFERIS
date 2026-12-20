import json  # Parses the JSON text printed by 'inferis plugins --json'
import wave  # Standard library tool for creating temporary 16-bit PCM WAV files
import zipfile  # Standard library tool for creating temporary .docx ZIP archives
from pathlib import Path  # Clean cross-platform file path handling

import numpy as np  # Builds temporary image pixel arrays and audio sine waves in memory
import pytest  # Testing framework providing tmp_path and pytest.raises
from PIL import Image  # Saves temporary NumPy arrays as PNG/BMP images
from pypdf import PdfWriter  # Builds a temporary synthetic PDF for forensic testing
from pypdf.actions import JavaScript  # Action wrapper required by pypdf 7.x (replaces removed add_js)

from inferis.cli import main  # Entry function for calling CLI commands directly in tests
from inferis.core.crypto import (  # Core encryption and CSPRNG scattering helpers
    decrypt_payload,  # Decrypts AES-256-GCM blobs and verifies authentication tag
    encrypt_payload,  # Encrypts raw bytes using PBKDF2 + AES-256-GCM
    generate_scattered_indices,  # Generates deterministic CSPRNG-shuffled bit slots
)
from inferis.core.detector import inspect_file  # Magic-byte, extension mismatch, and EOF detector
from inferis.core.framing import (  # Shared payload envelope helpers
    pack_payload,  # Builds 26-byte INFR preamble + body with CRC32 checksum
    parse_preamble,  # Validates and unpacks the 26-byte preamble
    unpack_body,  # Decrypts (if needed), sanitizes filename, and checks CRC32
)
from inferis.core.registry import PluginRegistry  # Dynamic pkgutil/importlib plugin loader
from inferis.plugins.audio_wav import AudioWAVPlugin  # 16-bit PCM WAV plugin
from inferis.plugins.doc_forensics import DocumentForensicsPlugin  # PDF/DOCX analysis-only plugin
from inferis.plugins.image_lsb import ImageLSBPlugin  # PNG/BMP LSB plugin
from inferis.plugins.text_zwc import TextZWCPlugin  # TXT zero-width character plugin


def test_plugin_registry_discovers_plugins() -> None:  # Test 1: dynamic plugin discovery
    """Verify PluginRegistry auto-discovers all four plugins and six formats."""  # Docstring
    registry = PluginRegistry()  # Scan inferis/plugins/ dynamically on initialization
    loaded = registry.list_plugins()  # Read the list of discovered plugin names
    formats = registry.supported_formats()  # Read sorted list of supported file formats

    assert "Image LSB (PNG/BMP)" in loaded  # Confirm Image plugin loaded
    assert "Text Zero-Width & Forensics (TXT)" in loaded  # Confirm Text plugin loaded
    assert "Audio LSB (16-bit PCM WAV)" in loaded  # Confirm Audio plugin loaded
    assert "Document Forensics (PDF/DOCX)" in loaded  # Confirm Document plugin loaded
    assert formats == ["BMP", "DOCX", "PDF", "PNG", "TXT", "WAV"]  # Confirm exact sorted format map


def test_detector_magic_bytes_and_mismatch(tmp_path: Path) -> None:  # Test 2: spoofed extension
    """Verify detector catches a PNG file disguised with a .jpg extension."""  # Docstring
    spoofed = tmp_path / "photo.jpg"  # Create a temp path with a misleading .jpg name
    spoofed.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 10)  # Write real PNG header bytes

    report = inspect_file(spoofed)  # Run core forensic inspection on the spoofed file

    assert report["detected_format"] == "PNG"  # Magic bytes must beat the fake extension
    assert report["extension_mismatch"] is True  # Detector must flag the mismatch


def test_detector_appended_eof_data(tmp_path: Path) -> None:  # Test 3: trailing bytes after EOF
    """Verify detector catches extra bytes appended after a PNG IEND marker."""  # Docstring
    secret_tail = b"HIDDEN1234"  # 10 extra bytes simulating hidden trailing data
    fake_png = b"\x89PNG\r\n\x1a\n" + b"IEND" + b"\xae\x42\x60\x82" + secret_tail  # Header + IEND + CRC + tail
    target = tmp_path / "tail.png"  # Build temp file path inside pytest scratch folder
    target.write_bytes(fake_png)  # Save crafted PNG bytes to disk

    report = inspect_file(target)  # Inspect file for EOF anomalies
    appended = report["appended_data"]  # Read nested appended_data report dictionary

    assert appended["has_appended_data"] is True  # Trailing data must be flagged
    assert appended["trailing_bytes"] == len(secret_tail)  # Exact trailing byte count (10)
    assert appended["eof_marker"] == "IEND"  # PNG IEND marker must be reported


def test_crypto_encrypt_decrypt_and_tamper() -> None:  # Test 4: AES-256-GCM integrity
    """Verify encryption round-trip succeeds and wrong key or tampering fails."""  # Docstring
    secret = b"CyberLabs WOC secret payload"  # Sample plaintext message in bytes
    blob = encrypt_payload(secret, "strongpass")  # Encrypt with random salt, nonce, and auth tag

    assert decrypt_payload(blob, "strongpass") == secret  # Right password recovers exact bytes

    with pytest.raises(ValueError):  # Wrong password must raise ValueError
        decrypt_payload(blob, "wrongpass")  # Attempt decryption with bad password

    tampered = bytearray(blob)  # Copy encrypted bytes into a mutable bytearray
    tampered[-1] ^= 0xFF  # Flip bits in the last byte (inside the GCM auth tag)
    with pytest.raises(ValueError):  # Modified ciphertext/tag must be rejected
        decrypt_payload(bytes(tampered), "strongpass")  # Attempt decryption on tampered data


def test_crypto_scattered_indices_deterministic() -> None:  # Test 5: CSPRNG scattering
    """Verify scattering is repeatable, duplicate-free, and password-dependent."""  # Docstring
    salt = b"0123456789abcdef"  # Fixed 16-byte salt for repeatable test output
    first = generate_scattered_indices(200, 32, "pw1", salt)  # Generate 32 slots for pw1
    second = generate_scattered_indices(200, 32, "pw1", salt)  # Repeat with identical inputs
    other = generate_scattered_indices(200, 32, "pw2", salt)  # Repeat with a different password

    assert len(first) == 32  # Exact number of requested slots returned
    assert len(set(first)) == 32  # Zero duplicate slots (no bit collisions)
    assert all(0 <= idx < 200 for idx in first)  # All indices stay within valid carrier bounds
    assert first == second  # Same password + salt reproduces identical order
    assert first != other  # Different password changes scatter order


def test_framing_round_trip_and_crc_failure() -> None:  # Test 6: envelope safety & CRC32
    """Verify path traversal is stripped from filenames and bit flips fail CRC32."""  # Docstring
    payload = b"forensic data check"  # Sample payload bytes
    preamble, body, _ = pack_payload(payload, "../../evil.txt", encrypt=False)  # Pack risky filename
    meta = parse_preamble(preamble)  # Unpack and validate 26-byte preamble
    safe_name, recovered, _ = unpack_body(body, meta["encrypted"])  # Unpack unencrypted body

    assert safe_name == "evil.txt"  # '../..' directory path must be stripped safely
    assert recovered == payload  # Recovered bytes must match original payload

    corrupted = bytearray(body)  # Mutable copy of unencrypted body bytes
    corrupted[-1] ^= 0x01  # Flip a single bit inside the payload
    with pytest.raises(ValueError, match="CRC32"):  # Corruption must trigger CRC32 error
        unpack_body(bytes(corrupted), encrypted=False)  # Verify rejection


def test_image_lsb_round_trip_png_and_bmp(tmp_path: Path) -> None:  # Test 7: PNG/BMP plugin
    """Verify encrypted PNG and unencrypted BMP embed, analyze, and extract cleanly."""  # Docstring
    plugin = ImageLSBPlugin()  # Instantiate Image LSB plugin directly
    pixels = np.full((60, 60, 3), 120, dtype=np.uint8)  # 60x60 RGB cover image with even pixel values
    cover_png = tmp_path / "cover.png"  # Temp path for cover image
    Image.fromarray(pixels, mode="RGB").save(cover_png, format="PNG")  # Save clean cover PNG

    secret_file = tmp_path / "note.txt"  # Temp path for secret payload file
    secret_bytes = b"WOC INFERIS PNG/BMP test"  # Payload content to hide and recover
    secret_file.write_bytes(secret_bytes)  # Write payload bytes to disk

    assert plugin.analyze(cover_png)["inferis_signature_detected"] is False  # Clean image has no marker

    stego_png = tmp_path / "stego.png"  # Output path for encrypted PNG stego image
    plugin.embed(cover_png, secret_file, stego_png, password="woc2026", encrypt=True)  # Embed payload
    png_report = plugin.analyze(stego_png)  # Analyze stego PNG
    assert png_report["inferis_signature_detected"] is True  # Marker must be detected
    assert png_report["inferis_payload_encrypted"] is True  # Encryption flag must report True

    out_png = tmp_path / "out_png"  # Folder for extracted PNG payload
    res_png = plugin.extract(stego_png, out_png, password="woc2026")  # Extract with right password
    assert Path(res_png["extracted_file"]).read_bytes() == secret_bytes  # Bytes must match

    with pytest.raises(ValueError):  # Wrong password must raise ValueError
        plugin.extract(stego_png, out_png, password="wrong")  # Attempt bad-password extraction

    stego_bmp = tmp_path / "stego.bmp"  # Output path for unencrypted BMP stego image
    plugin.embed(cover_png, secret_file, stego_bmp, password=None, encrypt=False)  # Embed into BMP
    out_bmp = tmp_path / "out_bmp"  # Folder for extracted BMP payload
    res_bmp = plugin.extract(stego_bmp, out_bmp, password=None)  # Extract unencrypted BMP payload
    assert Path(res_bmp["extracted_file"]).read_bytes() == secret_bytes  # Bytes must match


def test_text_zwc_round_trip_and_forensics(tmp_path: Path) -> None:  # Test 8: TXT ZWC plugin
    """Verify invisible ZWC embedding preserves visible text and extracts accurately."""  # Docstring
    plugin = TextZWCPlugin()  # Instantiate Text Zero-Width plugin directly
    cover_text = "Regular team note for Friday meeting.\n"  # Ordinary visible cover text
    cover_txt = tmp_path / "cover.txt"  # Temp path for cover text file
    cover_txt.write_text(cover_text, encoding="utf-8", newline="\n")  # Save clean UTF-8 cover file

    secret_file = tmp_path / "secret.txt"  # Temp path for secret file
    secret_bytes = b"Hidden TXT secret!"  # Secret payload bytes
    secret_file.write_bytes(secret_bytes)  # Write payload to disk

    stego_txt = tmp_path / "stego.txt"  # Output path for stego text file
    plugin.embed(cover_txt, secret_file, stego_txt, password="woc2026", encrypt=True)  # Embed payload

    stego_content = stego_txt.read_text(encoding="utf-8")  # Read generated stego text
    visible_only = "".join(ch for ch in stego_content if ch not in ("\u200b", "\u200c"))  # Strip ZWCs
    assert visible_only == cover_text  # Visible sentence must remain identical

    report = plugin.analyze(stego_txt)  # Inspect stego text
    assert report["inferis_signature_detected"] is True  # Preamble marker must be detected
    assert report["inferis_payload_encrypted"] is True  # Encryption flag must report True
    assert report["total_zero_width_count"] > 0  # Invisible characters must be counted

    out_dir = tmp_path / "out_txt"  # Folder for extracted payload
    result = plugin.extract(stego_txt, out_dir, password="woc2026")  # Extract with right password
    assert Path(result["extracted_file"]).read_bytes() == secret_bytes  # Bytes must match

    with pytest.raises(ValueError):  # Bad password must raise ValueError
        plugin.extract(stego_txt, out_dir, password="bad")  # Attempt wrong-password extraction


def test_text_forensics_homoglyph_and_whitespace(tmp_path: Path) -> None:  # Test 9: text anomalies
    """Verify text analyzer detects Cyrillic lookalikes and trailing whitespace."""  # Docstring
    plugin = TextZWCPlugin()  # Instantiate Text plugin
    sample = tmp_path / "suspicious.txt"  # Temp path for text with anomalies
    sample.write_text("p\u0430ssword   \nline two\n", encoding="utf-8", newline="\n")  # Cyrillic 'а' + 3 spaces

    report = plugin.analyze(sample)  # Analyze suspicious text

    assert report["total_homoglyph_count"] == 1  # Cyrillic 'а' lookalike must be flagged
    assert report["trailing_whitespace_lines"] == 1  # One line ended with extra spaces
    assert report["total_trailing_whitespace_chars"] == 3  # Exact trailing space count (3)


def test_audio_wav_round_trip_and_riff_tail(tmp_path: Path) -> None:  # Test 10: WAV plugin
    """Verify 16-bit PCM WAV embed/analyze/extract round-trip and RIFF trailing-byte detection."""  # Docstring
    plugin = AudioWAVPlugin()  # Instantiate Audio WAV plugin directly
    sample_rate = 44100  # Standard CD-quality sample rate (samples per second)
    t = np.linspace(0, 0.5, sample_rate // 2, endpoint=False)  # 0.5 seconds (22,050 samples)
    tone = (np.sin(2 * np.pi * 440 * t) * 16000).astype("<i2")  # 440 Hz 16-bit little-endian sine wave

    cover_wav = tmp_path / "cover.wav"  # Temp path for clean cover audio
    with wave.open(str(cover_wav), "wb") as wf:  # Open temp WAV file in write mode
        wf.setnchannels(1)  # Mono audio (1 channel)
        wf.setsampwidth(2)  # 2 bytes per sample (16-bit PCM)
        wf.setframerate(sample_rate)  # 44,100 Hz sample rate
        wf.writeframes(tone.tobytes())  # Write raw PCM audio frames

    secret_file = tmp_path / "audio_secret.txt"  # Temp path for secret payload
    secret_bytes = b"WOC INFERIS WAV test"  # Secret payload bytes
    secret_file.write_bytes(secret_bytes)  # Write payload to disk

    assert plugin.analyze(cover_wav)["inferis_signature_detected"] is False  # Clean WAV has no marker

    stego_wav = tmp_path / "stego.wav"  # Output path for encrypted stego WAV
    embed_res = plugin.embed(cover_wav, secret_file, stego_wav, password="woc2026", encrypt=True)  # Embed payload
    assert embed_res["snr_db"] is not None and embed_res["snr_db"] > 60  # Confirm minimal audible distortion

    wav_report = plugin.analyze(stego_wav)  # Run forensic analysis on stego WAV
    assert wav_report["inferis_signature_detected"] is True  # Marker must be detected
    assert wav_report["inferis_payload_encrypted"] is True  # Encryption flag must report True
    assert wav_report["riff_container_check"]["has_trailing_bytes"] is False  # Clean container boundary

    out_dir = tmp_path / "out_wav"  # Folder for extracted payload
    extract_res = plugin.extract(stego_wav, out_dir, password="woc2026")  # Extract with right password
    assert Path(extract_res["extracted_file"]).read_bytes() == secret_bytes  # Bytes must match

    with pytest.raises(ValueError):  # Wrong password must raise ValueError
        plugin.extract(stego_wav, out_dir, password="wrong")  # Attempt wrong-password extraction

    tail_wav = tmp_path / "tail.wav"  # Temp path for WAV with extra bytes past RIFF end
    tail_bytes = b"RIFFTAIL12"  # 10 extra hidden bytes appended after the valid WAV container
    tail_wav.write_bytes(cover_wav.read_bytes() + tail_bytes)  # Combine valid WAV + trailing bytes
    tail_report = plugin.analyze(tail_wav)  # Run forensic check on modified WAV
    assert tail_report["riff_container_check"]["has_trailing_bytes"] is True  # Must flag appended bytes
    assert tail_report["riff_container_check"]["trailing_bytes"] == len(tail_bytes)  # Exact count (10)


def test_doc_forensics_pdf_and_analysis_only(tmp_path: Path) -> None:  # Test 11: PDF forensics
    """Verify PDF metadata, trigger, and attachment detection plus analysis-only refusal."""  # Docstring
    plugin = DocumentForensicsPlugin()  # Instantiate Document Forensics plugin directly
    pdf_path = tmp_path / "sample.pdf"  # Temp path for synthetic PDF
    writer = PdfWriter()  # Create empty pypdf writer object
    writer.add_blank_page(width=612, height=792)  # Add one standard US Letter blank page
    writer.add_metadata({"/Author": "Anirudhha", "/Title": "INFERIS Test"})  # Add Info metadata
    writer.add_attachment("note.txt", b"demo attachment")  # Attach harmless demo text file
    writer.add_open_action(JavaScript("app.alert(1);"))  # Add OpenAction JS using pypdf 7.x API
    with pdf_path.open("wb") as f:  # Open output PDF file in binary write mode
        writer.write(f)  # Save PDF to disk

    report = plugin.analyze(pdf_path)  # Run PDF forensic inspection

    assert report["document_type"] == "PDF"  # Confirm PDF handler ran
    assert report["page_count"] == 1  # Confirm 1 blank page counted
    assert report["metadata"]["Author"] == "Anirudhha"  # Confirm Info metadata extracted
    assert "/Names/JavaScript" in report["catalog_triggers"]  # Confirm JS name tree detected
    assert "/Names/EmbeddedFiles" in report["catalog_triggers"]  # Confirm embedded files tree detected    assert "/OpenAction" in report["catalog_triggers"]  # Confirm catalog trigger detected
    assert report["attachments"][0]["name"] == "note.txt"  # Confirm attachment name listed
    assert report["parse_error"] is None  # Confirm clean parse with no exceptions

    with pytest.raises(NotImplementedError):  # Embedding must remain disabled on PDF plugin
        plugin.embed(pdf_path, pdf_path, tmp_path / "out.pdf")  # Expect explicit refusal
    with pytest.raises(NotImplementedError):  # Extraction must remain disabled on PDF plugin
        plugin.extract(pdf_path, tmp_path / "out")  # Expect explicit refusal


def test_doc_forensics_docx_external_template(tmp_path: Path) -> None:  # Test 12: DOCX forensics
    """Verify DOCX metadata parsing and external template-injection detection."""  # Docstring
    plugin = DocumentForensicsPlugin()  # Instantiate Document Forensics plugin directly
    docx_path = tmp_path / "sample.docx"  # Temp path for synthetic DOCX archive
    with zipfile.ZipFile(docx_path, "w") as zf:  # Create valid OOXML ZIP container
        zf.writestr("[Content_Types].xml", "<Types/>")  # Add required OOXML content types file
        zf.writestr(  # Add core metadata XML file
            "docProps/core.xml",  # Standard OOXML core properties path
            '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            "<dc:title>INFERIS Test</dc:title><dc:creator>Anirudhha</dc:creator></cp:coreProperties>",
        )
        zf.writestr(  # Add extended application metadata XML file
            "docProps/app.xml",  # Standard OOXML app properties path
            "<Properties><Application>TestWriter</Application><Pages>1</Pages><Words>12</Words></Properties>",
        )
        zf.writestr("word/document.xml", "<document/>")  # Minimal placeholder main document XML
        zf.writestr(  # Add relationship XML referencing an external template
            "word/_rels/document.xml.rels",  # Standard OOXML relationships file
            '<Relationships><Relationship Id="rId1" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
            'Target="https://example.invalid/t.dotm" TargetMode="External"/></Relationships>',
        )

    report = plugin.analyze(docx_path)  # Run DOCX forensic inspection

    assert report["document_type"] == "DOCX (OOXML)"  # Confirm DOCX handler ran
    assert report["valid_ooxml_package"] is True  # Confirm [Content_Types].xml was found
    assert report["core_metadata"]["creator"] == "Anirudhha"  # Confirm creator extracted
    assert report["app_metadata"]["Application"] == "TestWriter"  # Confirm app name extracted
    assert len(report["external_relationships"]) == 1  # Confirm 1 external link recorded
    assert any("remote template injection" in flag for flag in report["risk_flags"])  # Confirm risk flag
    assert report["xml_parse_errors"] == "None"  # Confirm clean XML parsing


def test_cli_plugins_command(capsys: pytest.CaptureFixture[str]) -> None:  # Test 13: CLI smoke test
    """Verify 'inferis plugins --json' exits cleanly and lists all four plugins."""  # Docstring
    exit_code = main(["plugins", "--json"])  # Call CLI entrypoint directly
    captured = capsys.readouterr()  # Capture text written to stdout
    data = json.loads(captured.out)  # Parse stdout as JSON to guarantee valid formatting

    assert exit_code == 0  # Zero exit code confirms no CLI errors
    assert "Image LSB (PNG/BMP)" in data["loaded_plugins"]  # Image plugin listed
    assert "Text Zero-Width & Forensics (TXT)" in data["loaded_plugins"]  # Text plugin listed
    assert "Audio LSB (16-bit PCM WAV)" in data["loaded_plugins"]  # Audio plugin listed
    assert "Document Forensics (PDF/DOCX)" in data["loaded_plugins"]  # Document plugin listed