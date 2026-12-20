# INFERIS

**Modular Digital Forensics & Steganography CLI**  
Built for **Winter of Code 9.0 | CyberLabs – Information Security Division (Problem Statement 2)**.

INFERIS separates a format-agnostic forensic **core engine** from dynamically discovered **format plugins**. Adding support for a new file type only requires dropping a `BasePlugin` subclass into `inferis/plugins/`—no edits to the core engine are needed.

---

## Current Status (Mid-Evaluation)

- **Dynamic Plugin Architecture:** `BasePlugin` abstract interface (`plugin_base.py`) and automatic plugin discovery via `pkgutil` + `importlib` (`registry.py`).
- **Format-Blind Forensics:** Magic-byte format identification, spoofed extension mismatch alerts, and appended EOF trailing-data detection (e.g., PNG `IEND`) (`detector.py`).
- **Authenticated Encryption & Scattering:** PBKDF2-HMAC-SHA256 key derivation, AES-256-GCM authenticated encryption, and CSPRNG bit scattering via SHAKE-256 + partial Fisher-Yates shuffle (`crypto.py`).
- **Shared Payload Framing:** 26-byte `INFR` preamble (version, flags, 16-byte salt, body length), filename sanitization against path traversal, and CRC32 integrity checks (`framing.py`).
- **Plugin #1 — Image LSB (`image_lsb.py`):** PNG/BMP metadata inspection, RGB channel and LSB transition statistics, `INFR` signature detection, and scattered RGB LSB embed/extract.
- **Plugin #2 — Text Zero-Width (`text_zwc.py`):** Zero-width character, Cyrillic homoglyph, and trailing-whitespace forensics, plus invisible Unicode (`\u200b` / `\u200c`) embed/extract with CSPRNG bit permutation.
- **Plugin #3 — Audio WAV (`audio_wav.py`):** 16-bit uncompressed PCM WAV forensics (RMS, peak, clipping, silence ratio, LSB transition rate, RIFF container tail check) plus scattered LSB embed/extract with SNR reporting.
- **Plugin #4 — Document Forensics (`doc_forensics.py`):** Analysis-only forensic inspection for PDF (raw keyword triage, `%%EOF` count, URLs, metadata, catalog triggers, lazy `attachment_list` scanning) and DOCX (OOXML XML metadata, macros, embedded objects, risky extensions, external `.rels` template-injection checks).
- **CLI & Automated Tests:** `argparse` CLI (`plugins`, `analyze`, `embed`, `extract`) with optional `--json` output, verified by 13 `pytest` tests.

---

## Project Structure

```text
INFERIS/
├── pyproject.toml           # pytest configuration (testpaths = ["tests"])
├── requirements.txt         # Python dependencies
├── inferis/
│   ├── __main__.py          # Entry point for 'python -m inferis'
│   ├── cli.py               # argparse CLI (plugins, analyze, embed, extract)
│   ├── core/
│   │   ├── plugin_base.py   # BasePlugin ABC interface
│   │   ├── registry.py      # Dynamic pkgutil/importlib plugin loader
│   │   ├── detector.py      # Magic-byte, mismatch, and EOF detection
│   │   ├── crypto.py        # PBKDF2 + AES-256-GCM + CSPRNG scattering
│   │   └── framing.py       # 26-byte INFR preamble, filename safety, CRC32
│   └── plugins/
│       ├── image_lsb.py     # PNG/BMP forensics & RGB LSB steganography
│       ├── text_zwc.py      # TXT forensics & zero-width steganography
│       ├── audio_wav.py     # 16-bit PCM WAV forensics & LSB steganography
│       └── doc_forensics.py # PDF/DOCX analysis-only document forensics
└── tests/
    └── test_inferis.py      # Automated pytest suite (13 tests)
```

---

## Setup (Windows PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

*(If PowerShell blocks script activation, run `Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser` once first.)*

---

## Usage Examples

```powershell
# List all dynamically discovered plugins and formats
python -m inferis plugins

# Forensic inspection (add --json for machine-readable output)
python -m inferis analyze samples\stego.png
python -m inferis analyze samples\test_doc.pdf --json
python -m inferis analyze samples\test_doc.docx --json

# Image (PNG/BMP) embed & extract
python -m inferis embed samples\cover.png samples\secret.txt samples\stego.png -p mypassword -e
python -m inferis extract samples\stego.png samples\extracted -p mypassword

# Text (UTF-8 TXT) embed & extract
python -m inferis embed samples\cover.txt samples\secret.txt samples\stego.txt -p mypassword -e
python -m inferis extract samples\stego.txt samples\extracted_txt -p mypassword

# Audio (16-bit PCM WAV) embed & extract
python -m inferis embed samples\cover.wav samples\secret.txt samples\stego.wav -p mypassword -e
python -m inferis extract samples\stego.wav samples\extracted_wav -p mypassword
```

---

## Running Tests

```powershell
python -m pytest -v
```