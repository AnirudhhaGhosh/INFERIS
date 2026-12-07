# INFERIS
### A Multi-Format Steganography and Digital Forensics Toolkit

INFERIS is a Python-based command-line project focused on analysing digital files and detecting, embedding, and extracting hidden information through steganography techniques.

The project aims to provide a modular architecture in which different file formats can be handled through independent plugins.

## Planned Features

- **File Identification:** Identify supported file formats using file signatures and content rather than relying only on file extensions.
- **Image Forensics:** Analyse image metadata, pixel statistics, colour channels, bit planes and least significant bit (LSB) patterns.
- **Image Steganography:** Embed and extract hidden payloads in PNG and BMP images using LSB techniques.
- **Text Steganography:** Explore zero-width Unicode characters and unusual whitespace for hiding and recovering text.
- **Plugin Architecture:** Support format-specific analysis, embedding and extraction through independent modules.

## Planned Technology

- Python
- Pillow
- Cryptography
- Pytest

## Project Status


The project is currently in its initial setup and planning stage. Features will be implemented and tested incrementally, beginning with image and plain-text formats.

## Project Goals

- Build a modular and maintainable toolkit.
- Understand practical steganography and digital forensics techniques.
- Test the reliability of embedding and extraction operations.
- Document the implementation and provide reproducible examples.

---

*Developed as a Winter of Code 9.0 project under the Information Security division, IIT (ISM) Dhanbad.*
