import re  # Regular expressions for exact keyword and URL matching in raw PDF bytes
import zipfile  # Standard library tool to inspect DOCX files (which are ZIP archives)
import xml.etree.ElementTree as ET  # Standard library XML parser for DOCX metadata and .rels files
from pathlib import Path  # Clean cross-platform file path handling
from typing import Any  # Type hints for dictionaries holding mixed value types

from pypdf import PdfReader  # Reads PDF structure, headers, metadata, and attachment info

from inferis.core.plugin_base import BasePlugin  # Mandatory blueprint every plugin inherits from

MAX_XML_BYTES = 2 * 1024 * 1024  # Cap XML reads at 2 MB so oversized archive entries cannot exhaust RAM
MAX_URLS_REPORTED = 20  # Limit displayed URLs so giant documents do not flood terminal output

PDF_KEYWORD_PATTERNS: dict[str, re.Pattern[bytes]] = {  # Compiled regexes for PDF triage keywords
    "/JavaScript": re.compile(rb"/JavaScript(?![A-Za-z0-9])"),  # Embedded JavaScript dictionary or action
    "/JS": re.compile(rb"/JS(?![A-Za-z0-9])"),  # Short form of JavaScript action (avoids matching /JSON)
    "/OpenAction": re.compile(rb"/OpenAction(?![A-Za-z0-9])"),  # Action triggered automatically on file open
    "/AA": re.compile(rb"/AA(?![A-Za-z0-9])"),  # Additional Actions triggered automatically on events
    "/Launch": re.compile(rb"/Launch(?![A-Za-z0-9])"),  # Can attempt to launch external programs/commands
    "/EmbeddedFile": re.compile(rb"/EmbeddedFile(?![A-Za-z0-9])"),  # Individual embedded file stream
    "/EmbeddedFiles": re.compile(rb"/EmbeddedFiles(?![A-Za-z0-9])"),  # Catalog tree listing attached files
    "/URI": re.compile(rb"/URI(?![A-Za-z0-9])"),  # Hyperlink / external URL action
    "/AcroForm": re.compile(rb"/AcroForm(?![A-Za-z0-9])"),  # Interactive PDF form dictionary
    "/JBIG2Decode": re.compile(rb"/JBIG2Decode(?![A-Za-z0-9])"),  # Compression filter historically abused in exploits
    "/XFA": re.compile(rb"/XFA(?![A-Za-z0-9])"),  # XML Forms Architecture payload inside PDF
    "/RichMedia": re.compile(rb"/RichMedia(?![A-Za-z0-9])"),  # Embedded multimedia/interactive content
}

URL_PATTERN = re.compile(rb"https?://[^\s<>\"'()\\\[\]]+")  # Finds plain http:// or https:// links in raw bytes
SUSPICIOUS_EXTENSIONS = (".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".bin")  # Risky archive file types


class DocumentForensicsPlugin(BasePlugin):  # Define our Document plugin inheriting from BasePlugin
    """Analysis-only forensic inspector for PDF and DOCX documents."""  # Plugin summary docstring

    name = "Document Forensics (PDF/DOCX)"  # Human-readable name displayed by 'inferis plugins'
    supported_formats = ("PDF", "DOCX")  # Tells PluginRegistry to route both PDF and DOCX files here
    supports_embedding = False  # Tells CLI this plugin is forensic analysis only (no embed/extract)

    def _parse_xml_leaf_fields(self, xml_bytes: bytes) -> dict[str, str]:  # Helper to read simple XML tag values
        """Parse an XML document and return a flat map of local tag names to text values."""  # Helper docstring
        fields: dict[str, str] = {}  # Dictionary to hold tag -> value pairs
        root = ET.fromstring(xml_bytes)  # Parse raw XML bytes into an element tree
        for elem in root.iter():  # Walk through every element inside the XML file
            if len(elem) == 0 and elem.text and elem.text.strip():  # Keep only leaf tags containing real text
                local_name = elem.tag.split("}")[-1]  # Strip '{namespace_uri}' prefix to get clean tag name
                fields[local_name] = elem.text.strip()  # Store trimmed text under its readable field name
        return fields  # Return extracted XML metadata dictionary

    def _safe_read_zip_member(self, zf: zipfile.ZipFile, member_name: str) -> bytes:  # Safe bounded ZIP reader
        """Read a ZIP member only if its uncompressed size stays under MAX_XML_BYTES."""  # Helper docstring
        info = zf.getinfo(member_name)  # Read entry metadata (including uncompressed file_size)
        if info.file_size > MAX_XML_BYTES:  # Refuse suspiciously huge XML files (basic zip-bomb guard)
            raise ValueError(f"XML entry '{member_name}' exceeds {MAX_XML_BYTES} bytes.")  # Stop cleanly
        return zf.read(member_name)  # Safe to read the bounded XML bytes into memory

    def _analyze_pdf(self, file_path: Path) -> dict[str, Any]:  # Dedicated PDF forensic inspection method
        """Perform raw-byte keyword triage and structured pypdf inspection on a PDF."""  # Method docstring
        raw_bytes = file_path.read_bytes()  # Read entire PDF as raw bytes for signature/keyword scanning
        eof_count = raw_bytes.count(b"%%EOF")  # Count EOF markers (>1 signals incremental updates/revisions)

        keyword_hits: dict[str, int] = {}  # Dictionary storing only keywords actually spotted in the PDF
        for keyword, pattern in PDF_KEYWORD_PATTERNS.items():  # Test each triage keyword regex
            count = len(pattern.findall(raw_bytes))  # Count non-overlapping occurrences in raw bytes
            if count > 0:  # Only include keywords that appeared at least once
                keyword_hits[keyword] = count  # Record keyword name and exact hit count

        raw_urls = [match.decode("utf-8", errors="ignore") for match in URL_PATTERN.findall(raw_bytes)]  # Pull URLs
        unique_urls = sorted(set(raw_urls))  # Remove duplicate URLs and sort deterministically

        risk_flags: list[str] = []  # Plain-English list of notable forensic observations found
        if eof_count > 1:  # Multiple %%EOF markers mean edits were appended after initial creation
            risk_flags.append(f"Multiple %%EOF markers ({eof_count}) suggest incremental updates.")  # Record finding
        if "/JavaScript" in keyword_hits or "/JS" in keyword_hits:  # Flag script indicators in raw bytes
            risk_flags.append("JavaScript keyword detected (/JavaScript or /JS).")  # Record finding
        if "/OpenAction" in keyword_hits or "/AA" in keyword_hits:  # Flag auto-execution triggers
            risk_flags.append("Automatic action trigger detected (/OpenAction or /AA).")  # Record finding
        if "/Launch" in keyword_hits:  # Flag executable launch capability
            risk_flags.append("External launch action keyword detected (/Launch).")  # Record finding

        pdf_header = "UNKNOWN"  # Fallback header string if structured parsing fails
        is_encrypted = False  # Default assumption before opening with pypdf
        page_count: int | None = None  # Will hold integer page count when readable
        metadata_out: dict[str, str] = {}  # Holds cleaned PDF Info dictionary fields
        has_xmp = False  # Tracks whether an XMP metadata stream exists
        catalog_triggers: list[str] = []  # Holds auto-actions or name trees found in root catalog
        attachments_info: list[dict[str, Any]] = []  # Holds attachment filenames and sizes (no content loaded)
        parse_error: str | None = None  # Stores a readable error string if pypdf fails on a malformed PDF

        try:  # Wrap structured parsing so corrupted PDFs still return raw-byte findings
            reader = PdfReader(str(file_path))  # Open PDF using pypdf's reader object
            pdf_header = reader.pdf_header  # Read opening version line (e.g., '%PDF-1.7')
            is_encrypted = bool(reader.is_encrypted)  # Check if the PDF requires decryption

            if is_encrypted:  # Avoid crashing on encrypted objects when no PDF password is supplied
                risk_flags.append("PDF is encrypted; structured pages/metadata skipped.")  # Note limitation
            else:  # Safe to read unencrypted document internals
                page_count = len(reader.pages)  # Count total pages in the document

                if reader.metadata:  # Check if standard Info metadata dictionary is present
                    for key, value in reader.metadata.items():  # Loop over every metadata field
                        clean_key = str(key).lstrip("/")  # Remove leading PDF slash (e.g., '/Author' -> 'Author')
                        metadata_out[clean_key] = str(value)  # Convert dates/objects safely into plain strings

                has_xmp = reader.xmp_metadata is not None  # Check whether separate XMP XML metadata exists

                root = reader.root_object  # Access the PDF document's root /Catalog dictionary
                if "/OpenAction" in root:  # Check catalog for an action running when opened
                    catalog_triggers.append("/OpenAction")  # Record catalog open trigger
                if "/AA" in root:  # Check catalog for additional event-driven actions
                    catalog_triggers.append("/AA")  # Record catalog additional action trigger
                if "/Names" in root:  # Check if catalog contains a /Names directory
                    names_obj = root["/Names"].get_object()  # Resolve indirect reference to actual dictionary
                    if "/JavaScript" in names_obj:  # Check for document-level named JavaScript
                        catalog_triggers.append("/Names/JavaScript")  # Record named JS tree
                    if "/EmbeddedFiles" in names_obj:  # Check for document-level embedded files
                        catalog_triggers.append("/Names/EmbeddedFiles")  # Record embedded files tree

                for att in reader.attachment_list:  # Iterate lazily instead of calling .attachments dict API
                    att_entry = {  # Record metadata only (avoids loading raw attachment bytes into RAM)
                        "name": att.name,  # Attachment filename (untrusted string, reported as text only)
                        "size_bytes": att.size,  # Uncompressed byte size reported by PDF (or None)
                    }
                    attachments_info.append(att_entry)  # Append this attachment summary to report list

                if attachments_info:  # Flag presence of embedded files inside the PDF
                    risk_flags.append(f"Embedded attachments found ({len(attachments_info)}).")  # Record finding
                if "/Names/JavaScript" in catalog_triggers and "JavaScript" not in " ".join(risk_flags):  # Catch compressed JS
                    risk_flags.append("JavaScript name tree found inside resolved PDF catalog.")  # Record finding
        except Exception as exc:  # Catch malformed PDFs or unsupported structures gracefully
            parse_error = f"{type(exc).__name__}: {exc}"  # Save error type and message for analyst review

        return {  # Return complete JSON-safe PDF forensic report
            "document_type": "PDF",  # Confirmed document handler type
            "pdf_header": pdf_header,  # Opening version header string (e.g., %PDF-1.7)
            "is_encrypted": is_encrypted,  # True if PDF encryption is enabled
            "page_count": page_count,  # Total page count (None if encrypted or unreadable)
            "eof_marker_count": eof_count,  # Count of %%EOF markers inside raw file
            "has_xmp_metadata": has_xmp,  # True if XMP metadata stream exists
            "metadata": metadata_out if metadata_out else "None found",  # Standard PDF Info dictionary values
            "catalog_triggers": catalog_triggers if catalog_triggers else "None found",  # Resolved catalog triggers
            "attachments": attachments_info if attachments_info else "None found",  # Embedded file names/sizes
            "suspicious_keywords": keyword_hits if keyword_hits else "None found",  # Raw-byte keyword counts
            "urls_found_count": len(unique_urls),  # Total unique HTTP/HTTPS links spotted in raw bytes
            "urls_sample": unique_urls[:MAX_URLS_REPORTED] if unique_urls else "None found",  # First 20 unique URLs
            "risk_flags": risk_flags if risk_flags else "None",  # Plain-English summary of notable indicators
            "parse_error": parse_error,  # None when pypdf parsed cleanly, else error details
        }

    def _analyze_docx(self, file_path: Path) -> dict[str, Any]:  # Dedicated DOCX (OOXML) forensic method
        """Inspect DOCX ZIP structure, metadata XML, macros, embedded files, and external links."""  # Docstring
        try:  # Attempt to open the file as a ZIP archive
            zf = zipfile.ZipFile(file_path, "r")  # Open DOCX archive in read-only mode
        except zipfile.BadZipFile as exc:  # Catch corrupted or fake .docx archives cleanly
            raise ValueError(f"File '{file_path.name}' is not a valid ZIP/DOCX archive.") from exc  # Stop cleanly

        with zf:  # Ensure archive closes cleanly when exiting this block
            entries = zf.namelist()  # List every internal file path stored inside the DOCX ZIP
            is_valid_ooxml = "[Content_Types].xml" in entries  # Standard OOXML packages require this root file
            has_custom_props = "docProps/custom.xml" in entries  # Checks for optional custom workflow properties

            core_props: dict[str, str] = {}  # Holds fields from docProps/core.xml
            app_props: dict[str, str] = {}  # Holds fields from docProps/app.xml
            xml_errors: list[str] = []  # Tracks any corrupted XML parts encountered

            if "docProps/core.xml" in entries:  # Inspect core metadata if present
                try:  # Guard against malformed XML or oversized entries
                    core_bytes = self._safe_read_zip_member(zf, "docProps/core.xml")  # Bounded read
                    core_props = self._parse_xml_leaf_fields(core_bytes)  # Extract creator, dates, revision, etc.
                except (ET.ParseError, ValueError) as exc:  # Handle broken core.xml safely
                    xml_errors.append(f"docProps/core.xml: {exc}")  # Record parsing issue

            if "docProps/app.xml" in entries:  # Inspect extended application metadata if present
                try:  # Guard against malformed XML or oversized entries
                    app_bytes = self._safe_read_zip_member(zf, "docProps/app.xml")  # Bounded read
                    app_props = self._parse_xml_leaf_fields(app_bytes)  # Extract Application, Pages, Words, etc.
                except (ET.ParseError, ValueError) as exc:  # Handle broken app.xml safely
                    xml_errors.append(f"docProps/app.xml: {exc}")  # Record parsing issue

            vba_macros = [name for name in entries if "vbaproject" in name.lower()]  # Detect macro containers
            embedded_objects = [  # Detect embedded binary/OLE objects inside the archive
                name for name in entries if "embeddings/" in name.lower() or "oleobject" in name.lower()
            ]
            media_files = [name for name in entries if name.lower().startswith("word/media/")]  # Embedded media list
            risky_entries = [  # Flag executable, script, or raw binary files bundled inside the DOCX
                name for name in entries if name.lower().endswith(SUSPICIOUS_EXTENSIONS)
            ]

            external_refs: list[dict[str, str]] = []  # Holds external URLs/templates found inside .rels XML files
            for entry in entries:  # Scan every internal entry looking for relationship files
                if not entry.lower().endswith(".rels"):  # Skip non-relationship files
                    continue  # Move to next archive member
                try:  # Safely parse each .rels XML file
                    rel_bytes = self._safe_read_zip_member(zf, entry)  # Bounded read
                    rel_root = ET.fromstring(rel_bytes)  # Parse relationships XML
                    for elem in rel_root.iter():  # Inspect every Relationship element
                        if elem.attrib.get("TargetMode") == "External":  # Only flag links pointing outside the file
                            rel_type = elem.attrib.get("Type", "").split("/")[-1]  # Keep short relationship label
                            external_refs.append(  # Save structured external reference record
                                {
                                    "rels_file": entry,  # Which .rels file contained this link
                                    "type": rel_type,  # Relationship type (e.g., attachedTemplate, hyperlink)
                                    "target": elem.attrib.get("Target", ""),  # External URL or file path
                                }
                            )
                except (ET.ParseError, ValueError) as exc:  # Keep scanning if one .rels file is malformed
                    xml_errors.append(f"{entry}: {exc}")  # Record parsing issue

        risk_flags: list[str] = []  # Plain-English list of notable DOCX findings
        if not is_valid_ooxml:  # Missing [Content_Types].xml is unusual for genuine OOXML files
            risk_flags.append("Missing [Content_Types].xml (unusual or non-standard DOCX package).")  # Record
        if vba_macros:  # Standard .docx normally should not hold macro containers
            risk_flags.append(f"Macro container detected: {', '.join(vba_macros)}.")  # Record
        if embedded_objects:  # Embedded OLE/binary objects can conceal secondary payloads
            risk_flags.append(f"Embedded objects detected ({len(embedded_objects)}).")  # Record
        if risky_entries:  # Flag .exe/.ps1/.js/.bin etc. bundled inside archive
            risk_flags.append(f"Executable/script/binary entries detected: {', '.join(risky_entries)}.")  # Record
        if external_refs:  # Check specifically for remote template injection vs normal hyperlinks
            has_remote_template = any(  # Look for external template references
                "template" in ref["type"].lower() or ref["target"].lower().endswith((".dotm", ".docm"))
                for ref in external_refs
            )
            if has_remote_template:  # Highlight high-risk remote template injection pattern
                risk_flags.append("External template reference detected (possible remote template injection).")
            else:  # Still note external links for analyst review
                risk_flags.append(f"External relationship targets detected ({len(external_refs)}).")  # Record

        return {  # Return complete JSON-safe DOCX forensic report
            "document_type": "DOCX (OOXML)",  # Confirmed document handler type
            "valid_ooxml_package": is_valid_ooxml,  # True if [Content_Types].xml exists
            "total_archive_entries": len(entries),  # Number of internal files inside the ZIP container
            "has_custom_properties": has_custom_props,  # True if docProps/custom.xml is present
            "core_metadata": core_props if core_props else "None found",  # Parsed docProps/core.xml values
            "app_metadata": app_props if app_props else "None found",  # Parsed docProps/app.xml values
            "vba_macro_files": vba_macros if vba_macros else "None found",  # Macro blobs spotted (if any)
            "embedded_objects": embedded_objects if embedded_objects else "None found",  # OLE/embedded items
            "media_file_count": len(media_files),  # Count of images/media stored in word/media/
            "risky_extension_entries": risky_entries if risky_entries else "None found",  # Script/binary entries
            "external_relationships": external_refs if external_refs else "None found",  # External .rels targets
            "xml_parse_errors": xml_errors if xml_errors else "None",  # Any malformed XML parts encountered
            "risk_flags": risk_flags if risk_flags else "None",  # Plain-English forensic flags
        }

    def analyze(self, file_path: Path) -> dict[str, Any]:  # Mandatory BasePlugin forensic entry point
        """Route to PDF or DOCX inspection based on raw magic bytes."""  # Method docstring
        with file_path.open("rb") as f:  # Read just the opening header bytes
            header = f.read(8)  # Enough to distinguish '%PDF-' from ZIP 'PK\x03\x04'
        if header.startswith(b"%PDF-"):  # Match PDF magic signature
            return self._analyze_pdf(file_path)  # Run PDF forensic inspection
        if header.startswith(b"PK\x03\x04"):  # Match ZIP/OOXML magic signature
            return self._analyze_docx(file_path)  # Run DOCX forensic inspection
        raise ValueError(f"Unsupported document signature for '{file_path.name}'.")  # Reject mismatched files

    def embed(  # Required BasePlugin method stub (analysis-only plugin)
        self,  # Reference to this plugin instance
        carrier_path: Path,  # Unused carrier path parameter matching BasePlugin
        payload_path: Path,  # Unused payload path parameter matching BasePlugin
        output_path: Path,  # Unused output path parameter matching BasePlugin
        password: str | None = None,  # Unused password parameter matching BasePlugin
        encrypt: bool = False,  # Unused encrypt flag matching BasePlugin
    ) -> dict[str, Any]:  # Return type matching BasePlugin
        """Embedding is intentionally disabled for document forensics."""  # Docstring
        raise NotImplementedError("DocumentForensicsPlugin supports analysis only.")  # Clean refusal

    def extract(  # Required BasePlugin method stub (analysis-only plugin)
        self,  # Reference to this plugin instance
        carrier_path: Path,  # Unused carrier path parameter matching BasePlugin
        output_dir: Path,  # Unused output dir parameter matching BasePlugin
        password: str | None = None,  # Unused password parameter matching BasePlugin
    ) -> dict[str, Any]:  # Return type matching BasePlugin
        """Extraction is intentionally disabled for document forensics."""  # Docstring
        raise NotImplementedError("DocumentForensicsPlugin supports analysis only.")  # Clean refusal