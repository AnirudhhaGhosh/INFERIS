import argparse
import json
import sys
from pathlib import Path
from typing import Any

from inferis.core.detector import detect_format, inspect_file
from inferis.core.registry import PluginRegistry


def _print_result(data: dict[str, Any], as_json: bool) -> None:
    """Print command output as formatted JSON or clean human-readable text."""
    if as_json:
        print(json.dumps(data, indent=2))
        return

    for key, value in data.items():
        label = key.replace("_", " ").title()
        if isinstance(value, dict):
            print(f"\n[{label}]")
            for sub_key, sub_val in value.items():
                sub_label = sub_key.replace("_", " ").title()
                print(f"  {sub_label}: {sub_val}")
        else:
            print(f"{label}: {value}")


def handle_plugins(registry: PluginRegistry, as_json: bool) -> int:
    """List all dynamically discovered plugins and supported formats."""
    result = {
        "loaded_plugins": registry.list_plugins(),
        "supported_formats": registry.supported_formats(),
    }
    _print_result(result, as_json)
    return 0


def handle_analyze(args: argparse.Namespace, registry: PluginRegistry) -> int:
    """Run core magic-byte forensics plus any matching format plugin."""
    target = Path(args.file)
    core_report = inspect_file(target)
    detected_format = core_report["detected_format"]

    plugin = registry.get_plugin(detected_format)
    if plugin:
        plugin_report = plugin.analyze(target)
        plugin_name = plugin.name
    else:
        plugin_report = {"status": f"No plugin registered for format '{detected_format}'."}
        plugin_name = None

    report = {
        "core_forensics": core_report,
        "plugin_used": plugin_name or "None",
        "plugin_analysis": plugin_report,
    }
    _print_result(report, args.json)
    return 0


def handle_embed(args: argparse.Namespace, registry: PluginRegistry) -> int:
    """Hide a payload inside a carrier file using the appropriate format plugin."""
    carrier = Path(args.carrier)
    payload = Path(args.payload)
    output = Path(args.output)

    if not carrier.is_file():
        raise FileNotFoundError(f"Carrier file not found: {carrier}")
    if not payload.is_file():
        raise FileNotFoundError(f"Payload file not found: {payload}")
    if args.encrypt and not args.password:
        raise ValueError("Encryption requires --password.")

    detected_format = detect_format(carrier)
    plugin = registry.get_plugin(detected_format)
    if not plugin:
        raise ValueError(f"No plugin available for detected format '{detected_format}'.")
    if not plugin.supports_embedding:
        raise ValueError(f"Plugin '{plugin.name}' supports analysis only (embedding disabled).")

    result = plugin.embed(
        carrier_path=carrier,
        payload_path=payload,
        output_path=output,
        password=args.password,
        encrypt=args.encrypt,
    )
    _print_result(result, args.json)
    return 0


def handle_extract(args: argparse.Namespace, registry: PluginRegistry) -> int:
    """Recover a hidden payload from a carrier file."""
    carrier = Path(args.carrier)
    output_dir = Path(args.output_dir)

    if not carrier.is_file():
        raise FileNotFoundError(f"Carrier file not found: {carrier}")

    output_dir.mkdir(parents=True, exist_ok=True)
    detected_format = detect_format(carrier)
    plugin = registry.get_plugin(detected_format)
    if not plugin:
        raise ValueError(f"No plugin available for detected format '{detected_format}'.")
    if not plugin.supports_embedding:
        raise ValueError(f"Plugin '{plugin.name}' does not support payload extraction.")

    result = plugin.extract(
        carrier_path=carrier,
        output_dir=output_dir,
        password=args.password,
    )
    _print_result(result, args.json)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Construct the INFERIS CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="inferis",
        description="INFERIS: Modular Digital Forensics & Steganography CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # plugins command
    p_plugins = subparsers.add_parser("plugins", help="List discovered plugins and formats")
    p_plugins.add_argument("--json", action="store_true", help="Output result as JSON")

    # analyze command
    p_analyze = subparsers.add_parser("analyze", help="Inspect a file for forensic anomalies")
    p_analyze.add_argument("file", help="Path to the file to analyze")
    p_analyze.add_argument("--json", action="store_true", help="Output result as JSON")

    # embed command
    p_embed = subparsers.add_parser("embed", help="Embed a payload into a carrier file")
    p_embed.add_argument("carrier", help="Path to the carrier file")
    p_embed.add_argument("payload", help="Path to the secret payload file")
    p_embed.add_argument("output", help="Path to save the stego output file")
    p_embed.add_argument("-p", "--password", default=None, help="Password for encryption/scattering")
    p_embed.add_argument("-e", "--encrypt", action="store_true", help="Encrypt payload with AES-256-GCM")
    p_embed.add_argument("--json", action="store_true", help="Output result as JSON")

    # extract command
    p_extract = subparsers.add_parser("extract", help="Extract a hidden payload from a carrier file")
    p_extract.add_argument("carrier", help="Path to the stego carrier file")
    p_extract.add_argument("output_dir", help="Directory to save the extracted payload")
    p_extract.add_argument("-p", "--password", default=None, help="Password if payload is encrypted/scattered")
    p_extract.add_argument("--json", action="store_true", help="Output result as JSON")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    registry = PluginRegistry()

    try:
        if args.command == "plugins":
            return handle_plugins(registry, args.json)
        if args.command == "analyze":
            return handle_analyze(args, registry)
        if args.command == "embed":
            return handle_embed(args, registry)
        if args.command == "extract":
            return handle_extract(args, registry)
        parser.print_help()
        return 1
    except (FileNotFoundError, ValueError, NotImplementedError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1