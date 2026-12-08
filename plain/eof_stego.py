"""EOF-append steganography tool for hiding arbitrary files in any carrier file.

Appends one or more payload files (any extension) after the end of a carrier
file (any extension such as .png, .jpg, .mp4, .pdf, etc.) along with a compact
binary manifest and an O(1)-seekable EOF trailer.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
from typing import BinaryIO, Sequence

MAGIC_START = b"EOFSTEG1"
MAGIC_END = b"1GETSFOE"
FORMAT_VERSION = 1
CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming buffer

# Header: magic_start (8B), version (uint16), file_count (uint32)
HEADER_STRUCT = struct.Struct(">8sHI")
# Entry: name_len (uint16), data_size (uint64)
ENTRY_STRUCT = struct.Struct(">HQ")
# Footer: payload_size (uint64), magic_end (8B)
FOOTER_STRUCT = struct.Struct(">Q8s")


@dataclass(frozen=True)
class PayloadEntry:
    """Metadata for a single hidden file stored inside a carrier."""

    filename: str
    size: int
    data_offset: int


def _copy_exact(src: BinaryIO, dst: BinaryIO, expected_bytes: int) -> None:
    """Stream exactly `expected_bytes` from `src` to `dst` in fixed chunks."""
    remaining = expected_bytes
    while remaining > 0:
        chunk = src.read(min(CHUNK_SIZE, remaining))
        if not chunk:
            raise EOFError(
                f"Unexpected end of stream: {remaining} byte(s) remaining."
            )
        dst.write(chunk)
        remaining -= len(chunk)


def _sanitize_filename(raw_name: str) -> str:
    """Return a safe basename, rejecting empty or traversal names."""
    name = Path(raw_name).name
    if not name or name in {".", ".."}:
        raise ValueError(f"Invalid hidden filename: {raw_name!r}")
    return name


def _validate_inputs(carrier_path: Path, payload_paths: Sequence[Path]) -> list[Path]:
    """Validate carrier and payload paths and ensure unique payload basenames."""
    if not carrier_path.is_file():
        raise FileNotFoundError(f"Carrier file not found: {carrier_path}")
    if not payload_paths:
        raise ValueError("At least one payload file must be provided.")

    resolved_payloads: list[Path] = []
    seen_names: set[str] = set()

    for path in payload_paths:
        if not path.is_file():
            raise FileNotFoundError(f"Payload file not found: {path}")
        if path.name in seen_names:
            raise ValueError(
                f"Duplicate payload filename {path.name!r}; filenames must be unique."
            )
        name_bytes = path.name.encode("utf-8")
        if len(name_bytes) > 0xFFFF:
            raise ValueError(f"Filename too long (>65535 bytes): {path.name}")
        seen_names.add(path.name)
        resolved_payloads.append(path)

    return resolved_payloads


def hide_files(
    carrier_path: Path | str,
    output_path: Path | str,
    payload_paths: Sequence[Path | str],
) -> int:
    """Hide one or more files of any extension inside any carrier file.

    Returns the total number of bytes written to `output_path`.
    """
    carrier = Path(carrier_path)
    output = Path(output_path)
    payloads = _validate_inputs(carrier, [Path(p) for p in payload_paths])

    output.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".eofstego_", dir=output.parent)
    tmp_path = Path(tmp_name)

    try:
        with os.fdopen(fd, "wb") as dst:
            with carrier.open("rb") as src_carrier:
                shutil.copyfileobj(src_carrier, dst, length=CHUNK_SIZE)

            payload_start = dst.tell()
            dst.write(HEADER_STRUCT.pack(MAGIC_START, FORMAT_VERSION, len(payloads)))

            for payload in payloads:
                name_bytes = payload.name.encode("utf-8")
                data_size = payload.stat().st_size
                dst.write(ENTRY_STRUCT.pack(len(name_bytes), data_size))
                dst.write(name_bytes)
                with payload.open("rb") as src_payload:
                    _copy_exact(src_payload, dst, data_size)

            payload_size = dst.tell() - payload_start
            dst.write(FOOTER_STRUCT.pack(payload_size, MAGIC_END))
            total_written = dst.tell()

        os.replace(tmp_path, output)
        return total_written
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def read_manifest(stego_path: Path | str) -> list[PayloadEntry]:
    """Read hidden file metadata in O(1) seek time from the EOF trailer."""
    stego = Path(stego_path)
    if not stego.is_file():
        raise FileNotFoundError(f"File not found: {stego}")

    file_size = stego.stat().st_size
    min_size = HEADER_STRUCT.size + FOOTER_STRUCT.size
    if file_size < min_size:
        raise ValueError("No EOF-hidden payload found (file too small).")

    with stego.open("rb") as fp:
        fp.seek(file_size - FOOTER_STRUCT.size, os.SEEK_SET)
        payload_size, magic_end = FOOTER_STRUCT.unpack(fp.read(FOOTER_STRUCT.size))
        if magic_end != MAGIC_END:
            raise ValueError("No EOF-hidden payload found (missing trailer magic).")

        payload_end = file_size - FOOTER_STRUCT.size
        if payload_size < HEADER_STRUCT.size or payload_size > payload_end:
            raise ValueError("Corrupted EOF payload size in trailer.")

        payload_start = payload_end - payload_size
        fp.seek(payload_start, os.SEEK_SET)
        magic_start, version, file_count = HEADER_STRUCT.unpack(
            fp.read(HEADER_STRUCT.size)
        )
        if magic_start != MAGIC_START:
            raise ValueError("Corrupted EOF payload (missing start magic).")
        if version != FORMAT_VERSION:
            raise ValueError(f"Unsupported EOF payload version: {version}")

        entries: list[PayloadEntry] = []
        for _ in range(file_count):
            if fp.tell() + ENTRY_STRUCT.size > payload_end:
                raise ValueError("Corrupted EOF payload (truncated entry header).")

            name_len, data_size = ENTRY_STRUCT.unpack(fp.read(ENTRY_STRUCT.size))
            if fp.tell() + name_len + data_size > payload_end:
                raise ValueError("Corrupted EOF payload (entry exceeds bounds).")

            raw_name = fp.read(name_len).decode("utf-8")
            filename = _sanitize_filename(raw_name)
            data_offset = fp.tell()
            entries.append(
                PayloadEntry(filename=filename, size=data_size, data_offset=data_offset)
            )
            fp.seek(data_size, os.SEEK_CUR)

        if fp.tell() != payload_end:
            raise ValueError("Corrupted EOF payload (unexpected trailing bytes).")

    return entries


def extract_files(
    stego_path: Path | str,
    output_dir: Path | str = ".",
    overwrite: bool = False,
) -> list[Path]:
    """Extract all hidden files from `stego_path` into `output_dir`."""
    stego = Path(stego_path)
    out_dir = Path(output_dir)
    entries = read_manifest(stego)

    out_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []

    with stego.open("rb") as src:
        for entry in entries:
            target = out_dir / entry.filename
            if target.exists() and not overwrite:
                raise FileExistsError(
                    f"Target already exists (use --overwrite): {target}"
                )

            src.seek(entry.data_offset, os.SEEK_SET)
            with target.open("wb") as dst:
                _copy_exact(src, dst, entry.size)
            extracted.append(target)

    return extracted


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Hide or extract files of any extension inside any carrier file via EOF append."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    hide_cmd = subparsers.add_parser(
        "hide", help="Append one or more files after a carrier file."
    )
    hide_cmd.add_argument("carrier", type=Path, help="Carrier file (any extension).")
    hide_cmd.add_argument("output", type=Path, help="Output stego file path.")
    hide_cmd.add_argument(
        "payloads",
        nargs="+",
        type=Path,
        help="One or more payload files to hide (any extensions).",
    )

    list_cmd = subparsers.add_parser(
        "list", help="Inspect hidden files inside a carrier without extracting."
    )
    list_cmd.add_argument("stego", type=Path, help="Stego file to inspect.")

    extract_cmd = subparsers.add_parser(
        "extract", help="Extract all hidden files from a stego file."
    )
    extract_cmd.add_argument("stego", type=Path, help="Stego file to extract from.")
    extract_cmd.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("extracted"),
        help="Directory to write extracted files (default: ./extracted).",
    )
    extract_cmd.add_argument(
        "--overwrite",
        action="store_true",
        help="Overwrite existing files in the output directory.",
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "hide":
            total_bytes = hide_files(args.carrier, args.output, args.payloads)
            print(
                f"Hidden {len(args.payloads)} file(s) in {args.output} "
                f"({total_bytes:,} bytes total)."
            )
        elif args.command == "list":
            entries = read_manifest(args.stego)
            print(f"Found {len(entries)} hidden file(s) in {args.stego}:")
            for entry in entries:
                ext = Path(entry.filename).suffix or "<none>"
                print(f"  - {entry.filename} ({entry.size:,} bytes, ext={ext})")
        elif args.command == "extract":
            extracted = extract_files(
                args.stego, args.output_dir, overwrite=args.overwrite
            )
            print(f"Extracted {len(extracted)} file(s) to {args.output_dir}:")
            for path in extracted:
                print(f"  - {path}")
    except (OSError, ValueError, EOFError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
