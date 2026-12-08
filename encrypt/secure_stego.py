"""Content-adaptive, authenticated-encrypted PNG steganography.

Hides secret text messages or arbitrary files exclusively inside high-texture
("messy") pixels of an image—leaving smooth/plain regions like sky untouched—
protected by 4 defense layers:
  1. MSB-invariant multi-channel texture masking (Sobel + local 3x3 std dev).
  2. Zlib compression + random noise padding + zero plaintext signatures.
  3. Scrypt memory-hard KDF + HKDF key separation + AES-256-GCM encryption.
  4. ChaCha20-seeded pseudo-random channel scattering + constrained +-1 LSB matching.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import getpass
import hashlib
import os
from pathlib import Path
import struct
import sys
from typing import Sequence
import zlib

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
import numpy as np
from PIL import Image
from scipy import ndimage

# --- Cryptographic & Steganographic Parameters ---
SALT_LEN = 16
NONCE_LEN = 12
PROLOGUE_BYTES = SALT_LEN + NONCE_LEN  # 28 bytes = 224 bits
PROLOGUE_BITS = PROLOGUE_BYTES * 8
STAGE_B_HDR_BYTES = 5  # 4-byte ciphertext length + 1-byte flags
STAGE_B_HDR_BITS = STAGE_B_HDR_BYTES * 8

SCRYPT_N = 2**15  # 32,768 iterations (memory-hard against GPU brute force)
SCRYPT_R = 8
SCRYPT_P = 1

MIN_COMPLEXITY_SCORE = 25.0
MESSY_PERCENTILE = 55.0  # Keep top 45% messiest pixels above MIN_COMPLEXITY_SCORE

KIND_TEXT = 1
KIND_FILES = 2


@dataclass(frozen=True)
class EmbedStats:
    """Summary returned after hiding data inside an image."""

    output_path: Path
    image_size: tuple[int, int]
    messy_pixels: int
    total_pixels: int
    bits_per_channel: int
    ciphertext_bytes: int
    capacity_bytes: int


def _derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes, bytes]:
    """Derive independent encryption, permutation, and header-mask keys."""
    scrypt = Scrypt(
        salt=salt,
        length=32,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
    )
    master_key = scrypt.derive(password.encode("utf-8"))

    enc_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"secure-stego-aes256gcm",
    ).derive(master_key)

    perm_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"secure-stego-chacha-perm",
    ).derive(master_key)

    hdr_mask = HKDF(
        algorithm=hashes.SHA256(),
        length=STAGE_B_HDR_BYTES,
        salt=salt,
        info=b"secure-stego-hdr-mask",
    ).derive(master_key)

    return enc_key, perm_key, hdr_mask


def _compute_complexity_map(arr: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Compute MSB-invariant texture score from the top 5 bits (arr & 0xF8).

    Clearing the lowest 3 bits guarantees the encoder and decoder derive the
    exact same messy-pixel mask after 1-bit or 2-bit LSB embedding.
    """
    msb = arr & 0xF8
    msb_f = msb.astype(np.float32)

    grad_sum = np.zeros(msb_f.shape[:2], dtype=np.float32)
    std_sum = np.zeros(msb_f.shape[:2], dtype=np.float32)

    for ch_idx in range(3):
        ch = msb_f[:, :, ch_idx]
        gx = ndimage.sobel(ch, axis=1)
        gy = ndimage.sobel(ch, axis=0)
        grad_sum += np.hypot(gx, gy)

        mean = ndimage.uniform_filter(ch, size=3)
        mean_sq = ndimage.uniform_filter(ch * ch, size=3)
        std_sum += np.sqrt(np.maximum(0.0, mean_sq - mean * mean))

    return grad_sum + 2.0 * std_sum, msb


def _select_messy_channels(arr: np.ndarray) -> tuple[np.ndarray, bytes, int]:
    """Return 1D flat channel indices for messy pixels and MSB digest."""
    score, msb = _compute_complexity_map(arr)
    threshold = max(MIN_COMPLEXITY_SCORE, float(np.percentile(score, MESSY_PERCENTILE)))
    messy_mask = score >= threshold
    messy_pixel_count = int(messy_mask.sum())

    if messy_pixel_count == 0:
        raise ValueError(
            "Carrier image has no sufficiently textured/messy pixels to hide data safely."
        )

    pixel_indices = np.flatnonzero(messy_mask.reshape(-1))
    # Expand each selected pixel index p into RGB channel indices: 3p, 3p+1, 3p+2
    channels = (pixel_indices[:, None] * 3 + np.arange(3)[None, :]).reshape(-1)

    h, w, _ = arr.shape
    msb_digest = hashlib.sha256(
        struct.pack(">II", h, w) + msb.tobytes()
    ).digest()
    return channels, msb_digest, messy_pixel_count


def _chacha_stream(key32: bytes, nbytes: int) -> bytes:
    """Generate `nbytes` of deterministic cryptographic keystream via ChaCha20."""
    cipher = Cipher(algorithms.ChaCha20(key32, b"\x00" * 16), mode=None)
    enc = cipher.encryptor()
    return enc.update(b"\x00" * nbytes) + enc.finalize()


def _select_prologue_slots(
    messy_channels: np.ndarray, msb_digest: bytes
) -> tuple[np.ndarray, np.ndarray]:
    """Pick 224 pseudo-random messy channels for salt+nonce and return the rest."""
    total = len(messy_channels)
    if total <= PROLOGUE_BITS + STAGE_B_HDR_BITS + 128:
        raise ValueError("Carrier image lacks enough messy pixels for stego headers.")

    stream = _chacha_stream(msb_digest, PROLOGUE_BITS * 16)
    chosen_pos: list[int] = []
    used: set[int] = set()
    offset = 0

    while len(chosen_pos) < PROLOGUE_BITS:
        if offset + 8 > len(stream):
            # Fallback extension if collisions ever occur (extremely rare)
            extra_seed = hashlib.sha256(msb_digest + offset.to_bytes(4, "big")).digest()
            stream = _chacha_stream(extra_seed, PROLOGUE_BITS * 8)
            offset = 0
        val = int.from_bytes(stream[offset : offset + 8], "big") % total
        offset += 8
        if val not in used:
            used.add(val)
            chosen_pos.append(val)

    mask = np.ones(total, dtype=bool)
    mask[chosen_pos] = False
    prologue_channels = messy_channels[np.array(chosen_pos, dtype=np.int64)]
    remaining_channels = messy_channels[mask]
    return prologue_channels, remaining_channels


def _permute_channels(channels: np.ndarray, perm_key: bytes) -> np.ndarray:
    """Cryptographically shuffle channel indices using a ChaCha20 keystream."""
    rand_bytes = _chacha_stream(perm_key, len(channels) * 8)
    sort_keys = np.frombuffer(rand_bytes, dtype=np.uint64)
    order = np.argsort(sort_keys, kind="stable")
    return channels[order]


def _embed_1bit_lsb_matching(
    flat: np.ndarray, target_channels: np.ndarray, payload_bytes: bytes
) -> None:
    """Embed bits into LSB using constrained +-1 matching within [v & 0xF8, +7]."""
    bits = np.unpackbits(np.frombuffer(payload_bytes, dtype=np.uint8))
    if len(bits) > len(target_channels):
        raise ValueError("Internal capacity error during 1-bit embedding.")

    idx = target_channels[: len(bits)]
    vals = flat[idx].astype(np.int16)
    mismatch = (vals & 1) != bits

    if not np.any(mismatch):
        return

    m_vals = vals[mismatch]
    rem = m_vals & 7
    rand_signs = np.frombuffer(os.urandom(len(m_vals)), dtype=np.uint8) & 1
    deltas = np.where(rand_signs == 1, 1, -1)

    # Keep modified values strictly inside the 8-value bucket (v & 0xF8)
    deltas = np.where(rem == 0, 1, deltas)
    deltas = np.where(rem == 7, -1, deltas)

    vals[mismatch] = m_vals + deltas
    flat[idx] = vals.astype(np.uint8)


def _embed_2bit_lsb(
    flat: np.ndarray, target_channels: np.ndarray, payload_bytes: bytes
) -> None:
    """Embed 2 bits per channel while keeping (v & 0xF8) strictly invariant."""
    bits = np.unpackbits(np.frombuffer(payload_bytes, dtype=np.uint8))
    pairs = (bits[0::2] << 1) | bits[1::2]
    if len(pairs) > len(target_channels):
        raise ValueError("Internal capacity error during 2-bit embedding.")

    idx = target_channels[: len(pairs)]
    vals = flat[idx].astype(np.int16)
    mismatch = (vals & 3) != pairs

    if not np.any(mismatch):
        return

    m_vals = vals[mismatch]
    m_pairs = pairs[mismatch].astype(np.int16)
    base = m_vals & 0xF8
    cand0 = base | m_pairs
    cand1 = cand0 + 4

    # Pick the candidate inside [base, base+7] closest to original intensity
    vals[mismatch] = np.where(
        np.abs(m_vals - cand0) <= np.abs(m_vals - cand1), cand0, cand1
    )
    flat[idx] = vals.astype(np.uint8)


def _extract_1bit(flat: np.ndarray, target_channels: np.ndarray, nbytes: int) -> bytes:
    """Extract `nbytes` from 1-LSB of `target_channels`."""
    nbits = nbytes * 8
    bits = (flat[target_channels[:nbits]] & 1).astype(np.uint8)
    return np.packbits(bits).tobytes()


def _extract_2bit(flat: np.ndarray, target_channels: np.ndarray, nbytes: int) -> bytes:
    """Extract `nbytes` from 2-LSB of `target_channels`."""
    n_pairs = nbytes * 4
    pairs = (flat[target_channels[:n_pairs]] & 3).astype(np.uint8)
    bits = np.empty(n_pairs * 2, dtype=np.uint8)
    bits[0::2] = (pairs >> 1) & 1
    bits[1::2] = pairs & 1
    return np.packbits(bits).tobytes()


def _pack_text_payload(message: str) -> bytes:
    """Serialize, pad, and compress a UTF-8 text message."""
    msg_bytes = message.encode("utf-8")
    pad_len = int.from_bytes(os.urandom(1), "big") % 64 + 16
    raw = (
        struct.pack(">BI", KIND_TEXT, len(msg_bytes))
        + msg_bytes
        + struct.pack(">H", pad_len)
        + os.urandom(pad_len)
    )
    return zlib.compress(raw, level=9)


def _pack_files_payload(file_paths: Sequence[Path]) -> bytes:
    """Serialize, pad, and compress one or more arbitrary files."""
    if not file_paths:
        raise ValueError("At least one file must be provided.")

    seen: set[str] = set()
    parts = [struct.pack(">BI", KIND_FILES, len(file_paths))]

    for path in file_paths:
        if not path.is_file():
            raise FileNotFoundError(f"Input file not found: {path}")
        if path.name in seen:
            raise ValueError(f"Duplicate filename {path.name!r}; names must be unique.")
        seen.add(path.name)

        name_bytes = path.name.encode("utf-8")
        data = path.read_bytes()
        parts.append(struct.pack(">HQ", len(name_bytes), len(data)))
        parts.append(name_bytes)
        parts.append(data)

    pad_len = int.from_bytes(os.urandom(1), "big") % 64 + 16
    parts.append(struct.pack(">H", pad_len))
    parts.append(os.urandom(pad_len))
    return zlib.compress(b"".join(parts), level=9)


def _unpack_payload(compressed: bytes) -> tuple[int, str | list[tuple[str, bytes]]]:
    """Decompress and parse a decrypted payload."""
    raw = zlib.decompress(compressed)
    kind = raw[0]
    pos = 1

    if kind == KIND_TEXT:
        (msg_len,) = struct.unpack_from(">I", raw, pos)
        pos += 4
        text = raw[pos : pos + msg_len].decode("utf-8")
        return KIND_TEXT, text

    if kind == KIND_FILES:
        (file_count,) = struct.unpack_from(">I", raw, pos)
        pos += 4
        files: list[tuple[str, bytes]] = []
        for _ in range(file_count):
            name_len, data_len = struct.unpack_from(">HQ", raw, pos)
            pos += 10
            raw_name = raw[pos : pos + name_len].decode("utf-8")
            pos += name_len
            safe_name = Path(raw_name).name
            if not safe_name or safe_name in {".", ".."}:
                raise ValueError(f"Invalid filename in payload: {raw_name!r}")
            data = raw[pos : pos + data_len]
            if len(data) != data_len:
                raise ValueError("Truncated file payload.")
            pos += data_len
            files.append((safe_name, data))
        return KIND_FILES, files

    raise ValueError(f"Unknown payload type: {kind}")


def hide_secret(
    carrier_path: Path | str,
    output_path: Path | str,
    password: str,
    *,
    message: str | None = None,
    files: Sequence[Path | str] | None = None,
    bits: str = "auto",
) -> EmbedStats:
    """Encrypt and scatter a message or files inside messy pixels of `carrier_path`."""
    if (message is None) == (not files):
        raise ValueError("Provide either `message` or `files`, not both.")
    if not password:
        raise ValueError("A non-empty password is required.")

    carrier = Path(carrier_path)
    output = Path(output_path)
    if not carrier.is_file():
        raise FileNotFoundError(f"Carrier image not found: {carrier}")

    with Image.open(carrier) as img:
        rgb = img.convert("RGB")
        arr = np.array(rgb, dtype=np.uint8)

    h, w, _ = arr.shape
    messy_channels, msb_digest, messy_pixel_count = _select_messy_channels(arr)
    prologue_channels, remaining_channels = _select_prologue_slots(
        messy_channels, msb_digest
    )

    compressed = (
        _pack_text_payload(message)
        if message is not None
        else _pack_files_payload([Path(p) for p in files or ()])
    )

    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    enc_key, perm_key, hdr_mask = _derive_keys(password, salt)

    data_slots = len(remaining_channels) - STAGE_B_HDR_BITS
    cap_1bit = data_slots // 8
    cap_2bit = data_slots // 4

    # Encrypt once? Note AAD binds `bits_per_channel` via masked_hdr so pick bits first!
    # AES-256-GCM ciphertext length = len(compressed) + 16-byte auth tag.
    ciphertext_len = len(compressed) + 16

    if bits == "auto":
        chosen_bits = 1 if ciphertext_len <= cap_1bit else 2
    elif bits in {"1", "2"}:
        chosen_bits = int(bits)
    else:
        raise ValueError(f"Invalid bits mode: {bits!r}")

    capacity = cap_1bit if chosen_bits == 1 else cap_2bit
    if ciphertext_len > capacity:
        raise ValueError(
            f"Encrypted payload ({ciphertext_len:,} bytes) exceeds messy-area "
            f"{chosen_bits}-bit capacity ({capacity:,} bytes). Use a larger/higher-detail "
            "carrier image or smaller payload."
        )

    plain_hdr = struct.pack(">IB", ciphertext_len, chosen_bits)
    masked_hdr = bytes(a ^ b for a, b in zip(plain_hdr, hdr_mask))
    aad = salt + nonce + masked_hdr
    ciphertext = AESGCM(enc_key).encrypt(nonce, compressed, aad)

    shuffled = _permute_channels(remaining_channels, perm_key)
    hdr_channels = shuffled[:STAGE_B_HDR_BITS]
    data_channels = shuffled[STAGE_B_HDR_BITS:]

    flat = arr.reshape(-1)
    _embed_1bit_lsb_matching(flat, prologue_channels, salt + nonce)
    _embed_1bit_lsb_matching(flat, hdr_channels, masked_hdr)
    if chosen_bits == 1:
        _embed_1bit_lsb_matching(flat, data_channels, ciphertext)
    else:
        _embed_2bit_lsb(flat, data_channels, ciphertext)

    output.parent.mkdir(parents=True, exist_ok=True)
    Image.fromarray(flat.reshape(arr.shape), "RGB").save(output, "PNG")

    return EmbedStats(
        output_path=output,
        image_size=(w, h),
        messy_pixels=messy_pixel_count,
        total_pixels=h * w,
        bits_per_channel=chosen_bits,
        ciphertext_bytes=len(ciphertext),
        capacity_bytes=capacity,
    )


def extract_secret(
    stego_path: Path | str,
    password: str,
    output_dir: Path | str = "extracted",
    *,
    overwrite: bool = False,
) -> tuple[int, str | list[Path]]:
    """Verify, decrypt, and extract a hidden message or files from `stego_path`."""
    if not password:
        raise ValueError("A non-empty password is required.")

    stego = Path(stego_path)
    if not stego.is_file():
        raise FileNotFoundError(f"Stego image not found: {stego}")

    with Image.open(stego) as img:
        arr = np.array(img.convert("RGB"), dtype=np.uint8)

    messy_channels, msb_digest, _ = _select_messy_channels(arr)
    prologue_channels, remaining_channels = _select_prologue_slots(
        messy_channels, msb_digest
    )

    flat = arr.reshape(-1)
    prologue = _extract_1bit(flat, prologue_channels, PROLOGUE_BYTES)
    salt = prologue[:SALT_LEN]
    nonce = prologue[SALT_LEN:]

    enc_key, perm_key, hdr_mask = _derive_keys(password, salt)
    shuffled = _permute_channels(remaining_channels, perm_key)
    hdr_channels = shuffled[:STAGE_B_HDR_BITS]
    data_channels = shuffled[STAGE_B_HDR_BITS:]

    masked_hdr = _extract_1bit(flat, hdr_channels, STAGE_B_HDR_BYTES)
    plain_hdr = bytes(a ^ b for a, b in zip(masked_hdr, hdr_mask))
    ciphertext_len, chosen_bits = struct.unpack(">IB", plain_hdr)

    if chosen_bits not in (1, 2):
        raise ValueError("Extraction failed: wrong password or no valid hidden data.")

    max_cap = len(data_channels) // (8 if chosen_bits == 1 else 4)
    if ciphertext_len < 16 or ciphertext_len > max_cap:
        raise ValueError("Extraction failed: wrong password or no valid hidden data.")

    ciphertext = (
        _extract_1bit(flat, data_channels, ciphertext_len)
        if chosen_bits == 1
        else _extract_2bit(flat, data_channels, ciphertext_len)
    )

    aad = salt + nonce + masked_hdr
    try:
        compressed = AESGCM(enc_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ValueError(
            "Authentication failed: wrong password, modified image, or no hidden data."
        ) from exc

    kind, payload = _unpack_payload(compressed)
    if kind == KIND_TEXT:
        return KIND_TEXT, str(payload)

    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for name, data in payload:  # type: ignore[misc]
        target = out_dir / name
        if target.exists() and not overwrite:
            raise FileExistsError(f"Target exists (use --overwrite): {target}")
        target.write_bytes(data)
        written.append(target)
    return KIND_FILES, written


def _read_password(arg_password: str | None, confirm: bool = False) -> str:
    if arg_password is not None:
        return arg_password
    pw = getpass.getpass("Password: ")
    if confirm:
        pw2 = getpass.getpass("Confirm password: ")
        if pw != pw2:
            raise ValueError("Passwords do not match.")
    return pw


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Content-adaptive encrypted PNG steganography (messy-area only)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    hide_text = sub.add_parser("hide-text", help="Encrypt and hide a text message.")
    hide_text.add_argument("carrier", type=Path, help="Input carrier image.")
    hide_text.add_argument("output", type=Path, help="Output PNG image.")
    hide_text.add_argument("message", type=str, help="Secret text message.")
    hide_text.add_argument("-p", "--password", default=None, help="Encryption passphrase.")
    hide_text.add_argument(
        "--bits", choices=["auto", "1", "2"], default="auto", help="LSB depth."
    )

    hide_files = sub.add_parser("hide-files", help="Encrypt and hide one or more files.")
    hide_files.add_argument("carrier", type=Path, help="Input carrier image.")
    hide_files.add_argument("output", type=Path, help="Output PNG image.")
    hide_files.add_argument("files", nargs="+", type=Path, help="File(s) to hide.")
    hide_files.add_argument("-p", "--password", default=None, help="Encryption passphrase.")
    hide_files.add_argument(
        "--bits", choices=["auto", "1", "2"], default="auto", help="LSB depth."
    )

    ext = sub.add_parser("extract", help="Decrypt and extract hidden data from a PNG.")
    ext.add_argument("stego", type=Path, help="Stego PNG image.")
    ext.add_argument("-p", "--password", default=None, help="Decryption passphrase.")
    ext.add_argument(
        "-o", "--output-dir", type=Path, default=Path("extracted"), help="Output directory."
    )
    ext.add_argument(
        "--overwrite", action="store_true", help="Overwrite existing extracted files."
    )

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "hide-text":
            pw = _read_password(args.password, confirm=True)
            stats = hide_secret(
                args.carrier, args.output, pw, message=args.message, bits=args.bits
            )
            print(
                f"Hidden encrypted text in {stats.output_path} "
                f"({stats.messy_pixels:,}/{stats.total_pixels:,} messy pixels, "
                f"{stats.bits_per_channel}-bit/ch, {stats.ciphertext_bytes:,}/"
                f"{stats.capacity_bytes:,} bytes used)."
            )
        elif args.command == "hide-files":
            pw = _read_password(args.password, confirm=True)
            stats = hide_secret(
                args.carrier, args.output, pw, files=args.files, bits=args.bits
            )
            print(
                f"Hidden {len(args.files)} encrypted file(s) in {stats.output_path} "
                f"({stats.messy_pixels:,}/{stats.total_pixels:,} messy pixels, "
                f"{stats.bits_per_channel}-bit/ch, {stats.ciphertext_bytes:,}/"
                f"{stats.capacity_bytes:,} bytes used)."
            )
        elif args.command == "extract":
            pw = _read_password(args.password, confirm=False)
            kind, result = extract_secret(
                args.stego, pw, args.output_dir, overwrite=args.overwrite
            )
            if kind == KIND_TEXT:
                print(f"Decrypted message: {result}")
            else:
                print(f"Extracted {len(result)} decrypted file(s):")
                for path in result:  # type: ignore[union-attr]
                    print(f"  - {path}")
    except (OSError, ValueError, zlib.error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
