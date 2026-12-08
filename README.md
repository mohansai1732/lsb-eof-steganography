# LSB & EOF Steganography Toolkit

A Python toolkit demonstrating two complementary steganography approaches across `plain/` and `encrypt/`:

1. **`plain/` — Plain Pixel LSB & Format-Agnostic EOF Append**
   - [encode.py](plain/encode.py) / [decode.py](plain/decode.py): Sequential 1-bit RGB LSB steganography for plain text in PNG images.
   - [convert.py](plain/convert.py): Converts lossy JPEG images to lossless PNG.
   - [eof_stego.py](plain/eof_stego.py): Format-agnostic EOF append steganography supporting **any file extension** inside **any carrier extension** with O(1) seek extraction and 1 MiB chunked streaming.
   - Guide: [EOF_STEGO_GUIDE.md](plain/EOF_STEGO_GUIDE.md)

2. **`encrypt/` — Content-Adaptive Authenticated-Encrypted Steganography**
   - [secure_stego.py](encrypt/secure_stego.py): Hides secret text or files strictly inside textured ("messy") pixels—leaving smooth regions like sky untouched—using 4 security layers:
     1. MSB-invariant (`arr & 0xF8`) Sobel + local 3×3 standard deviation texture masking.
     2. `zlib` compression + random padding + zero plaintext signatures.
     3. `Scrypt` memory-hard KDF + `HKDF-SHA256` key separation + `AES-256-GCM` authenticated encryption.
     4. `ChaCha20` pseudo-random channel scattering + constrained `±1` LSB matching.
   - Guide: [SECURE_STEGO_GUIDE.md](encrypt/SECURE_STEGO_GUIDE.md)

## Setup

```bash
pip install -r requirements.txt
```
