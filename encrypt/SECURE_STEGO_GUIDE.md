# Secure Content-Adaptive PNG Steganography Guide

This guide documents [secure_stego.py](secure_stego.py), which hides secret text messages or arbitrary files exclusively inside textured ("messy") pixels of an image using authenticated encryption and pseudo-random scattering.

---

## Commands (Windows CMD)

First, open Command Prompt (`cmd`) in the `encrypt` folder:

```cmd
cd /d "c:\Users\mohan\OneDrive\Desktop\CodeWord\smuggle text\encrypt"
```

> **Tip:** Omit `-p "YourPassword"` to enter your passphrase interactively without saving it in terminal history.

### 1. `hide-text` — Encrypt and hide a text message
```cmd
python secure_stego.py hide-text <carrier_image> <output.png> "<secret_message>" [-p "<password>"] [--bits auto|1|2]
```
Examples:
```cmd
:: Interactive password prompt (recommended)
python secure_stego.py hide-text "pink-hair-zero-two-darling-in-the-franxx-darling-in-the-franxx-blue-eyes-wallpaper-preview.jpg" secret_text.png "Meet at 9 PM"

:: Inline password and forced 1-bit stealth mode
python secure_stego.py hide-text "pink-hair-zero-two-darling-in-the-franxx-darling-in-the-franxx-blue-eyes-wallpaper-preview.jpg" secret_text.png "Meet at 9 PM" -p "StrongPass#2026" --bits 1
```

### 2. `hide-files` — Encrypt and hide one or more files (any extension)
```cmd
python secure_stego.py hide-files <carrier_image> <output.png> <file_1> [file_2 ...] [-p "<password>"] [--bits auto|1|2]
```
Examples:
```cmd
:: Hide a PDF inside the wallpaper image (auto selects 1-bit or 2-bit)
python secure_stego.py hide-files "pink-hair-zero-two-darling-in-the-franxx-darling-in-the-franxx-blue-eyes-wallpaper-preview.jpg" secret_pdf.png message.pdf

:: Hide multiple files inside a high-res carrier (message.jpg)
python secure_stego.py hide-files message.jpg big_stego.png message.pdf notes.txt
```

### 3. `extract` — Decrypt and recover hidden text or files
```cmd
python secure_stego.py extract <stego.png> [-p "<password>"] [-o <output_dir>] [--overwrite]
```
Examples:
```cmd
:: Extract hidden text (prints to CMD)
python secure_stego.py extract secret_text.png

:: Extract hidden files into a folder named "recovered"
python secure_stego.py extract secret_pdf.png -o recovered

:: Extract and overwrite existing files in "recovered"
python secure_stego.py extract secret_pdf.png -o recovered --overwrite
```

### 4. `--help` — View all CLI options
```cmd
python secure_stego.py --help
python secure_stego.py hide-text --help
python secure_stego.py hide-files --help
python secure_stego.py extract --help
```

---

## How It Works (4 Defense Layers)

1. **Content-Adaptive "Messy-Area" Selection (No Plain/Sky Pixels):**
   * Masks each RGB channel to its top 5 bits (`arr & 0xF8`) so 1-bit and 2-bit LSB edits never alter pixel classification.
   * Calculates multi-channel Sobel edge gradients plus 3×3 local standard deviation via `scipy.ndimage`.
   * Selects only pixels with complexity `>= max(25.0, 55th percentile)`, leaving smooth regions (sky, walls, flat backgrounds) completely untouched.

2. **Compression, Random Padding & Zero Signatures:**
   * Packages text or files (preserving original filenames and extensions), appends `16–79` random padding bytes, and compresses with `zlib` (level 9).
   * Writes **no plaintext magic markers** (unlike `###END###` or `EOFSTEG1`), so nothing looks like a header in the pixel bits.

3. **Memory-Hard Key Derivation & Authenticated Encryption (`Scrypt` + `HKDF` + `AES-256-GCM`):**
   * Generates a random 16-byte `salt` and 12-byte `nonce` on every run.
   * Uses `Scrypt` (`n=32,768, r=8, p=1`) + `HKDF-SHA256` to derive separate keys:
     * `enc_key`: Encrypts and authenticates the payload with **AES-256-GCM** (binding `salt + nonce + masked_header` via AAD).
     * `perm_key`: Scrambles target channel order.
     * `hdr_mask`: XOR-masks the 5-byte ciphertext length and bit-depth flags.
   * Any wrong password or tampered pixel fails GCM authentication immediately.

4. **`ChaCha20` Scattering & Constrained `±1` LSB Matching:**
   * Scatters the 28-byte `(salt + nonce)` prologue across messy channels via `ChaCha20(SHA256(msb))`.
   * Shuffles the remaining messy R/G/B channels using a `ChaCha20(perm_key)` keystream + `np.argsort`.
   * In 1-bit mode, uses constrained `±1` LSB matching within each 8-value bucket `[v & 0xF8, +7]` to disrupt pair-of-values steganalysis.

---

## How to Share Safely

* **Always send the `.png` uncompressed:** Share via email attachment, USB, cloud drive, or WhatsApp/Telegram **Document / File** mode.
* **Never send as a compressed photo or post on social media:** Platforms that resize or re-encode images to JPEG/WebP destroy LSB data.
* **Send the password over a separate channel:** Never include the passphrase in the same message or folder as the stego image.
* **Output is always PNG:** Even if your input carrier is `.jpg`, the output must be saved as lossless `.png`.

---

## Advantages & Disadvantages

### Advantages
* **Strong cryptography:** Memory-hard `Scrypt`, `AES-256-GCM` authenticated encryption, and `ChaCha20` channel scattering.
* **Stealthier than sequential LSB:** Smooth regions like sky stay untouched; no readable headers exist anywhere in the image.
* **Automatic bit-depth selection (`--bits auto`):** Uses 1-bit/ch when possible and upgrades to 2-bit/ch only if needed.
* **Preserves any file extension:** Supports text messages as well as `.pdf`, `.jpg`, `.txt`, `.zip`, etc.

### Disadvantages
* **Capacity limited by messy pixels:** Large files (like multi-MB images or videos) require a high-resolution, high-detail carrier image (use `plain/eof_stego.py` if you need unlimited capacity without pixel stealth).
* **Fragile against re-encoding:** Resizing, cropping, screenshotting, or JPEG re-compression destroys the hidden bits.
* **Requires Python & dependencies:** Both sender and receiver need `secure_stego.py` with `cryptography`, `numpy`, `scipy`, and `Pillow`.
