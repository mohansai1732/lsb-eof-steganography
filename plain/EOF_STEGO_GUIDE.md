# EOF Append Steganography Guide

This guide covers how to hide and extract files of **any extension** inside **any carrier file** (`.png`, `.jpg`, `.mp4`, `.pdf`, etc.) using two methods:
1. **`eof_stego.py`** (structured Python script)
2. **Direct OS commands** (`copy /b` on Windows, `cat` on Linux/macOS)

---

## Method 1: Using `eof_stego.py`

First, open a terminal/PowerShell in the `plain` folder:

```powershell
cd "c:\Users\mohan\OneDrive\Desktop\CodeWord\smuggle text\plain"
```

### Commands

#### 1. `hide` — Hide one or more files inside a carrier
```powershell
python eof_stego.py hide <carrier_file> <output_file> <file_to_hide_1> [file_to_hide_2 ...]
```
Examples:
```powershell
# Hide a single PDF inside a PNG
python eof_stego.py hide input.png secret.png message.pdf

# Hide both a PDF and a JPG inside a PNG
python eof_stego.py hide input.png output_eof.png message.pdf message.jpg

# Hide a PNG and PDF inside a JPG carrier
python eof_stego.py hide input.jpg hidden.jpg input.png message.pdf
```

#### 2. `list` — Inspect hidden files without extracting
```powershell
python eof_stego.py list <stego_file>
```
Example:
```powershell
python eof_stego.py list output_eof.png
```

#### 3. `extract` — Extract all hidden files
```powershell
python eof_stego.py extract <stego_file> [-o <output_dir>] [--overwrite]
```
Examples:
```powershell
# Extract into the default "./extracted" folder
python eof_stego.py extract output_eof.png

# Extract into a custom folder
python eof_stego.py extract output_eof.png -o my_files

# Extract and overwrite existing files in the target folder
python eof_stego.py extract output_eof.png -o my_files --overwrite
```

#### 4. `--help` — Show CLI help
```powershell
python eof_stego.py --help
python eof_stego.py hide --help
python eof_stego.py list --help
python eof_stego.py extract --help
```

### Advantages of `eof_stego.py`
* **No `.zip` required:** Hides one or multiple raw files directly and preserves each file's exact filename and extension.
* **Any extension in any extension:** Works with any carrier (`.png`, `.jpg`, `.mp4`, `.pdf`, etc.) and any payload.
* **Fast `O(1)` lookup:** `list` and `extract` jump directly to the 16-byte EOF trailer without scanning the carrier.
* **Low memory (`~1 MiB`):** Streams large files (even multi-GB videos) in chunks.
* **Safe writes:** Uses atomic temp-file replacement so failed runs don't corrupt files.

### Disadvantages of `eof_stego.py`
* Requires Python 3 to be installed.
* Both sender and receiver need `eof_stego.py` to list/extract the hidden files.

---

## Method 2: Direct OS Commands (Without `eof_stego.py`)

You can append a `.zip` archive directly after an image using built-in OS tools.

### Commands

#### Windows (`cmd.exe`)
```cmd
copy /b input.png + secret.zip output.png
```
*(In PowerShell, run it through `cmd /c`:)*
```powershell
cmd /c copy /b input.png + secret.zip output.png
```

#### Linux / macOS
```bash
cat input.png secret.zip > output.png
```

#### How to Extract (Direct Method)
1. Rename `output.png` to `output.zip`.
2. Unzip `output.zip` with Windows Explorer, 7-Zip, WinRAR, or `unzip output.zip`.

### Advantages of Direct Commands
* **Zero setup:** Uses built-in OS commands—no Python or external scripts needed.
* **Universal extraction:** Any zip tool can extract the hidden archive after renaming.

### Disadvantages of Direct Commands
* **Must zip files first:** Cannot cleanly separate multiple raw files (like a `.pdf` + `.jpg`) without archiving them into a `.zip` first.
* **No `list` command:** You have to rename or inspect with a zip tool to see what's inside.
* **No built-in validation:** Easy to accidentally corrupt or miss files if you forget which archive format was appended.

---

## General Advantages & Disadvantages of EOF Append

### Advantages
* **Unlimited capacity:** Unlike pixel LSB steganography, you can hide large files (videos, large images, archives) inside a small image.
* **Zero quality loss:** The carrier image/video is never re-encoded or visually altered.
* **Format-agnostic:** Works on most media and document formats that stop reading at their internal EOF marker (`IEND` for PNG, `FF D9` for JPEG, `%%EOF` for PDF).

### Disadvantages
* **Obvious file size:** A 100 KB PNG carrying a 20 MB video becomes a 20.1 MB PNG, which is easy to spot by checking file size.
* **Stripped by online platforms:** Uploading to WhatsApp, Discord, Instagram, Twitter/X, or any service that re-compresses/resizes images will **destroy** the appended data. Always send as an untouched file/document.
* **No encryption:** Data is stored as raw bytes unless you encrypt or password-protect it beforehand.
