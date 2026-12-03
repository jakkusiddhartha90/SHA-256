# File Integrity Checker – SHA-256 & SHA-1

A beginner-friendly Python project that calculates cryptographic hashes for files.
It demonstrates how a small change in a file produces a different hash, which is
useful when checking whether files have changed.

## Features

- Calculates SHA-256 hashes (default).
- Supports SHA-1 as a comparison option.
- Reads files in 4096-byte chunks to keep memory use low.
- Creates five sample text files automatically.
- Handles missing, unreadable, and unsupported files/algorithms.
- Includes automated unit tests.

## Requirements

- Python 3.8 or newer
- No third-party Python packages are required.

Check Python:

```bash
python --version
```

On some Linux systems, use `python3` instead of `python`.

## Project structure

```text
file-integrity-checker/
├── hash_tool.py
├── README.md
├── LICENSE
├── .gitignore
├── test_folder/
│   ├── file1.txt
│   ├── file2.txt
│   ├── file3.txt
│   ├── file4.txt
│   └── file5.txt
└── tests/
    └── test_hash_tool.py
```

## Run the program

Open a terminal in this project folder.

SHA-256 (default):

```bash
python hash_tool.py
```

SHA-1:

```bash
python hash_tool.py sha1
```

The program prints one hash for each regular file directly inside `test_folder`.

## Demonstrate the avalanche effect

1. Run `python hash_tool.py` and note the hash beside `file1.txt`.
2. Open `test_folder/file1.txt` in a text editor.
3. Change its content from `hello` to `Hello` (capital H), without adding a newline.
4. Save the file and run `python hash_tool.py` again.
5. Compare the two hashes. The hash for `file1.txt` should be different.
6. Change the file back to `hello` and run the program again. Its original hash should return.

A hash is deterministic: the same bytes and algorithm produce the same hash.

## Verify with your operating system

Windows PowerShell or Command Prompt:

```powershell
certutil -hashfile test_folder\file1.txt SHA256
```

Linux:

```bash
sha256sum test_folder/file1.txt
```

macOS:

```bash
shasum -a 256 test_folder/file1.txt
```

The result should match the SHA-256 output from this Python program, provided the
file contains exactly the same bytes.

## Run automated tests

From the project root:

```bash
python -m unittest discover -s tests -v
```

The tests check known SHA-256/SHA-1 values, repeatability, and whether a content
change changes the hash.

## How the code works

1. `hashlib` provides standard cryptographic hash algorithms.
2. `hashlib.new(algorithm)` creates the selected hash calculator.
3. `open(path, "rb")` opens the file in binary mode so the exact bytes are hashed.
4. `file.read(4096)` reads a small chunk.
5. `hasher.update(chunk)` adds those bytes to the running hash calculation.
6. `hasher.hexdigest()` returns the final hash as hexadecimal characters.

SHA-256 produces 256 bits, normally shown as 64 hexadecimal characters.
SHA-1 produces 160 bits, normally shown as 40 hexadecimal characters.

A text file is stored as bytes using an encoding such as UTF-8. The program hashes
those bytes; it does not convert the hash back into text.

## Important security note

SHA-256 is recommended over SHA-1 for modern integrity-checking use. SHA-1 has
known collision weaknesses and should not be used for security-sensitive new
designs. SHA-256 is widely used, although a hash alone does not prove who created
a file or prevent someone from changing both a file and its recorded hash.
For trusted verification, compare against a hash obtained through a trusted,
separate channel or use a digital signature.

## Legal and ethical use

Use this project only on files you own or are authorized to inspect. Do not
access, scan, modify, or test another person's files or systems without clear
permission. This project is a local educational file-integrity demonstration;
it does not attack systems or bypass security controls.

## GitHub upload

Create an empty repository on GitHub, for example `file-integrity-checker`.
Do not add a README on GitHub if you already have this local README.

Then, from this project folder, run:

```bash
git init
git add .
git status
git commit -m "Add file integrity checker"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/file-integrity-checker.git
git push -u origin main
```

Replace `YOUR-USERNAME` with your GitHub username.

To publish later changes:

```bash
git add .
git commit -m "Update file integrity checker"
git push
```

## Learning outcomes

- Understand file hashing and hexadecimal digests.
- Use Python's `hashlib` module.
- Read files safely in chunks.
- Handle common file errors.
- Compare SHA-256 and SHA-1.
- Use Git and GitHub to publish a Python project.
