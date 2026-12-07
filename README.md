# File Integrity Monitor - SHA-256 & SHA-1 (Week 2)

A Python file integrity monitor that builds a cryptographic hash baseline for a folder (including subfolders) and compares future snapshots against `baseline.json` to detect **added**, **modified**, and **deleted** files.

## What Changed in Week 2

- **Recursive folder walking**: Uses `os.walk` and `pathlib.Path` to scan subfolders and store portable relative POSIX paths.
- **JSON baseline (`baseline` command)**: Saves file hashes, file sizes, and last modified timestamps (UTC) to `baseline.json`.
- **Integrity verification (`check` command)**: Builds a fresh snapshot, compares dictionary keys with set operations (`-`, `&`), and reports added, modified, and deleted files in separate sections.
- **Automated `pytest` suite**: Includes 8 tests using `tmp_path` covering unchanged folders, additions, modifications, deletions, nested subfolders, moved folders, metadata, and error handling.

## Requirements

- Python 3.8 or newer
- No third-party packages required to run `hash_tool.py`
- `pytest` (for running automated tests)

Install `pytest` if needed:

```bash
pip install -r requirements.txt
```

## Project Structure

```text
SHA-256/
├── hash_tool.py
├── README.md
├── requirements.txt
├── LICENSE
├── .gitignore
└── tests/
    └── test_hash_tool.py
```

## Usage

### 1. Create a baseline

```bash
python hash_tool.py baseline
```

This scans `test_folder/` (creating sample files if `test_folder/` does not exist yet) and saves the snapshot to `baseline.json`.

You can also specify a custom folder, output file, or algorithm (`sha256` or `sha1`):

```bash
python hash_tool.py baseline my_folder --output baseline.json --algorithm sha256
```

### 2. Check for changes

```bash
python hash_tool.py check
```

Or check a specific folder against a baseline:

```bash
python hash_tool.py check my_folder --baseline baseline.json
```

- If nothing changed, it prints `No changes detected.`
- Otherwise, it prints separate **Added files**, **Modified files**, and **Deleted files** sections including file size and last modified timestamp.

### 3. Print hashes only (Week 1 mode)

```bash
python hash_tool.py hash test_folder --algorithm sha256
```

## Run Automated Tests

From the project root:

```bash
pytest -v
```

## Security Note

SHA-256 is recommended over SHA-1 for integrity monitoring because SHA-1 has known collision weaknesses. Keep `baseline.json` in a secure or read-only location when monitoring real systems so an attacker cannot modify both the files and the baseline.

## Legal and Ethical Use

Use this tool only on folders and files you own or are authorized to monitor.
