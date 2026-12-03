"""
File Integrity Checker
Calculate SHA-256 or SHA-1 hashes for files in a folder.
"""

import hashlib
import os
import sys

TEST_FOLDER = "test_folder"
CHUNK_SIZE = 4096

SAMPLE_FILES = {
    "file1.txt": "hello",
    "file2.txt": "Hello",
    "file3.txt": "siddhartha",
    "file4.txt": "Siddhartha",
    "file5.txt": "SIDDHARTHA",
}


def setup_test_folder():
    """Create the sample folder and files without overwriting existing files."""
    os.makedirs(TEST_FOLDER, exist_ok=True)

    created = 0
    for filename, content in SAMPLE_FILES.items():
        path = os.path.join(TEST_FOLDER, filename)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8", newline="") as file:
                file.write(content)
            created += 1

    if created:
        print(f"Created {created} sample file(s) in '{TEST_FOLDER}/'.\n")
    else:
        print(f"Using existing files in '{TEST_FOLDER}/'.\n")


def hash_file(path, algorithm="sha256"):
    """
    Return a file's hexadecimal hash.

    The file is read in 4096-byte chunks, so the whole file does not
    need to be loaded into memory at once. Return None on read errors.
    """
    try:
        hasher = hashlib.new(algorithm)

        with open(path, "rb") as file:
            while True:
                chunk = file.read(CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)

        return hasher.hexdigest()

    except FileNotFoundError:
        print(f"[ERROR] File not found: {path}", file=sys.stderr)
    except PermissionError:
        print(f"[ERROR] Permission denied: {path}", file=sys.stderr)
    except OSError as error:
        print(f"[ERROR] Could not read '{path}': {error}", file=sys.stderr)
    except ValueError:
        print(f"[ERROR] Unsupported hash algorithm: {algorithm}", file=sys.stderr)

    return None


def hash_folder(folder, algorithm="sha256"):
    """Print hashes for all regular files directly inside a folder."""
    if not os.path.isdir(folder):
        print(f"[ERROR] Folder not found: {folder}", file=sys.stderr)
        return

    print(f"{algorithm.upper()} hashes for '{folder}':\n")

    for filename in sorted(os.listdir(folder)):
        path = os.path.join(folder, filename)

        if os.path.isfile(path):
            digest = hash_file(path, algorithm)
            if digest is not None:
                print(f"{filename:<15} {digest}")


def main():
    """Read the optional algorithm argument and run the checker."""
    algorithm = sys.argv[1].lower() if len(sys.argv) > 1 else "sha256"

    if algorithm not in ("sha256", "sha1"):
        print("Usage: python hash_tool.py [sha256|sha1]")
        sys.exit(1)

    setup_test_folder()
    hash_folder(TEST_FOLDER, algorithm)


if __name__ == "__main__":
    main()
