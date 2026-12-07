"""
File Integrity Monitor (Week 2)
Calculate SHA-256 or SHA-1 hashes for files in a folder (including subfolders),
save a JSON baseline, and detect added, modified, and deleted files.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys

TEST_FOLDER = "test_folder"
BASELINE_FILE = "baseline.json"
CHUNK_SIZE = 4096
SUPPORTED_ALGORITHMS = ("sha256", "sha1")

SAMPLE_FILES = {
    "file1.txt": "hello",
    "file2.txt": "Hello",
    "file3.txt": "siddhartha",
    "file4.txt": "Siddhartha",
    "file5.txt": "SIDDHARTHA",
}


def setup_test_folder(folder=TEST_FOLDER):
    """Create the sample folder and files without overwriting existing files."""
    os.makedirs(folder, exist_ok=True)

    created = 0
    for filename, content in SAMPLE_FILES.items():
        path = os.path.join(folder, filename)
        if not os.path.exists(path):
            with open(path, "w", encoding="utf-8", newline="") as file:
                file.write(content)
            created += 1

    if created:
        print(f"Created {created} sample file(s) in '{folder}/'.\n")
    else:
        print(f"Using existing files in '{folder}/'.\n")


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


def format_mtime(timestamp):
    """Format a POSIX timestamp as a readable UTC string."""
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )


def build_snapshot(folder, algorithm="sha256", exclude_paths=None):
    """
    Walk a folder (including subfolders) and return a dictionary mapping
    relative POSIX paths to hash, size, and modified time metadata.
    """
    root = Path(folder)
    if not root.is_dir():
        raise FileNotFoundError(f"Folder not found: {folder}")

    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")

    resolved_excludes = {Path(p).resolve() for p in (exclude_paths or [])}
    snapshot = {}

    for current_dir, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for filename in sorted(filenames):
            full_path = Path(current_dir) / filename
            if full_path.resolve() in resolved_excludes:
                continue
            if not full_path.is_file():
                continue

            digest = hash_file(full_path, algorithm)
            if digest is None:
                continue

            stat_info = full_path.stat()
            rel_path = full_path.relative_to(root).as_posix()
            snapshot[rel_path] = {
                "hash": digest,
                "size": stat_info.st_size,
                "mtime": format_mtime(stat_info.st_mtime),
            }

    return dict(sorted(snapshot.items()))


def save_baseline(folder, baseline_path=BASELINE_FILE, algorithm="sha256"):
    """Build a snapshot of `folder` and save it to `baseline_path` as JSON."""
    snapshot = build_snapshot(
        folder,
        algorithm=algorithm,
        exclude_paths=[baseline_path],
    )
    payload = {
        "algorithm": algorithm,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "files": snapshot,
    }

    baseline_file = Path(baseline_path)
    baseline_file.parent.mkdir(parents=True, exist_ok=True)
    with open(baseline_file, "w", encoding="utf-8") as file:
        json.dump(payload, file, indent=2)

    return payload


def load_baseline(baseline_path=BASELINE_FILE):
    """Load and validate a saved JSON baseline file."""
    baseline_file = Path(baseline_path)
    if not baseline_file.is_file():
        raise FileNotFoundError(
            f"Baseline file not found: {baseline_path}. Run 'baseline' first."
        )

    with open(baseline_file, "r", encoding="utf-8") as file:
        data = json.load(file)

    if not isinstance(data, dict) or "files" not in data:
        raise ValueError(f"Invalid baseline format in '{baseline_path}'.")

    return data


def compare_snapshots(baseline_files, current_files):
    """
    Compare baseline and current file dictionaries using set operations on keys.
    Return a dict with sorted lists for 'added', 'modified', and 'deleted'.
    """
    baseline_keys = set(baseline_files.keys())
    current_keys = set(current_files.keys())

    added = sorted(current_keys - baseline_keys)
    deleted = sorted(baseline_keys - current_keys)
    common = sorted(baseline_keys & current_keys)
    modified = [
        path
        for path in common
        if baseline_files[path]["hash"] != current_files[path]["hash"]
    ]

    return {
        "added": added,
        "modified": modified,
        "deleted": deleted,
    }


def format_report(changes, baseline_files, current_files):
    """Format added, modified, and deleted files into separate report sections."""
    added = changes["added"]
    modified = changes["modified"]
    deleted = changes["deleted"]

    if not added and not modified and not deleted:
        return "No changes detected."

    lines = []

    lines.append(f"Added files ({len(added)}):")
    if added:
        for path in added:
            meta = current_files[path]
            lines.append(
                f"  + {path} (size: {meta['size']} bytes, modified: {meta['mtime']})"
            )
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append(f"Modified files ({len(modified)}):")
    if modified:
        for path in modified:
            old_meta = baseline_files[path]
            new_meta = current_files[path]
            lines.append(
                f"  ~ {path} (size: {old_meta['size']} -> {new_meta['size']} bytes, "
                f"modified: {new_meta['mtime']})"
            )
    else:
        lines.append("  (none)")

    lines.append("")
    lines.append(f"Deleted files ({len(deleted)}):")
    if deleted:
        for path in deleted:
            meta = baseline_files[path]
            lines.append(
                f"  - {path} (last size: {meta['size']} bytes, last modified: {meta['mtime']})"
            )
    else:
        lines.append("  (none)")

    return "\n".join(lines)


def hash_folder(folder, algorithm="sha256"):
    """Print hashes for all files in a folder (including subfolders)."""
    try:
        snapshot = build_snapshot(folder, algorithm=algorithm)
    except (FileNotFoundError, ValueError) as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return

    print(f"{algorithm.upper()} hashes for '{folder}':\n")
    for rel_path, meta in snapshot.items():
        print(f"{rel_path:<30} {meta['hash']}  ({meta['size']} bytes)")


def build_parser():
    """Create the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="File Integrity Monitor (SHA-256 / SHA-1)"
    )
    subparsers = parser.add_subparsers(dest="command")

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Walk a folder and save file hashes to baseline.json",
    )
    baseline_parser.add_argument(
        "folder",
        nargs="?",
        default=TEST_FOLDER,
        help=f"Folder to scan (default: {TEST_FOLDER})",
    )
    baseline_parser.add_argument(
        "-o",
        "--output",
        default=BASELINE_FILE,
        help=f"Path to save baseline JSON (default: {BASELINE_FILE})",
    )
    baseline_parser.add_argument(
        "-a",
        "--algorithm",
        choices=SUPPORTED_ALGORITHMS,
        default="sha256",
        help="Hash algorithm to use (default: sha256)",
    )

    check_parser = subparsers.add_parser(
        "check",
        help="Compare a folder against a saved baseline",
    )
    check_parser.add_argument(
        "folder",
        nargs="?",
        default=TEST_FOLDER,
        help=f"Folder to check (default: {TEST_FOLDER})",
    )
    check_parser.add_argument(
        "-b",
        "--baseline",
        default=BASELINE_FILE,
        help=f"Path to baseline JSON (default: {BASELINE_FILE})",
    )
    check_parser.add_argument(
        "-a",
        "--algorithm",
        choices=SUPPORTED_ALGORITHMS,
        default=None,
        help="Hash algorithm to use (defaults to the baseline's algorithm)",
    )

    hash_parser = subparsers.add_parser(
        "hash",
        help="Print hashes for all files in a folder without saving a baseline",
    )
    hash_parser.add_argument(
        "folder",
        nargs="?",
        default=TEST_FOLDER,
        help=f"Folder to hash (default: {TEST_FOLDER})",
    )
    hash_parser.add_argument(
        "-a",
        "--algorithm",
        choices=SUPPORTED_ALGORITHMS,
        default="sha256",
        help="Hash algorithm to use (default: sha256)",
    )

    return parser


def main(argv=None):
    """Parse CLI arguments and execute the requested command."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    if args.command == "baseline":
        if args.folder == TEST_FOLDER and not os.path.exists(args.folder):
            setup_test_folder(args.folder)
        try:
            payload = save_baseline(
                args.folder,
                baseline_path=args.output,
                algorithm=args.algorithm,
            )
        except (FileNotFoundError, ValueError, OSError) as error:
            print(f"[ERROR] {error}", file=sys.stderr)
            return 1

        print(
            f"Baseline saved to '{args.output}' "
            f"({len(payload['files'])} file(s), algorithm: {payload['algorithm']})."
        )
        return 0

    if args.command == "check":
        try:
            baseline_data = load_baseline(args.baseline)
            algorithm = args.algorithm or baseline_data.get("algorithm", "sha256")
            current_files = build_snapshot(
                args.folder,
                algorithm=algorithm,
                exclude_paths=[args.baseline],
            )
        except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as error:
            print(f"[ERROR] {error}", file=sys.stderr)
            return 1

        baseline_files = baseline_data["files"]
        changes = compare_snapshots(baseline_files, current_files)
        print(format_report(changes, baseline_files, current_files))
        return 0

    if args.command == "hash":
        if args.folder == TEST_FOLDER and not os.path.exists(args.folder):
            setup_test_folder(args.folder)
        hash_folder(args.folder, algorithm=args.algorithm)
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
