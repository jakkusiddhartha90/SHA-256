"""FileWatch: a lightweight SHA-256 file integrity monitor."""
from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import logging
import os
import secrets
import signal
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

CHUNK_SIZE = 4096


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def hash_file(path: Path) -> str:
    """Return a SHA-256 digest, reading the file in small chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def load_config(config_path: Path) -> dict:
    defaults = {"watch_path": "test_folder", "interval_seconds": 3,
                "ignore_patterns": ["*.tmp", ".git", ".git/*", "__pycache__/*",
                                    "*.pyc", "filewatch.log", "baseline.json",
                                    ".filewatch.key"]}
    if not config_path.exists():
        config_path.write_text(json.dumps(defaults, indent=2) + "\n", encoding="utf-8")
        return defaults
    try:
        data = json.loads(config_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Config must be a JSON object")
        merged = {**defaults, **data}
        if not isinstance(merged["ignore_patterns"], list) or not all(
                isinstance(item, str) for item in merged["ignore_patterns"]):
            raise ValueError("ignore_patterns must be a list of strings")
        merged["interval_seconds"] = max(1, int(merged["interval_seconds"]))
        return merged
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ValueError(f"Invalid config file {config_path}: {exc}") from exc


def is_ignored(relative_path: str, patterns: list[str]) -> bool:
    """Match ignore rules against the relative path and each path component."""
    normalized = relative_path.replace(os.sep, "/")
    parts = normalized.split("/")
    for pattern in patterns:
        pattern = pattern.replace("\\", "/")
        if fnmatch.fnmatch(normalized, pattern) or fnmatch.fnmatch(parts[-1], pattern):
            return True
        if any(fnmatch.fnmatch(part, pattern) for part in parts[:-1]):
            return True
    return False


def configure_logging(log_path: Path) -> logging.Logger:
    logger = logging.getLogger("filewatch")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    formatter.converter = time.localtime
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger


@dataclass
class ScanResult:
    files: dict[str, str]
    unavailable: set[str]


class SignedBaseline:
    """JSON baseline authenticated with a local HMAC-SHA256 key."""
    def __init__(self, path: Path, key_path: Path, logger: logging.Logger):
        self.path = path
        self.key_path = key_path
        self.logger = logger
        self.key = self._load_or_create_key()

    def _load_or_create_key(self) -> bytes:
        try:
            if self.key_path.exists():
                return self.key_path.read_bytes()
            key = secrets.token_bytes(32)
            self.key_path.write_bytes(key)
            try:
                os.chmod(self.key_path, 0o600)
            except OSError:
                pass  # Windows may not support POSIX permission bits.
            self.logger.info("Created local HMAC key: %s", self.key_path.name)
            return key
        except OSError as exc:
            raise OSError(f"Cannot read or create HMAC key {self.key_path}: {exc}") from exc

    @staticmethod
    def _canonical(entries: dict[str, str]) -> bytes:
        return json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def save(self, entries: dict[str, str]) -> None:
        payload = {"version": 1, "entries": entries,
                   "hmac_sha256": hmac.new(self.key, self._canonical(entries), hashlib.sha256).hexdigest()}
        temp_path = self.path.with_suffix(self.path.suffix + ".tmp")
        temp_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        temp_path.replace(self.path)

    def load(self) -> dict[str, str] | None:
        if not self.path.exists():
            return None
        try:
            payload = json.loads(self.path.read_text(encoding="utf-8"))
            entries = payload["entries"]
            supplied = payload["hmac_sha256"]
            expected = hmac.new(self.key, self._canonical(entries), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(str(supplied), expected):
                self.logger.error("Baseline HMAC verification FAILED. Baseline may have been changed.")
                return None
            if not isinstance(entries, dict) or not all(
                    isinstance(k, str) and isinstance(v, str) for k, v in entries.items()):
                raise ValueError("Invalid baseline entries")
            return entries
        except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            self.logger.error("Could not load baseline (%s). A new baseline will be created.", exc)
            return None


class FileMonitor:
    def __init__(self, root: Path, interval: int, ignore_patterns: list[str],
                 logger: logging.Logger, baseline: SignedBaseline):
        self.root = root.resolve()
        self.interval = interval
        self.ignore_patterns = ignore_patterns
        self.logger = logger
        self.baseline = baseline
        self.running = True

    def _ignored(self, relative: str) -> bool:
        return is_ignored(relative, self.ignore_patterns)

    def scan(self) -> ScanResult:
        found: dict[str, str] = {}
        unavailable: set[str] = set()

        def on_walk_error(error: OSError) -> None:
            location = getattr(error, "filename", None)
            if location:
                try:
                    rel = str(Path(location).resolve().relative_to(self.root)).replace(os.sep, "/")
                    unavailable.add(rel)
                except (ValueError, OSError):
                    unavailable.add("")
            self.logger.warning("Unable to access part of watched folder: %s", error)

        for current, dirs, files in os.walk(self.root, onerror=on_walk_error):
            current_path = Path(current)
            kept_dirs = []
            for directory in dirs:
                rel_dir = (current_path / directory).relative_to(self.root).as_posix()
                if not self._ignored(rel_dir):
                    kept_dirs.append(directory)
            dirs[:] = kept_dirs
            for filename in files:
                path = current_path / filename
                relative = path.relative_to(self.root).as_posix()
                if self._ignored(relative):
                    continue
                try:
                    found[relative] = hash_file(path)
                except (PermissionError, FileNotFoundError, IsADirectoryError, OSError) as exc:
                    unavailable.add(relative)
                    self.logger.warning("Cannot read %s; continuing monitor: %s", relative, exc)
        return ScanResult(found, unavailable)

    @staticmethod
    def _under_unavailable(path: str, unavailable: set[str]) -> bool:
        return any(not blocked or path == blocked or path.startswith(blocked.rstrip("/") + "/")
                   for blocked in unavailable)

    def compare(self, previous: dict[str, str], current: ScanResult) -> list[tuple[str, str]]:
        events: list[tuple[str, str]] = []
        for path, digest in current.files.items():
            if path not in previous:
                events.append(("CREATED", path))
            elif previous[path] != digest:
                events.append(("MODIFIED", path))
        for path in previous:
            if path not in current.files and not self._under_unavailable(path, current.unavailable):
                events.append(("DELETED", path))
        return events

    def run(self) -> None:
        if not self.root.exists() or not self.root.is_dir():
            raise NotADirectoryError(f"Watch path is not a directory: {self.root}")
        previous = self.baseline.load()
        first_scan = self.scan()
        if previous is None:
            previous = first_scan.files.copy()
            self.baseline.save(previous)
            self.logger.info("Baseline created with %d file(s).", len(previous))
        else:
            self.logger.info("Loaded baseline with %d file(s).", len(previous))
            # Compare current state with the saved baseline at startup too.
            for event, path in self.compare(previous, first_scan):
                self._report(event, path)
            previous.update(first_scan.files)
            for path in list(previous):
                if path not in first_scan.files and not self._under_unavailable(path, first_scan.unavailable):
                    previous.pop(path, None)
            self.baseline.save(previous)

        self.logger.info("Watching: %s | scan interval: %ss", self.root, self.interval)
        self.logger.info("Press Ctrl+C to stop.")
        while self.running:
            try:
                time.sleep(self.interval)
                current = self.scan()
                events = self.compare(previous, current)
                for event, path in events:
                    self._report(event, path)
                # Keep last known hashes for temporarily inaccessible files.
                updated = current.files.copy()
                for path, digest in previous.items():
                    if path not in updated and self._under_unavailable(path, current.unavailable):
                        updated[path] = digest
                if events:
                    self.baseline.save(updated)
                previous = updated
            except KeyboardInterrupt:
                self.running = False
            except Exception:
                self.logger.exception("Unexpected monitoring error; monitor will continue.")
        self.logger.info("FileWatch stopped cleanly.")

    def _report(self, event: str, path: str) -> None:
        messages = {"CREATED": "New file detected", "MODIFIED": "File modified",
                    "DELETED": "File deleted"}
        self.logger.warning("ALERT: %s: %s", messages.get(event, event), path)


def main() -> int:
    project_dir = Path(__file__).resolve().parent
    try:
        config = load_config(project_dir / "config.json")
        watch_path = Path(config["watch_path"])
        if not watch_path.is_absolute():
            watch_path = project_dir / watch_path
        logger = configure_logging(project_dir / "filewatch.log")
        baseline = SignedBaseline(project_dir / "baseline.json", project_dir / ".filewatch.key", logger)
        monitor = FileMonitor(watch_path, config["interval_seconds"],
                              config["ignore_patterns"], logger, baseline)
        monitor.run()
        return 0
    except KeyboardInterrupt:
        print("\nFileWatch stopped cleanly.")
        return 0
    except (OSError, ValueError) as exc:
        print(f"FileWatch error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
