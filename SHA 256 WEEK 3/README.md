# FileWatch — File Integrity Monitor (Week 3)

A Python-based file integrity monitor that continuously watches a directory, detects created/modified/deleted files with SHA-256 hashes, records timestamped events, and handles common filesystem errors without stopping the monitoring loop.

This is a Week 3 extension of the Week 2 file-integrity checker. Keep it in the same GitHub repository as your earlier work when submitting the internship task.

## Features

- Recursive folder monitoring using a configurable polling interval (no third-party packages required).
- SHA-256 hashing in 4 KB chunks.
- Detects file creation, modification, and deletion.
- Timestamped console and `filewatch.log` output using Python's `logging` module.
- Configurable ignore patterns using `fnmatch` (for example `*.tmp`, `.git`, and `__pycache__`).
- Continues after permission errors, files disappearing during a scan, and inaccessible directories; unavailable paths are not incorrectly treated as deleted.
- Clean shutdown with `Ctrl+C`.
- Optional stretch goal implemented: HMAC-SHA256 signature for the saved baseline to detect accidental or unauthorized baseline edits.
- Automated unit tests using temporary directories.

## Project structure

```text
filewatch-week3/
├── filewatch.py             # Monitoring, hashing, logging and HMAC logic
├── main.py                  # Run entry point
├── config.json              # Watch folder, interval and ignore rules
├── README.md                # Setup, usage and test instructions
├── .gitignore               # Excludes runtime state and secrets
├── tests/
│   └── test_filewatch.py    # Automated tests
└── test_folder/             # Safe sample files to monitor
    ├── README.txt
    ├── sample.txt
    └── nested/
        └── example.txt
```

## Requirements

- Python 3.10 or newer
- Windows, macOS, or Linux
- No external Python packages required

## Run it

Open a terminal in the project folder:

```bash
python main.py
```

On some Windows installations, use `py main.py` instead. The first run creates a signed `baseline.json` and a local `.filewatch.key` file. Keep the key private and do not upload it to GitHub. Runtime files are already listed in `.gitignore`.

The default folder is `test_folder`, scanned every 3 seconds. To monitor another folder, edit `config.json`:

```json
{
  "watch_path": "test_folder",
  "interval_seconds": 3,
  "ignore_patterns": ["*.tmp", ".git", ".git/*", "__pycache__/*", "*.pyc"]
}
```

`watch_path` can be an absolute path or a path relative to the project folder. The interval is at least one second. Ignore rules are matched against relative paths and file/directory names.

## Verify the monitor manually

1. Start `python main.py` and wait for the baseline message.
2. Open `test_folder/sample.txt` in an editor, add a line, and save it.
3. Within the configured interval, the terminal should show `ALERT: File modified` and `filewatch.log` should contain a timestamped `MODIFIED` event.
4. Create `test_folder/new.txt`; expect a `CREATED` alert.
5. Delete `test_folder/new.txt`; expect a `DELETED` alert.
6. Create a file ending in `.tmp`; it should be ignored and should not trigger an alert.
7. Press `Ctrl+C`; the program should print/log `FileWatch stopped cleanly.` without a traceback.

Some editors save by writing a temporary file and renaming it. You may therefore see a create/delete event for a temporary file unless its pattern is ignored. This is normal filesystem behavior.

## Run automated tests

From the project folder:

```bash
python -m unittest discover -s tests -v
```

The tests cover SHA-256 output, ignore patterns, create/modify/delete detection, inaccessible-path handling, signed-baseline round trips, and tamper detection.

## Logs and baseline files

- `filewatch.log`: timestamped activity and error messages.
- `baseline.json`: current known file hashes and an HMAC signature.
- `.filewatch.key`: randomly generated local secret used to sign/verify the baseline.

These are generated locally and intentionally excluded from Git. Do not share the HMAC key. If the baseline signature fails, the program logs a warning/error and rebuilds the baseline from the current scan; investigate the message before relying on the new baseline.

### HMAC limitation

HMAC detects changes to the baseline when the secret key remains protected. It cannot protect against an attacker who can modify both the baseline and its key, or who has full control of the machine. Store the key separately and securely for a stronger deployment.

## Design notes

- The monitor uses polling rather than `watchdog`, which keeps setup simple and avoids extra dependencies. A scan compares current SHA-256 hashes with the previous snapshot.
- Files that cannot be read during a scan are treated as temporarily unavailable, not immediately deleted. The monitor logs the issue and continues.
- The baseline and HMAC key are runtime artifacts. The source code, config, tests and sample files are the items to commit.

## Internship completion checklist

- [ ] Start the monitor and demonstrate a file modification alert.
- [ ] Demonstrate a new-file and deleted-file alert.
- [ ] Demonstrate that an ignored `.tmp` file produces no alert.
- [ ] Run the automated tests and confirm they pass.
- [ ] Stop with `Ctrl+C` and confirm clean exit.
- [ ] Push the project to the same GitHub repository used for Week 2.
- [ ] Publish a 30–60 second demo video or 2–3 screenshots on LinkedIn and submit the post URL on the internship dashboard.

## Responsible use

Use FileWatch only on folders and systems you own or are authorized to monitor. This project is for learning file-integrity monitoring and defensive security.
