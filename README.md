# Final-defensive-file-integrity-monitor

# FileSentinel

## Overview

FileSentinel is a defensive file integrity monitoring tool written in Python. It creates a baseline of a chosen directory by recording file paths, SHA256 hashes, file sizes, modification timestamps, and file extensions. On later scans, it compares the current state of the directory against the saved baseline and reports any changes.

The tool is designed to help detect:

- file modification
- file deletion
- new file creation
- likely file renames
- suspicious newly added script and executable files

This project was built to be OS agnostic by using standard Python libraries and cross-platform path handling with `pathlib`.

## Features

- Recursively scans a selected folder
- Creates a baseline JSON file for future comparison
- Detects added files
- Detects deleted files
- Detects modified files using SHA256 hash comparison
- Detects likely renamed files by matching hashes between deleted and added files
- Flags suspicious newly added script and executable file types
- Optionally saves scan results to a JSON report file
- Uses only Python standard library modules

## Suspicious File Types

The tool currently flags newly added files with these extensions as suspicious:

- `.exe`
- `.dll`
- `.bat`
- `.cmd`
- `.ps1`
- `.vbs`
- `.js`
- `.jar`
- `.sh`
- `.py`
- `.pl`
- `.scr`
- `.com`

## Requirements

- Python 3.x
- No third-party libraries required

## How It Works

### Baseline Mode

The tool scans a chosen directory recursively and stores metadata for each file, including:

- relative file path
- SHA256 hash
- file size
- last modified timestamp
- file extension

This information is saved to a JSON baseline file.

### Scan Mode

The tool rescans the target directory and compares the current file state against the saved baseline. It reports:

- **Added** files that are now present but were not in the baseline
- **Deleted** files that were present in the baseline but are now missing
- **Modified** files whose SHA256 hashes changed
- **Renamed** files when a deleted file and an added file share the same hash
- **Suspicious Added** files when a new file has a suspicious extension

## Project Structure

```text
FileSentinel/
├── filesentinel.py
├── README.md
├── examples/
│   ├── sample_baseline.json
│   └── sample_report.json
└── demo_folder/
````

Usage
1. Create a baseline
python filesentinel.py baseline demo_folder

This creates a baseline JSON file, by default named baseline.json.

2. Scan the folder against the baseline
python filesentinel.py scan demo_folder

This compares the current folder contents against the baseline and prints a report.

3. Scan and save a report
python filesentinel.py scan demo_folder --report report.json

This performs the scan and also saves the output to report.json.

4. Use a custom baseline file
python filesentinel.py baseline demo_folder --output mybaseline.json
python filesentinel.py scan demo_folder --baseline mybaseline.json
Example Output
=== File Integrity Scan Report ===

ADDED (2):
  - evil.ps1
  - newfile.txt

DELETED (1):
  - keepme.txt

MODIFIED (1):
  - notes.txt

SUSPICIOUS_ADDED (1):
  - evil.ps1

RENAMED (1):
  - oldname.txt -> renamed.txt


Example Workflow
Create a test directory with files inside it.
Run FileSentinel in baseline mode to create a snapshot.
Modify, delete, add, and rename files in the monitored folder.
Run FileSentinel in scan mode.
Review the terminal output or save a report as JSON.
Defensive Use Case

FileSentinel is intended as a defensive security tool for identifying unauthorized or unexpected changes in monitored directories. It can help detect file tampering, accidental deletion, suspicious file drops, and potential persistence-related scripts or executables added to a folder after the original baseline was created.

Why It Is OS Agnostic

This tool is OS agnostic because it uses:

Python standard library modules
pathlib for cross-platform path handling
no Windows-specific APIs
no platform-specific dependencies

As a result, it can be run on Windows, Linux, or macOS as long as Python 3 is installed.

Files in This Repository
filesentinel.py : main Python tool
README.md : project documentation
examples/sample_baseline.json : example baseline file
examples/sample_report.json : example scan report
Limitations
Rename detection is based on matching hashes between deleted and added files
If a file is renamed and modified at the same time, it may appear as a deletion plus an addition instead of a rename
The tool performs on-demand scans and is not a real-time monitoring agent
Very large directories may take longer to scan because each file is hashed
