# FileSentinel

## Overview

FileSentinel is a defensive file integrity monitoring tool written in Python. It creates a baseline of a chosen directory by recording file paths, SHA256 hashes, file sizes, and modification timestamps. On later scans, it compares the current state of the directory against the saved baseline and reports changes.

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

This information is saved to a JSON file.

### Scan Mode

The tool rescans the target directory and compares the current files against the saved baseline. It reports:

- **Added** files that are now present but were not in the baseline
- **Deleted** files that were in the baseline but are now missing
- **Modified** files whose hashes changed
- **Renamed** files when a deleted file and an added file share the same hash
- **Suspicious Added** files when a new file has a suspicious extension

## Usage

### 1. Create a baseline

```bash
python filesentinel.py baseline demo_folder
This creates a baseline.json file.

2. Scan the folder against the baseline
python filesentinel.py scan demo_folder
3. Scan and save a JSON report
python filesentinel.py scan demo_folder --report report.json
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
Create a folder with test files
Run baseline mode
Modify, delete, add, and rename files
Run scan mode
Review terminal output or saved report JSON
Files in This Repository
filesentinel.py : main tool
README.md : project documentation
examples/sample_baseline.json : example baseline output
examples/sample_report.json : example scan report
Limitations
Rename detection is based on matching hashes between deleted and added files
If a file is renamed and modified at the same time, it may appear as a deletion plus an addition instead of a rename
This tool is designed as a defensive monitoring utility for controlled scans, not as a real-time background agent