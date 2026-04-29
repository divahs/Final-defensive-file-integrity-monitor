import argparse
import hashlib
import json
from pathlib import Path
from datetime import datetime
from typing import Dict, Any, List


SUSPICIOUS_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar",
    ".sh", ".py", ".pl", ".scr", ".com"
}


def compute_sha256(file_path: Path) -> str:
    """Compute SHA256 hash of a file."""
    sha256 = hashlib.sha256()
    with file_path.open("rb") as f:
        while chunk := f.read(8192):
            sha256.update(chunk)
    return sha256.hexdigest()


def scan_directory(folder: Path) -> Dict[str, Dict[str, Any]]:
    """
    Recursively scan a directory and collect file metadata.
    Returns a dictionary keyed by relative file path.
    """
    results: Dict[str, Dict[str, Any]] = {}

    for file_path in folder.rglob("*"):
        if file_path.is_file():
            try:
                relative_path = str(file_path.relative_to(folder))
                stat = file_path.stat()

                results[relative_path] = {
                    "hash": compute_sha256(file_path),
                    "size": stat.st_size,
                    "modified_time": stat.st_mtime,
                    "extension": file_path.suffix.lower(),
                }
            except Exception as e:
                print(f"[!] Failed to process {file_path}: {e}")

    return results


def save_json(data: Dict[str, Any], output_path: Path) -> None:
    """Save a dictionary to JSON."""
    with output_path.open("w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


def load_json(input_path: Path) -> Dict[str, Any]:
    """Load JSON from file."""
    with input_path.open("r", encoding="utf-8") as f:
        return json.load(f)


def create_baseline(folder: Path, baseline_path: Path) -> None:
    """Create a baseline JSON for the given folder."""
    scan_data = scan_directory(folder)

    baseline = {
        "created_at": datetime.now().isoformat(),
        "target_folder": str(folder.resolve()),
        "files": scan_data,
    }

    save_json(baseline, baseline_path)
    print(f"[+] Baseline created: {baseline_path}")
    print(f"[+] Files recorded: {len(scan_data)}")


def detect_renames(
    added: List[str],
    deleted: List[str],
    current_files: Dict[str, Dict[str, Any]],
    baseline_files: Dict[str, Dict[str, Any]]
) -> tuple[List[Dict[str, str]], List[str], List[str]]:
    """
    Detect likely renames by matching hashes between deleted and added files.
    Returns:
    - list of rename mappings
    - remaining added files
    - remaining deleted files
    """
    renames = []
    used_added = set()
    used_deleted = set()

    for deleted_path in deleted:
        deleted_hash = baseline_files[deleted_path]["hash"]

        for added_path in added:
            if added_path in used_added:
                continue

            added_hash = current_files[added_path]["hash"]

            if deleted_hash == added_hash:
                renames.append({
                    "old_path": deleted_path,
                    "new_path": added_path
                })
                used_deleted.add(deleted_path)
                used_added.add(added_path)
                break

    remaining_added = [p for p in added if p not in used_added]
    remaining_deleted = [p for p in deleted if p not in used_deleted]

    return renames, remaining_added, remaining_deleted


def compare_baseline(folder: Path, baseline_path: Path) -> Dict[str, Any]:
    """Compare current directory state against baseline."""
    baseline = load_json(baseline_path)
    baseline_files = baseline.get("files", {})
    current_files = scan_directory(folder)

    baseline_paths = set(baseline_files.keys())
    current_paths = set(current_files.keys())

    added = sorted(current_paths - baseline_paths)
    deleted = sorted(baseline_paths - current_paths)

    modified = []

    for path in sorted(baseline_paths & current_paths):
        if baseline_files[path]["hash"] != current_files[path]["hash"]:
            modified.append(path)

    renames, added, deleted = detect_renames(
        added, deleted, current_files, baseline_files
    )

    suspicious_added = []
    for path in added:
        ext = current_files[path]["extension"]
        if ext in SUSPICIOUS_EXTENSIONS:
            suspicious_added.append(path)

    report = {
        "added": added,
        "deleted": deleted,
        "modified": modified,
        "renamed": renames,
        "suspicious_added": suspicious_added,
    }

    return report


def print_report(report: Dict[str, Any]) -> None:
    """Print a readable comparison report."""
    print("\n=== File Integrity Scan Report ===")

    for category in ["added", "deleted", "modified", "suspicious_added"]:
        items = report.get(category, [])
        print(f"\n{category.upper()} ({len(items)}):")
        if items:
            for item in items:
                print(f"  - {item}")
        else:
            print("  None")

    renamed = report.get("renamed", [])
    print(f"\nRENAMED ({len(renamed)}):")
    if renamed:
        for item in renamed:
            print(f"  - {item['old_path']} -> {item['new_path']}")
    else:
        print("  None")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="FileSentinel: A cross-platform file integrity monitoring tool."
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    baseline_parser = subparsers.add_parser("baseline", help="Create a baseline for a folder.")
    baseline_parser.add_argument("folder", help="Folder to baseline.")
    baseline_parser.add_argument(
        "--output", default="baseline.json", help="Output baseline JSON file."
    )

    scan_parser = subparsers.add_parser("scan", help="Compare folder against an existing baseline.")
    scan_parser.add_argument("folder", help="Folder to scan.")
    scan_parser.add_argument(
        "--baseline", default="baseline.json", help="Baseline JSON file to compare against."
    )
    scan_parser.add_argument(
        "--report", help="Optional JSON file to save the comparison report."
    )

    args = parser.parse_args()

    folder = Path(args.folder)

    if not folder.exists() or not folder.is_dir():
        print(f"[!] Invalid folder: {folder}")
        return

    if args.command == "baseline":
        create_baseline(folder, Path(args.output))

    elif args.command == "scan":
        baseline_path = Path(args.baseline)
        if not baseline_path.exists():
            print(f"[!] Baseline file not found: {baseline_path}")
            return

        report = compare_baseline(folder, baseline_path)
        print_report(report)

        if args.report:
            report_data = {
                "scanned_at": datetime.now().isoformat(),
                "target_folder": str(folder.resolve()),
                "report": report,
            }
            save_json(report_data, Path(args.report))
            print(f"\n[+] Report saved to: {args.report}")


if __name__ == "__main__":
    main()