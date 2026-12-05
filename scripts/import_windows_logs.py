"""CLI helper to parse raw Windows CBS/CSI logs into signed JSONL storage."""

import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from src.log_ingestion import import_raw_log_file


def main():
    raw_path = os.path.join(ROOT_DIR, "data", "Windows_2k.log")
    out_path = os.path.join(ROOT_DIR, "data", "imported_windows_logs.json")
    records = import_raw_log_file(raw_path, output_jsonl_path=out_path, limit=250)
    print(f"Imported {len(records)} normalized records from {raw_path} to {out_path}.")


if __name__ == "__main__":
    main()
