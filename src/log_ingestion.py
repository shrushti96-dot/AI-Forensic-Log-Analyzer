"""Log ingestion, schema normalization, and multi-format log parsers."""

import json
import os
import re
from typing import Any, Dict, List, Optional

import pandas as pd

from src.integrity import verify_log_integrity, wrap_signed_entry

# Regular expression for standard Windows CBS/CSI log lines (e.g., Windows_2k.log)
_WIN_CBS_PATTERN = re.compile(
    r"^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\s+(\w+)\s+(\w+)\s+(.*)$"
)

REQUIRED_COLUMNS = [
    "timestamp",
    "channel",
    "event_id",
    "event",
    "user",
    "ip",
    "source",
]


def normalize_log_record(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalizes partial log dictionaries into a consistent SIEM record schema."""
    channel = str(raw.get("channel") or "Application").strip() or "Application"
    event_name = str(raw.get("event") or "Unknown_Event").strip() or "Unknown_Event"

    raw_eid = raw.get("event_id", 0)
    try:
        event_id = int(raw_eid) if raw_eid is not None and str(raw_eid).strip() != "" else 0
    except (TypeError, ValueError):
        event_id = 0

    record = {
        "timestamp": str(raw.get("timestamp") or "1970-01-01 00:00:00").strip(),
        "channel": channel,
        "event_id": event_id,
        "event": event_name,
        "user": str(raw.get("user") or "SYSTEM").strip() or "SYSTEM",
        "ip": str(raw.get("ip") or "Local_Machine").strip() or "Local_Machine",
        "source": str(raw.get("source") or "Unknown_Source").strip() or "Unknown_Source",
    }
    if "raw_data" in raw and raw["raw_data"]:
        record["raw_data"] = str(raw["raw_data"])
    return record


def parse_raw_log_line(line: str, default_channel: str = "System") -> Optional[Dict[str, Any]]:
    """
    Parses a single raw log line from Windows CBS/CSI logs, pipe-delimited logs,
    or unstructured text into a normalized log dictionary.
    """
    stripped = line.strip()
    if not stripped:
        return None

    # 1. Windows CBS/CSI format: "2016-09-28 04:30:30, Info                  CBS    Message..."
    cbs_match = _WIN_CBS_PATTERN.match(stripped)
    if cbs_match:
        ts, level, component, message = cbs_match.groups()
        lower_msg = message.lower()
        if level.lower() in ("error", "warning") or "fail" in lower_msg:
            event_label = f"{component}_{level}_Event"
        else:
            event_label = f"{component}_Activity"
        return normalize_log_record(
            {
                "timestamp": ts,
                "channel": default_channel,
                "event_id": 1001 if level.lower() == "error" else 1000,
                "event": event_label,
                "user": "SYSTEM",
                "ip": "Local_Machine",
                "source": f"Windows_{component}",
                "raw_data": message[:160],
            }
        )

    # 2. Pipe-delimited format: "Timestamp | Event | User | IP"
    if "|" in stripped:
        parts = [p.strip() for p in stripped.split("|")]
        if len(parts) >= 4:
            return normalize_log_record(
                {
                    "timestamp": parts[0],
                    "channel": "Security" if "login" in parts[1].lower() else default_channel,
                    "event_id": 4625 if "fail" in parts[1].lower() else 0,
                    "event": parts[1],
                    "user": parts[2],
                    "ip": parts[3],
                    "source": parts[4] if len(parts) > 4 else "Imported_Pipe_Log",
                }
            )

    # 3. Generic text fallback
    return normalize_log_record(
        {
            "timestamp": "1970-01-01 00:00:00",
            "channel": default_channel,
            "event_id": 0,
            "event": "Unstructured_Log_Line",
            "user": "SYSTEM",
            "ip": "Local_Machine",
            "source": "Raw_Log_Import",
            "raw_data": stripped[:160],
        }
    )


def append_signed_log(log_data: Dict[str, Any], file_path: str) -> Dict[str, Any]:
    """Normalizes, SHA-256 signs, and appends a log entry to JSONL storage."""
    os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
    normalized = normalize_log_record(log_data)
    entry = wrap_signed_entry(normalized)
    with open(file_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def load_forensic_jsonl(file_path: str) -> pd.DataFrame:
    """
    Loads SHA-256-signed JSONL forensic logs into a normalized DataFrame,
    preserving integrity verification status on each record.
    """
    if not os.path.exists(file_path):
        return pd.DataFrame(columns=REQUIRED_COLUMNS + ["integrity_valid", "integrity_status", "hash"])

    records: List[Dict[str, Any]] = []
    with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
        for line_num, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                payload = json.loads(stripped)
                raw_log = payload.get("log_data")
                stored_hash = payload.get("hash", "")
                if not isinstance(raw_log, dict):
                    continue

                is_valid = verify_log_integrity(raw_log, stored_hash)
                norm = normalize_log_record(raw_log)
                norm["integrity_valid"] = is_valid
                norm["integrity_status"] = "VERIFIED" if is_valid else "TAMPERED"
                norm["hash"] = str(stored_hash)[:16]
                norm["line_number"] = line_num
                records.append(norm)
            except (json.JSONDecodeError, TypeError):
                continue

    if not records:
        return pd.DataFrame(columns=REQUIRED_COLUMNS + ["integrity_valid", "integrity_status", "hash"])

    df = pd.DataFrame(records)
    df["parsed_timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def import_raw_log_file(source_path: str, output_jsonl_path: Optional[str] = None, limit: Optional[int] = None) -> List[Dict[str, Any]]:
    """Parses a raw .log/.txt file into normalized records and optionally writes signed JSONL."""
    if not os.path.exists(source_path):
        raise FileNotFoundError(f"Log file not found: {source_path}")

    parsed: List[Dict[str, Any]] = []
    with open(source_path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            rec = parse_raw_log_line(line)
            if rec is not None:
                parsed.append(rec)
                if output_jsonl_path:
                    append_signed_log(rec, output_jsonl_path)
                if limit is not None and len(parsed) >= limit:
                    break
    return parsed
