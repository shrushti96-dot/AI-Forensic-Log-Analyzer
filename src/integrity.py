"""Cryptographic SHA-256 hashing and tamper-verification helpers."""

import hashlib
import json
from typing import Any, Dict


def compute_log_hash(log_data: Dict[str, Any]) -> str:
    """Computes a canonical SHA-256 digest for a normalized log dictionary."""
    canonical = json.dumps(log_data, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def wrap_signed_entry(log_data: Dict[str, Any]) -> Dict[str, Any]:
    """Wraps a log dictionary with its SHA-256 cryptographic signature."""
    return {"log_data": log_data, "hash": compute_log_hash(log_data)}


def verify_log_integrity(log_data: Dict[str, Any], stored_hash: str) -> bool:
    """Returns True when the computed SHA-256 hash matches stored_hash."""
    if not isinstance(log_data, dict) or not isinstance(stored_hash, str) or not stored_hash:
        return False
    return compute_log_hash(log_data) == stored_hash
