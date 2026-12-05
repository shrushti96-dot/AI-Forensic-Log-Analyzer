"""Synthetic baseline and attack-simulation log generators using unified SIEM schema."""

import random
from datetime import datetime, timedelta
from typing import List, Dict, Any

from src.log_ingestion import append_signed_log


def generate_baseline_logs(file_path: str, count: int = 50, seed: int = 42) -> List[Dict[str, Any]]:
    """Generates realistic baseline activity logs with SHA-256 signatures."""
    rng = random.Random(seed)
    users = ["shrushti", "svc_backup", "analyst1", "operator"]
    ips = ["192.168.1.15", "10.0.0.12", "172.16.4.8", "Local_Machine"]
    channels_events = [
        ("Security", 4624, "User_Login_Success", "Microsoft-Windows-Security-Auditing"),
        ("Application", 1000, "Service_Heartbeat", "Application_Monitor"),
        ("System", 7040, "Service_Status_Change", "Service Control Manager"),
    ]

    entries = []
    now = datetime.now()
    for _ in range(count):
        channel, eid, evt, src = rng.choice(channels_events)
        ts = (now - timedelta(minutes=rng.randint(5, 720))).strftime("%Y-%m-%d %H:%M:%S")
        record = {
            "timestamp": ts,
            "channel": channel,
            "event_id": eid,
            "event": evt,
            "user": rng.choice(users),
            "ip": rng.choice(ips),
            "source": src,
        }
        entries.append(append_signed_log(record, file_path))
    return entries


def simulate_attack_burst(file_path: str, count: int = 5, attacker_ip: str = "103.45.12.99") -> List[Dict[str, Any]]:
    """Appends a simulated external brute-force and privilege-escalation sequence."""
    entries = []
    base_time = datetime.now()
    for i in range(count):
        ts = (base_time + timedelta(seconds=i * 2)).strftime("%Y-%m-%d %H:%M:%S")
        record = {
            "timestamp": ts,
            "channel": "Security",
            "event_id": 4625,
            "event": "Windows_Login_FAILED",
            "user": "root",
            "ip": attacker_ip,
            "source": "External_Brute_Force",
        }
        entries.append(append_signed_log(record, file_path))
    return entries
