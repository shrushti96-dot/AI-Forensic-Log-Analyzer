"""Cross-platform safe Windows Event Log & watchdog file monitor utilities."""

import time
from typing import Dict

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from src.log_ingestion import append_signed_log

LOG_CHANNELS = ["Security", "Application", "System", "Setup"]

EVENT_ID_MAP: Dict[int, str] = {
    4624: "User_Login_Success",
    4625: "User_Login_FAILED",
    4672: "Admin_Privilege_Assigned",
    6416: "Hardware_Plug_In",
    256: "Browser_Activity",
    7040: "Service_Status_Change",
    1: "Process_Started",
    21: "Remote_Desktop_Logon",
    23: "Remote_Desktop_Logoff",
    24: "RDP_Session_Disconnected",
    11: "File_System_Core_Change",
    31: "BitLocker_Drive_Detection",
    157: "Disk_Reliability_Alert",
    8224: "Security_Center_Service_Event",
}


def capture_windows_channel_snapshot(channel_name: str, output_path: str, max_events: int = 50) -> int:
    """
    Captures recent Windows Event Log entries from a specified channel.
    Requires Windows + pywin32 (and Administrator rights for Security channel).
    """
    try:
        import win32evtlog  # type: ignore
    except ImportError as exc:
        raise RuntimeError("pywin32 is required on Windows to read native Windows Event Logs.") from exc

    handle = win32evtlog.OpenEventLog(None, channel_name)
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    captured = 0
    try:
        events = win32evtlog.ReadEventLog(handle, flags, 0)
        for event in events[:max_events]:
            eid = int(event.EventID) & 0xFFFF
            record = {
                "timestamp": str(event.TimeGenerated),
                "channel": channel_name,
                "event_id": eid,
                "event": EVENT_ID_MAP.get(eid, f"Other_Activity_{eid}"),
                "user": str(event.StringInserts[0]) if event.StringInserts else "SYSTEM",
                "source": str(event.SourceName),
                "ip": "Local_Machine",
            }
            append_signed_log(record, output_path)
            captured += 1
    finally:
        win32evtlog.CloseEventLog(handle)
    return captured


class ForensicFileHandler(FileSystemEventHandler):
    """Watches a forensic JSONL file for live modifications."""

    def __init__(self, target_filename: str = "forensic_logs.json", on_change=None):
        self.target_filename = target_filename
        self.on_change = on_change

    def on_modified(self, event):
        if not event.is_directory and event.src_path.endswith(self.target_filename):
            if self.on_change:
                self.on_change(event.src_path)
            else:
                print(f"[LiveMonitor] Detected update in {event.src_path}")


def watch_directory(directory: str = ".", target_filename: str = "forensic_logs.json"):
    """Starts a blocking watchdog observer on the target directory."""
    observer = Observer()
    observer.schedule(ForensicFileHandler(target_filename=target_filename), path=directory, recursive=False)
    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
