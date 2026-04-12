import win32evtlog
import json
import hashlib
from datetime import datetime
import time
import threading

# All channels you requested
LOG_CHANNELS = ['Security', 'Application', 'System', 'Setup']

# Mapping IDs to Human Readable Names for Comparison
ID_MAP = {
    4624: "User_Login_Success",
    4625: "User_Login_FAILED",
    4672: "Admin_Privilege_Assigned",
    6416: "Hardware_Plug_In",
    256:  "Brave_Browser_Activity",
    7040: "Service_Status_Change",
    1:    "Process_Started",
    21:   "Remote_Desktop_Logon",
    23:   "Remote_Desktop_Logoff",
    24:   "RDP_Session_Disconnected",
    11:   "File_System_Core_Change",
    31:   "BitLocker_Drive_Detection",
    157:  "Disk_Reliability_Alert",
    8224: "Security_Center_Service_Event"
}

def save_to_forensic_file(log_obj):
    # Forensic Integrity: Cryptographic hashing
    log_hash = hashlib.sha256(json.dumps(log_obj, sort_keys=True).encode()).hexdigest()
    entry = {"log_data": log_obj, "hash": log_hash}
    with open("forensic_logs.json", "a") as f:
        f.write(json.dumps(entry) + "\n")

def monitor_channel(channel_name):
    print(f"📡 Monitoring: {channel_name}")
    try:
        handle = win32evtlog.OpenEventLog(None, channel_name)
        flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        
        while True:
            events = win32evtlog.ReadEventLog(handle, flags, 0)
            if not events:
                time.sleep(2)
                continue
            
            for event in events:
                eid = event.EventID & 0xFFFF # Masking for clean IDs
                
                log_entry = {
                    "timestamp": str(event.TimeGenerated),
                    "channel": channel_name,
                    "event_id": eid,
                    "event": ID_MAP.get(eid, f"Other_Activity_{eid}"),
                    "user": str(event.StringInserts[0]) if event.StringInserts else "SYSTEM",
                    "source": str(event.SourceName),
                    "ip": "Local_Machine"
                }
                
                save_to_forensic_file(log_entry)
                
                # Live comparison print
                if eid in ID_MAP:
                    print(f"✅ MATCH FOUND: ID {eid} -> {ID_MAP[eid]}")

            time.sleep(1)
    except Exception as e:
        print(f"⚠️ Error on {channel_name}: {e}")

def start_siem():
    print("🚀 SIEM ACTIVE: Analyzing Multi-Channel Windows Logs...")
    for channel in LOG_CHANNELS:
        t = threading.Thread(target=monitor_channel, args=(channel,))
        t.daemon = True
        t.start()
    
    try:
        while True: time.sleep(1)
    except KeyboardInterrupt:
        print("\n🛑 Monitor Stopped.")

if __name__ == "__main__":
    start_siem()