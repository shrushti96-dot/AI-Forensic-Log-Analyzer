import json
import hashlib

def save_log(log_obj):
    # Forensic Integrity: SHA-256 Hashing
    log_hash = hashlib.sha256(json.dumps(log_obj, sort_keys=True).encode()).hexdigest()
    entry = {"log_data": log_obj, "hash": log_hash}
    with open("forensic_logs.json", "a") as f:
        f.write(json.dumps(entry) + "\n")

# Fake Attack Simulation: Added 'channel' field to match SIEM format
for i in range(5):
    attack_log = {
        "timestamp": f"2023-12-23 23:10:0{i}",
        "channel": "Security", # <--- Yeh add karna zaroori hai
        "event_id": 4625,      # Failed Login ID
        "event": "Windows_Login_FAILED",
        "user": "root",
        "ip": "103.45.12.99",
        "source": "External_Brute_Force"
    }
    save_log(attack_log)

print("🚀 Attack simulated with proper SIEM format! Now refresh your Dashboard.")