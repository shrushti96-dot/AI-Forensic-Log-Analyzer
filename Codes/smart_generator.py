import json
import hashlib
import random
from datetime import datetime, timedelta

def save_log(log_obj):
    log_hash = hashlib.sha256(json.dumps(log_obj, sort_keys=True).encode()).hexdigest()
    entry = {"log_data": log_obj, "hash": log_hash}
    with open("forensic_logs.json", "a") as f:
        f.write(json.dumps(entry) + "\n")

users = ["admin", "user1", "manager", "guest"]
ips = ["192.168.1.5", "10.0.0.1", "172.16.254.1", "103.45.12.99"]

# 1. Normal Activity (Training Data)
for _ in range(50):
    log = {
        "timestamp": (datetime.now() - timedelta(minutes=random.randint(1, 1000))).strftime("%Y-%m-%d %H:%M:%S"),
        "event": "Login_Success",
        "user": random.choice(users),
        "ip": random.choice(ips[:-1]), # Safe IPs
        "source": "Web_Portal"
    }
    save_log(log)

# 2. Brute Force Attack Simulation (Malicious Data)
attacker_ip = "103.45.12.99"
for _ in range(10):
    log = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "event": "Failed_Login",
        "user": "admin",
        "ip": attacker_ip,
        "source": "Web_Portal"
    }
    save_log(log)

print("✅ 60+ Logs created (Normal + Attacks). AI training data ready!")