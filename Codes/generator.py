import json
import hashlib
from datetime import datetime

# 1. Digital Fingerprint (SHA-256 Hash) banane ka function
def generate_hash(data_dict):
    # Dictionary ko string mein convert karke uska unique code banana
    log_string = json.dumps(data_dict, sort_keys=True)
    return hashlib.sha256(log_string.encode()).hexdigest()

# 2. Logs ko file mein save karne ka function
def save_log_to_file(normalized_log):
    # Log ka hash generate karo
    log_hash = generate_hash(normalized_log)
    
    # Log ke saath hash attach kar do (Security ke liye)
    entry = {
        "log_data": normalized_log,
        "hash": log_hash,
        "tamper_proof": True
    }
    
    # File mein save karna
    with open("forensic_logs.json", "a") as f:
        f.write(json.dumps(entry) + "\n")
    
    print(f"✅ Log Secured & Saved! Hash: {log_hash[:10]}...")

# --- Testing the flow ---

# Dummy Raw Logs
raw_windows = "2023-12-23 10:00:01 | EventID=4625 | User=Admin | IP=192.168.1.5"

# Normalizing
log_obj = {
    "timestamp": "2023-12-23 10:00:01",
    "event": "Failed_Login",
    "user": "Admin",
    "ip": "192.168.1.5",
    "source": "Windows_PC"
}

# Save and Secure
save_log_to_file(log_obj)