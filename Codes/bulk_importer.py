import json
import hashlib
import os

def generate_hash(data_dict):
    """Log entry ka unique fingerprint banana"""
    log_string = json.dumps(data_dict, sort_keys=True)
    return hashlib.sha256(log_string.encode()).hexdigest()

def import_windows_logs(file_path):
    print(f"🚀 Processing {file_path}...")
    count = 0
    
    if not os.path.exists(file_path):
        print(f"❌ Error: {file_path} file nahi mili!")
        return

    try:
        with open(file_path, "r") as log_file, open("forensic_logs.json", "a") as output_file:
            for line in log_file:
                line = line.strip()
                if not line:
                    continue
                
                # Simple Logic: Hum line ko parts mein divide karenge
                # Maan lete hain log format hai: Timestamp | Event | User | IP
                parts = line.split("|")
                
                if len(parts) >= 4:
                    normalized_log = {
                        "timestamp": parts[0].strip(),
                        "event": parts[1].strip(),
                        "user": parts[2].strip(),
                        "ip": parts[3].strip(),
                        "source": "Windows_2k_Dataset"
                    }
                else:
                    # Agar line ka format alag hai toh use generic tarike se treat karein
                    normalized_log = {
                        "timestamp": "2025-12-23", 
                        "event": "Imported_Log",
                        "user": "System",
                        "ip": "0.0.0.0",
                        "source": "Windows_2k_Dataset",
                        "raw_data": line[:50] # Pehle 50 characters
                    }
                
                log_hash = generate_hash(normalized_log)
                entry = {"log_data": normalized_log, "hash": log_hash}
                
                output_file.write(json.dumps(entry) + "\n")
                count += 1
        
        print(f"✅ Successfully imported {count} logs into forensic_logs.json!")
        
    except Exception as e:
        print(f"❌ Error during import: {e}")

if __name__ == "__main__":
    import_windows_logs("Windows_2k.log")