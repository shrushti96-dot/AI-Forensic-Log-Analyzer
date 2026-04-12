import os
import json
import hashlib

def process_folder(folder_path):
    for filename in os.listdir(folder_path):
        if filename.endswith(".log") or filename.endswith(".txt"):
            with open(os.path.join(folder_path, filename), "r") as f:
                for line in f:
                    # Yahan aapka Normalization logic aayega (Phase 1)
                    # Har line ko JSON mein convert karke save_to_forensic_file() mein bhejein
                    pass
    print(f"✅ Successfully processed all files in {folder_path}")