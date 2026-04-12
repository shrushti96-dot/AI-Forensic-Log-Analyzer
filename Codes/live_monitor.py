import time
import json
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class LogHandler(FileSystemEventHandler):
    def on_modified(self, event):
        if event.src_path.endswith("forensic_logs.json"):
            print(f"🕵️ New Activity Detected in Logs! Updating AI Analysis...")
            # Yahan tum apna AI/Dashboard update trigger kar sakte ho

if __name__ == "__main__":
    event_handler = LogHandler()
    observer = Observer()
    observer.schedule(event_handler, path='.', recursive=False)
    observer.start()
    print("🚀 Live Forensic Monitor Active... (Waiting for logs)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()