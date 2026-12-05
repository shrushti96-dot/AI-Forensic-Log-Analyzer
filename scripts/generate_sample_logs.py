"""CLI helper to append synthetic normal activity and attack-burst logs."""

import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from src.generators import generate_baseline_logs, simulate_attack_burst


def main():
    target_path = os.path.join(ROOT_DIR, "data", "forensic_logs.json")
    baseline = generate_baseline_logs(target_path, count=20)
    attacks = simulate_attack_burst(target_path, count=5)
    print(f"Appended {len(baseline)} baseline logs and {len(attacks)} simulated attack logs to {target_path}.")


if __name__ == "__main__":
    main()
