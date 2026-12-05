import json
import os
import tempfile
import unittest

from src.anomaly_detector import analyze_logs, train_isolation_forest
from src.generators import generate_baseline_logs, simulate_attack_burst
from src.integrity import compute_log_hash, verify_log_integrity, wrap_signed_entry
from src.log_ingestion import load_forensic_jsonl, parse_raw_log_line
from src.report_generator import build_summary_stats, generate_markdown_report


class TestForensicLogAnalyzer(unittest.TestCase):
    def test_sha256_integrity_verification(self):
        record = {"timestamp": "2026-01-01 10:00:00", "event": "User_Login_Success", "user": "alice"}
        signed = wrap_signed_entry(record)
        self.assertTrue(verify_log_integrity(signed["log_data"], signed["hash"]))

        tampered = dict(signed["log_data"])
        tampered["user"] = "root"
        self.assertFalse(verify_log_integrity(tampered, signed["hash"]))
        self.assertEqual(len(compute_log_hash(record)), 64)

    def test_parse_windows_cbs_and_pipe_logs(self):
        cbs_line = "2016-09-28 04:30:30, Info                  CBS    Loaded Servicing Stack v6.1"
        parsed = parse_raw_log_line(cbs_line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["timestamp"], "2016-09-28 04:30:30")
        self.assertEqual(parsed["source"], "Windows_CBS")

        pipe_line = "2026-04-01 12:00:00 | Failed_Login | admin | 103.45.12.99"
        parsed_pipe = parse_raw_log_line(pipe_line)
        self.assertEqual(parsed_pipe["event_id"], 4625)
        self.assertEqual(parsed_pipe["channel"], "Security")

    def test_end_to_end_pipeline_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = os.path.join(tmpdir, "logs.json")
            model_file = os.path.join(tmpdir, "model.joblib")

            generate_baseline_logs(log_file, count=30, seed=1)
            simulate_attack_burst(log_file, count=5, attacker_ip="103.45.12.99")

            # Inject a tampered entry manually
            with open(log_file, "a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "log_data": {
                                "timestamp": "2026-04-01 02:00:00",
                                "channel": "Security",
                                "event_id": 4625,
                                "event": "Windows_Login_FAILED",
                                "user": "root",
                                "ip": "103.45.12.99",
                                "source": "TamperTest",
                            },
                            "hash": "0" * 64,
                        }
                    )
                    + "\n"
                )

            df = load_forensic_jsonl(log_file)
            self.assertEqual(len(df), 36)
            self.assertEqual(int((df["integrity_status"] == "TAMPERED").sum()), 1)

            meta = train_isolation_forest(df, model_path=model_file)
            self.assertEqual(meta["training_samples"], 36)

            scored = analyze_logs(df, model_path=model_file)
            self.assertIn("risk_score", scored.columns)
            self.assertIn("explanation", scored.columns)

            tampered_rows = scored[scored["integrity_status"] == "TAMPERED"]
            self.assertGreaterEqual(int(tampered_rows.iloc[0]["risk_score"]), 95)
            self.assertEqual(tampered_rows.iloc[0]["threat_category"], "Integrity Tampering")

            stats = build_summary_stats(scored)
            self.assertEqual(stats["tampered_count"], 1)

            md = generate_markdown_report(scored)
            self.assertIn("AI Forensic Log Analyzer", md)
            self.assertIn("Integrity Tampering", md)


if __name__ == "__main__":
    unittest.main()
