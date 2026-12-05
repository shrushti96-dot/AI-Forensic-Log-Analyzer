<div align="center">
  <img src="assets/banner.png" alt="AI Forensic Log Analyzer Banner" width="100%" />
</div>

# AI Forensic Log Analyzer — Cryptographic SIEM & Anomaly Detection

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat&logo=python&logoColor=white)
![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-IsolationForest-F7931E?style=flat&logo=scikit-learn&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.30+-FF4B4B?style=flat&logo=streamlit&logoColor=white)
![Plotly](https://img.shields.io/badge/Plotly-Interactive%20Analytics-3F4F75?style=flat&logo=plotly&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-10B981?style=flat)

**AI Forensic Log Analyzer** is a local-first Security Information and Event Management (SIEM) and forensic log investigation tool that pairs **SHA-256 cryptographic log verification** with **Isolation Forest behavioral anomaly detection**, **rule-based threat classification**, and **explainable triage reporting**.

---

## Problem Statement

System and security logs grow rapidly across Windows channels (`Security`, `Application`, `System`, `Setup`), making manual inspection slow and error-prone. At the same time, plain log files can be altered post-incident without detection unless cryptographic integrity checks are enforced alongside behavioral anomaly analysis.

## Proposed Solution

This project wraps every ingested log entry in a canonical SHA-256 hash envelope and evaluates normalized behavioral features through a persisted `IsolationForest` pipeline paired with deterministic security rules, presenting verified findings in an interactive Streamlit SIEM dashboard.

---

## Key Features (Existing vs. Upgraded)

### Core Preserved Capabilities
- **Cryptographic Log Integrity (`src/integrity.py`):** Canonical SHA-256 hashing on JSON-serialized log records to detect post-write tampering (`VERIFIED` vs `TAMPERED`).
- **Windows Event Log & File Monitoring (`src/win_monitor.py`):** Cross-platform safe wrapper for `win32evtlog` multi-channel capture (`Security`, `Application`, `System`, `Setup`) and `watchdog` file monitoring.
- **Attack & Baseline Simulation (`src/generators.py`):** Generates synthetic normal login/system activity and external brute-force bursts using a unified SIEM schema.

### Newly Engineered Enhancements
- **Unified Ingestion & Real CBS/CSI Parser (`src/log_ingestion.py`):** Normalizes heterogeneous logs (`forensic_logs.json`, space-delimited `Windows_2k.log` CBS/CSI records, pipe-delimited logs, and unstructured text) into a consistent schema.
- **Persisted IsolationForest Pipeline (`src/anomaly_detector.py`):** Replaces ad-hoc `.cat.codes` training with an 8-feature behavioral extractor (`event_rarity`, `source_rarity`, `channel_code`, `event_id_norm`, `is_external_ip`, `is_high_risk_user`, `is_off_hours`, `ip_event_burst`) saved via `joblib`.
- **Threat Classification, Composite Risk Score & Explainability:** Classifies records into clear categories (*Integrity Tampering*, *Credential Brute Force*, *Privilege Escalation*, *Hardware / Peripheral Event*, *Behavioral Outlier*, *Normal Activity*), scores risk from `0–100`, and outputs human-readable explanations for every alert.
- **Interactive SIEM Dashboard & Report Export (`app.py`, `src/report_generator.py`):** Adds Security Event Timeline visualization, search/filtering by channel/severity/integrity/text, custom file upload, and one-click Markdown & CSV forensic report downloads.

---

## System Architecture

<div align="center">
  <img src="assets/architecture.png" alt="AI Forensic Log Analyzer Architecture" width="100%" />
</div>

```mermaid
flowchart LR
    Sources["Log Sources<br/>Windows Event Log / JSONL / Windows_2k.log / Upload"] --> Ingest["Unified Ingestion & Normalization<br/>(src/log_ingestion.py)"]
    Ingest --> Hash["SHA-256 Integrity Check<br/>(src/integrity.py)"]
    Ingest --> Feat["8-Feature Behavioral Extractor<br/>(Rarity, External IP, Burst, Off-Hours)"]
    Feat --> ML["Persisted IsolationForest<br/>(models/forensic_ai_model.joblib)"]
    Hash --> Resolver["Threat Classifier & Risk Scorer<br/>(0-100 Score + Explainable Reasons)"]
    ML --> Resolver
    Resolver --> UI["Streamlit Forensic SIEM Dashboard<br/>(Timeline, Filters, Markdown/CSV Report)"]
```

---

## Algorithms & Technical Implementation

1. **SHA-256 Integrity Envelope:** Each entry stores `{"log_data": {...}, "hash": sha256(json.dumps(log_data, sort_keys=True))}`. Any modification to timestamp, user, IP, or event invalidates the digest and assigns an immediate `Integrity Tampering` classification (`risk_score >= 95`).
2. **Unsupervised Anomaly Detection (`IsolationForest`):** Trained on 1,414 valid records from `data/forensic_logs.json` (`n_estimators=150`, `contamination=0.08`, `random_state=42`). Training-time event/source frequency statistics are saved inside `models/forensic_ai_model.joblib` so inference remains consistent across sessions.
3. **Explainable Hybrid Scoring:** Combines unsupervised outlier flags with deterministic rules (Event ID `4625` brute-force failures, Event ID `4672` privilege assignments, public non-RFC1918 IPs, privileged account targets, off-hours activity) and records explicit reasoning strings per event.

---

## Dashboard Screenshot

![AI Forensic Log Analyzer Dashboard](assets/siem_dashboard.png)

---

## Project Structure

```text
AI-Forensic-Log-Analyzer/
├── app.py                          # Interactive Streamlit Forensic SIEM dashboard
├── requirements.txt                # Python dependencies
├── .gitignore
├── .github/workflows/ci.yml        # Automated Python 3.11/3.12 unit test CI
├── LICENSE                         # MIT License
├── src/
│   ├── __init__.py
│   ├── integrity.py                # Canonical SHA-256 hashing & tamper verification
│   ├── log_ingestion.py            # Multi-format parsers & schema normalization
│   ├── anomaly_detector.py         # IsolationForest pipeline, risk scoring & explanations
│   ├── report_generator.py         # Markdown & KPI forensic report builder
│   ├── generators.py               # Unified baseline & brute-force burst simulators
│   └── win_monitor.py              # Windows Event Log & watchdog directory monitors
├── scripts/
│   ├── train_model.py              # Reproducible IsolationForest training CLI
│   ├── generate_sample_logs.py     # Append simulated baseline + attack logs
│   └── import_windows_logs.py      # Parse raw Windows_2k.log into signed JSONL
├── data/
│   ├── forensic_logs.json          # Preserved multi-channel signed JSONL dataset
│   └── Windows_2k.log              # Benchmark Windows CBS/CSI log file
├── models/
│   ├── forensic_ai_model.joblib    # Persisted IsolationForest artifact & reference stats
│   └── model_metadata.json         # Training metadata
├── assets/                         # Project banner & verified dashboard screenshot
└── tests/
    └── test_analyzer.py            # Unit & integration test suite
```

---

## Installation & Usage

### Setup
```bash
git clone https://github.com/shrushti96-dot/AI-Forensic-Log-Analyzer.git
cd AI-Forensic-Log-Analyzer
pip install -r requirements.txt
```

### Run Unit Tests
```bash
python -m unittest discover -s tests -v
```

### Retrain IsolationForest Model (Optional)
```bash
python scripts/train_model.py
```

### Launch SIEM Dashboard
```bash
python -m streamlit run app.py
```
Open `http://localhost:8501` in your browser.

---

## Verified Scope & Limitations

- **Benchmark Environment:** Verified on Windows 11 (AMD64), 8-core / 16-thread `AuthenticAMD` CPU, 15.4 GB RAM, Python 3.12.10, `scikit-learn 1.9.1`, `streamlit 1.67.0`.
- **Unsupervised Anomaly Detection:** Because `forensic_logs.json` does not carry ground-truth attack/benign labels for supervised evaluation, no fabricated precision/recall accuracy percentages are claimed. Detection combines unsupervised `IsolationForest` outlier flags with deterministic security heuristics.
- **Windows Event Log Capture:** Live `win32evtlog` capture requires Windows with `pywin32`, and reading the `Security` channel requires Administrator privileges. All other features (JSONL analysis, `Windows_2k.log` parsing, file upload, model training, dashboard) run cross-platform.

---

## Future Enhancements

- Add persistent SQLite/DuckDB indexing for multi-gigabyte log archives.
- Implement stateful sliding-window brute-force correlation across time intervals.
- Support syslog (RFC 5424) and Windows EVTX binary ingestion.

---

## Contributor & License

- **Author:** Shrushti Shinde ([`shrushti96-dot`](https://github.com/shrushti96-dot))
- **License:** [MIT License](LICENSE)
