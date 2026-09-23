# SSH Brute-Force Detector

A lightweight Python tool that detects SSH brute-force and password spraying attacks from `auth.log` using **time-window analysis** and **risk scoring**.

---

## Features

* **Time-Window Analysis:** Tracks failed attempts per IP within a configurable period (e.g. 5 minutes).
* **Multi-Factor Risk Scoring:** Scores threats (0–100) based on attempt volume, attack speed, and targeted usernames.
* **Severity Levels:** Categorizes alerts into `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.
* **JSON/JSONL Reports:** Saves structured incident reports with raw log evidence to `alerts.json` and `alerts.jsonl`.

---

## How to Run

```bash
# Run detector on default log
python detector.py

# Run test verification suite
python test_detector.py
```

---

## Configuration

In `detector.py`:

```python
LOG_FILE = "sample_auth.log"  # Log file to analyze
THRESHOLD = 3                 # Failed attempts to trigger alert
WINDOW_MINUTES = 5            # Time window in minutes
```

---

## Example Output

### Terminal Alert
```text
--- [ALERT #1] CRITICAL (Risk Score: 85/100) ---
  Detection Rule : RULE-01: Rapid Multi-User Password Spray
  Timestamp      : Jun 01 10:00:01 → Jun 01 10:00:09 (8.0s window)
  IP Address     : 198.51.100.25
  Usernames      : admin, root, test, guest, service (5 unique targeted)
  Attempt Count  : 5 failures (37.5 attempts/min)
```

### JSON Report (`alerts.json`)
```json
[
  {
    "incident_id": "INC-0001",
    "ip": "198.51.100.25",
    "rule": "RULE-01: Rapid Multi-User Password Spray",
    "timestamp": "Jun 01 10:00:01 → Jun 01 10:00:09",
    "usernames": ["admin", "root", "test", "guest", "service"],
    "attempt_count": 5,
    "risk_score": 85,
    "severity": "CRITICAL",
    "evidence": [
      {
        "timestamp": "Jun 01 10:00:01",
        "username": "admin",
        "raw": "Jun 01 10:00:01 server sshd[2101]: Failed password for invalid user admin from 198.51.100.25 port 55101 ssh2"
      }
    ]
  }
]
```

---

## Test Verification Results

Tested against `test_auth.log` with a threshold of **3 attempts / 5 minutes**:

| Scenario | IP | Attempts | Risk Score | Severity | Detected? |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Normal User (Single Typo)** | `10.0.0.15` | 1 | — | None | **No** |
| **Normal User (Spaced Failures)** | `10.0.0.22` | 2 | — | None | **No** |
| **Rapid Password Spray** | `198.51.100.25` | 5 | 80/100 | `CRITICAL` | **Yes** |
| **Fast Root Brute-Force** | `203.0.113.88` | 6 | 65/100 | `HIGH` | **Yes** |
| **Slow Brute-Force** | `192.0.2.77` | 3 | 30/100 | `LOW` | **Yes** |
| **High-Volume Attack** | `185.220.101.5` | 12 | 65/100 | `HIGH` | **Yes** |



