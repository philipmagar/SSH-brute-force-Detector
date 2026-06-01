# SSH Brute-Force Detector

A simple Python script to detect **SSH brute-force attacks** by analyzing failed login attempts in log files.

---

## Features

* Parses SSH log files
* Extracts failed login attempts
* Counts attempts per IP
* Flags suspicious IPs
* Prints a simple report

---

##How to Run

```bash
python detector.py
```

---

## Configuration

In the code:

```python
LOG_FILE = "sample_auth.log"
THRESHOLD = 5
```

* `LOG_FILE` → your log file
* `THRESHOLD` → number of failed attempts to flag an IP

---

## Example Output

```
IP Address         Attempts   Severity   Time Range
------------------------------------------------------------
192.168.1.100      6          MEDIUM
45.33.22.11        12         HIGH
```

---

## Built With

* Python
* re (regex)
* defaultdict

---

## Purpose

This project is for learning:

* Log analysis
* Basic cybersecurity concepts
* Python data handling

---
