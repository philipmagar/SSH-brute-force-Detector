import os
import re
import json
from collections import defaultdict
from datetime import datetime, timedelta

def parse_log(filepath):
    """
    Reads auth.log and extracts failed SSH attempts.
    Returns list of dicts: [{timestamp, timestamp_dt, ip, username, raw}, ...]
    """
    pattern = re.compile(
        r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+'
        r'Failed password for (?:invalid user )?(?P<username>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)'
    )
    
    attempts = []
    current_year = datetime.now().year

    # Resolve file path
    target_path = filepath
    if not os.path.exists(target_path):
        script_dir = os.path.dirname(os.path.abspath(__file__))
        alt_path = os.path.join(script_dir, filepath)
        if os.path.exists(alt_path):
            target_path = alt_path
        else:
            print(f"[!] Warning: Log file '{filepath}' not found.")
            return []

    with open(target_path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            # Skip comments or empty lines
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue

            match = pattern.search(line)
            if match:
                ts_str = match.group('timestamp')
                # Standardize multiple spaces in syslog date (e.g. 'May  3' -> 'May 3')
                cleaned_ts = re.sub(r'\s+', ' ', ts_str)
                try:
                    ts_dt = datetime.strptime(f"{current_year} {cleaned_ts}", "%Y %b %d %H:%M:%S")
                except ValueError:
                    ts_dt = datetime.min

                attempts.append({
                    'timestamp': ts_str,
                    'timestamp_dt': ts_dt,
                    'username': match.group('username'),
                    'ip': match.group('ip'),
                    'raw': stripped
                })

    return attempts


def calculate_risk(attempts_in_window):
    """
    Evaluates multi-factor risk for a cluster of failed attempts from an IP.
    Factors considered:
      1. Number of attempts (Volume)
      2. Attack speed / duration (Velocity)
      3. Number of usernames targeted (Password spraying vs targeted brute-force)
      4. High-privilege targets (root, admin, service accounts)
    
    Returns a dict with risk score (0-100), severity, rule name, and metadata.
    """
    count = len(attempts_in_window)
    usernames = [a['username'] for a in attempts_in_window]
    unique_users = list(dict.fromkeys(usernames))  # preserve order while deduping
    user_count = len(unique_users)

    first_dt = attempts_in_window[0]['timestamp_dt']
    last_dt = attempts_in_window[-1]['timestamp_dt']
    duration_seconds = max((last_dt - first_dt).total_seconds(), 1.0)
    
    # Velocity: attempts per minute
    speed_per_min = round((count / duration_seconds) * 60.0, 2)

    # 1. Volume Factor (up to 40 pts)
    if count >= 15:
        volume_score = 40
    elif count >= 10:
        volume_score = 30
    elif count >= 5:
        volume_score = 20
    elif count >= 3:
        volume_score = 15
    else:
        volume_score = count * 5

    # 2. Velocity / Attack Speed Factor (up to 30 pts)
    if duration_seconds <= 10 and count >= 3:
        velocity_score = 30
    elif duration_seconds <= 30 and count >= 3:
        velocity_score = 20
    elif duration_seconds <= 120 and count >= 3:
        velocity_score = 10
    else:
        velocity_score = 5

    # 3. Username Diversity Factor (up to 20 pts)
    if user_count >= 4:
        user_score = 20
    elif user_count >= 2:
        user_score = 12
    else:
        user_score = 5

    # 4. Sensitive Target Bonus (up to 10 pts)
    high_priv_accounts = {'root', 'admin', 'administrator', 'oracle', 'postgres', 'mysql'}
    has_high_priv = any(u.lower() in high_priv_accounts for u in unique_users)
    target_score = 10 if has_high_priv else 0

    # Composite Risk Score (0 - 100)
    raw_score = volume_score + velocity_score + user_score + target_score
    score = min(100, max(0, raw_score))

    # Severity Classification
    if score >= 80:
        severity = "CRITICAL"
    elif score >= 60:
        severity = "HIGH"
    elif score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    # Detection Rule Identification
    if user_count >= 3 and duration_seconds <= 30:
        rule = "RULE-01: Rapid Multi-User Password Spray"
    elif user_count >= 3:
        rule = "RULE-02: Distributed Username Enumeration"
    elif duration_seconds <= 15 and count >= 3:
        rule = "RULE-03: High-Velocity Targeted SSH Brute-Force"
    elif count >= 10:
        rule = "RULE-04: High-Volume Authentication Failure"
    else:
        rule = "RULE-05: Time-Window Threshold Exceeded"

    return {
        'score': score,
        'severity': severity,
        'rule': rule,
        'speed_per_min': speed_per_min,
        'duration_seconds': duration_seconds,
        'unique_users': unique_users
    }


def detect_brute_force(attempts, threshold=3, window_minutes=5):
    """
    Groups failed attempts by IP and analyzes activity within a sliding time window.
    Flags IPs exceeding threshold failures within window_minutes and builds structured incident evidence.
    """
    ip_attempts = defaultdict(list)
    for attempt in attempts:
        ip_attempts[attempt['ip']].append(attempt)

    window_delta = timedelta(minutes=window_minutes)
    threats = []
    incident_counter = 1

    for ip, ip_logs in ip_attempts.items():
        # Sort chronologically
        ip_logs.sort(key=lambda x: x['timestamp_dt'])

        i = 0
        n = len(ip_logs)
        while i < n:
            window_start_dt = ip_logs[i]['timestamp_dt']
            j = i
            # Find all events within window_delta
            while j < n and (ip_logs[j]['timestamp_dt'] - window_start_dt) <= window_delta:
                j += 1

            window_attempts = ip_logs[i:j]
            if len(window_attempts) >= threshold:
                risk = calculate_risk(window_attempts)
                
                # Gather log evidence
                evidence = [
                    {
                        'timestamp': a['timestamp'],
                        'username': a['username'],
                        'raw': a['raw']
                    }
                    for a in window_attempts
                ]

                threats.append({
                    'incident_id': f"INC-{incident_counter:04d}",
                    'ip': ip,
                    'rule': risk['rule'],
                    'timestamp': f"{window_attempts[0]['timestamp']} → {window_attempts[-1]['timestamp']}",
                    'first_timestamp': window_attempts[0]['timestamp'],
                    'last_timestamp': window_attempts[-1]['timestamp'],
                    'duration_seconds': risk['duration_seconds'],
                    'usernames': risk['unique_users'],
                    'attempt_count': len(window_attempts),
                    'risk_score': risk['score'],
                    'severity': risk['severity'],
                    'speed_per_min': risk['speed_per_min'],
                    'evidence': evidence
                })
                incident_counter += 1
                # Advance pointer to end of current detected window
                i = j
            else:
                i += 1

    # Sort alerts by risk score descending
    threats.sort(key=lambda x: x['risk_score'], reverse=True)
    return threats


def export_json_report(threats, json_filepath="alerts.json", jsonl_filepath="alerts.jsonl"):
    """
    Exports structured incident reports containing detection rules, metrics, and evidence to JSON and JSONL.
    """
    # Write JSON array report
    with open(json_filepath, 'w', encoding='utf-8') as f:
        json.dump(threats, f, indent=2)

    # Write JSONL stream report
    with open(jsonl_filepath, 'w', encoding='utf-8') as f:
        for item in threats:
            f.write(json.dumps(item) + '\n')


def print_report(threats, window_minutes=5):
    """Formats and prints detailed security alerts and summary report."""
    if not threats:
        print("[+] No brute-force or password spraying attacks detected.")
        return

    print("\n" + "=" * 78)
    print(f"             SSH BRUTE-FORCE DETECTION & RISK ANALYSIS REPORT")
    print("=" * 78)
    print(f"Time Window: {window_minutes} minutes | Severity Scale: LOW (<40), MEDIUM (40-59), HIGH (60-79), CRITICAL (80+)")
    print(f"Total Suspicious Incidents Detected: {len(threats)}\n")

    # Detailed Incident Alerts
    for idx, t in enumerate(threats, 1):
        users_str = ", ".join(t['usernames'])
        if len(t['usernames']) > 5:
            users_str = ", ".join(t['usernames'][:5]) + f" (+{len(t['usernames']) - 5} more)"

        print(f"--- [ALERT #{idx}] {t['severity']} (Risk Score: {t['risk_score']}/100) ---")
        print(f"  Incident ID    : {t['incident_id']}")
        print(f"  Detection Rule : {t['rule']}")
        print(f"  Timestamp      : {t['timestamp']} ({t['duration_seconds']:.1f}s window)")
        print(f"  IP Address     : {t['ip']}")
        print(f"  Usernames      : {users_str} ({len(t['usernames'])} unique targeted)")
        print(f"  Attempt Count  : {t['attempt_count']} failures ({t['speed_per_min']} attempts/min)")
        print(f"  Evidence Items : {len(t['evidence'])} raw log records attached")
        print()

    # Overview Summary Table
    print("=" * 78)
    print("THREAT SUMMARY OVERVIEW")
    print("-" * 78)
    print(f"{'IP Address':<18} {'Attempts':<10} {'Score':<8} {'Severity':<10} {'Detection Rule'}")
    print("-" * 78)
    for t in threats:
        print(f"{t['ip']:<18} {t['attempt_count']:<10} {t['risk_score']:<8} {t['severity']:<10} {t['rule']}")
    print("=" * 78 + "\n")


if __name__ == "__main__":
    LOG_FILE = "sample_auth.log"
    THRESHOLD = 3        # Flag if 3+ failed attempts occur in window
    WINDOW_MINUTES = 5   # Configurable time-window period in minutes
    JSON_OUT = "alerts.json"
    JSONL_OUT = "alerts.jsonl"

    print(f"[*] Analyzing {LOG_FILE} (Window: {WINDOW_MINUTES} min, Threshold: {THRESHOLD} attempts)...")

    attempts = parse_log(LOG_FILE)
    print(f"[*] Found {len(attempts)} failed login attempts parsed from log.\n")

    threats = detect_brute_force(attempts, threshold=THRESHOLD, window_minutes=WINDOW_MINUTES)
    print_report(threats, window_minutes=WINDOW_MINUTES)

    export_json_report(threats, json_filepath=JSON_OUT, jsonl_filepath=JSONL_OUT)
    print(f"[+] Structured alerts saved to '{JSON_OUT}' and '{JSONL_OUT}' with attached log evidence.\n")


