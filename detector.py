import re
from collections import defaultdict
from datetime import datetime

def parse_log(filepath):
    """
    Reads auth.log and extracts failed SSH attempts.
    Returns list of dicts: [{timestamp, ip, raw}, ...]
    """
    pattern = re.compile(
        r'^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}).*'
        r'Failed password.*from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)'
    )
    
    attempts = []

    with open(filepath, 'r') as f:
        for line in f:
            match = pattern.search(line)
            if match:
                attempts.append({
                    'timestamp': match.group('timestamp'),
                    'ip': match.group('ip'),
                    'raw': line.strip()
                })

    return attempts


def detect_brute_force(attempts, threshold=5):
    """
    Groups failed attempts by IP.
    Flags IPs with >= threshold failed attempts.
    """
    ip_counts = defaultdict(int)
    ip_attempts = defaultdict(list)

    # Count + group
    for attempt in attempts:
        ip = attempt['ip']
        ip_counts[ip] += 1
        ip_attempts[ip].append(attempt)

    threats = []

    for ip, count in ip_counts.items():
        if count >= threshold:
            threats.append({
                'ip': ip,
                'failed_attempts': count,
                'first_attempt': ip_attempts[ip][0]['timestamp'],
                'last_attempt': ip_attempts[ip][-1]['timestamp'],
                'severity': 'HIGH' if count >= 10 else 'MEDIUM'
            })

    return threats


def print_report(threats):
    """Simple terminal report."""
    if not threats:
        print(" No brute-force attacks detected.")
        return

    print("\n" + "=" * 60)
    print("SSH BRUTE-FORCE DETECTION REPORT")
    print("=" * 60)
    print(f"{'IP Address':<20} {'Attempts':<10} {'Severity':<10} {'Time Range'}")
    print("-" * 60)

    for t in threats:
        print(f"{t['ip']:<20} {t['failed_attempts']:<10} {t['severity']:<10} "
              f"{t['first_attempt']} → {t['last_attempt']}")

    print("=" * 60)
    print(f"Total attackers flagged: {len(threats)}\n")


if __name__ == "__main__":
    LOG_FILE = "sample_auth.log"
    THRESHOLD = 5  # Flag if 5+ failed attempts

    print(f"Analyzing {LOG_FILE}...\n")

    attempts = parse_log(LOG_FILE)
    print(f"Found {len(attempts)} failed login attempts total.")

    threats = detect_brute_force(attempts, THRESHOLD)

    print_report(threats)
