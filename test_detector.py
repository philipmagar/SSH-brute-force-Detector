"""
Verification script for SSH Brute-Force Detector.
Tests benign login behavior and different attack patterns against expected classifications.
"""

from detector import parse_log, detect_brute_force, export_json_report

def run_tests():
    test_log = "test_auth.log"
    threshold = 3
    window_minutes = 5

    print("=" * 70)
    print("RUNNING DETECTOR VERIFICATION SUITE")
    print(f"Dataset: {test_log} | Threshold: {threshold} attempts | Window: {window_minutes} mins")
    print("=" * 70)

    attempts = parse_log(test_log)
    print(f"[*] Total parsed log entries: {len(attempts)}")

    threats = detect_brute_force(attempts, threshold=threshold, window_minutes=window_minutes)
    threat_map = {t['ip']: t for t in threats}

    # Test Cases Definitions
    test_cases = [
        {
            "scenario": "Benign User Typo (1 attempt)",
            "ip": "10.0.0.15",
            "attempts": 1,
            "should_detect": False,
            "min_score": 0,
            "expected_severity": None,
            "expected_rule": None
        },
        {
            "scenario": "Benign Spaced Failures (2 attempts >5m apart)",
            "ip": "10.0.0.22",
            "attempts": 2,
            "should_detect": False,
            "min_score": 0,
            "expected_severity": None,
            "expected_rule": None
        },
        {
            "scenario": "Rapid Multi-User Password Spray (5 users in 8s)",
            "ip": "198.51.100.25",
            "attempts": 5,
            "should_detect": True,
            "min_score": 80,
            "expected_severity": "CRITICAL",
            "expected_rule": "RULE-01: Rapid Multi-User Password Spray"
        },
        {
            "scenario": "High-Velocity Root Brute-Force (6 attempts in 10s)",
            "ip": "203.0.113.88",
            "attempts": 6,
            "should_detect": True,
            "min_score": 65,
            "expected_severity": "HIGH",
            "expected_rule": "RULE-03: High-Velocity Targeted SSH Brute-Force"
        },
        {
            "scenario": "Moderate Baseline Brute-Force (3 attempts in 2m)",
            "ip": "192.0.2.77",
            "attempts": 3,
            "should_detect": True,
            "min_score": 30,
            "expected_severity": "LOW",
            "expected_rule": "RULE-05: Time-Window Threshold Exceeded"
        },
        {
            "scenario": "High-Volume Admin Brute-Force (12 attempts in 22s)",
            "ip": "185.220.101.5",
            "attempts": 12,
            "should_detect": True,
            "min_score": 65,
            "expected_severity": "HIGH",
            "expected_rule": "RULE-04: High-Volume Authentication Failure"
        }
    ]

    all_passed = True

    print("\n" + f"{'Scenario':<46} {'IP':<16} {'Score':<8} {'Severity':<10} {'Result'}")
    print("-" * 92)

    for tc in test_cases:
        ip = tc['ip']
        detected = ip in threat_map
        threat = threat_map.get(ip)

        passed = True
        if tc['should_detect'] != detected:
            passed = False
        elif detected:
            if threat['risk_score'] < tc['min_score']:
                passed = False
            if tc['expected_severity'] and threat['severity'] != tc['expected_severity']:
                passed = False
            if tc['expected_rule'] and threat['rule'] != tc['expected_rule']:
                passed = False

        status = "PASSED [OK]" if passed else "FAILED [X]"
        if not passed:
            all_passed = False

        score_str = f"{threat['risk_score']}/100" if threat else "N/A"
        sev_str = threat['severity'] if threat else "None"

        print(f"{tc['scenario']:<46} {ip:<16} {score_str:<8} {sev_str:<10} {status}")

    print("-" * 92)
    if all_passed:
        print("[+] ALL VERIFICATION TESTS PASSED ACCURATELY!")
    else:
        print("[-] SOME TESTS FAILED.")
    print("=" * 70 + "\n")

    # Export test alerts
    export_json_report(threats, "test_alerts.json", "test_alerts.jsonl")
    print("[+] Test alerts exported to test_alerts.json and test_alerts.jsonl")

if __name__ == "__main__":
    run_tests()
