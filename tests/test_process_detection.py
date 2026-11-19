import sys
import time
from pathlib import Path

# Add project root to Python import path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from monitoring.processes.process_monitor import get_running_processes
from detection.process_rules import analyze_processes


def test_process_detection():
    for sample in range(1, 4):
        processes = get_running_processes()
        findings = analyze_processes(processes)

        print(f"\n--- Sample {sample} ---")
        print(f"Processes analyzed: {len(processes)}")
        print(f"Findings: {len(findings)}")

        for finding in findings:
            print(finding)

        if sample < 3:
            time.sleep(2)


if __name__ == "__main__":
    test_process_detection()