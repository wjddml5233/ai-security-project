import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--semgrep", type=Path, required=True)
    parser.add_argument("--pytest", type=Path, required=True)
    args = parser.parse_args()

    if not args.semgrep.exists():
        print("[GATE FAIL] Semgrep 결과 JSON이 없습니다.", file=sys.stderr)
        return 1

    if not args.pytest.exists():
        print("[GATE FAIL] Pytest 결과 XML이 없습니다.", file=sys.stderr)
        return 1

    semgrep_data = json.loads(args.semgrep.read_text(encoding="utf-8"))
    findings = semgrep_data.get("results", [])
    error_findings = [
        f for f in findings
        if f.get("extra", {}).get("severity", "").upper() == "ERROR"
    ]

    tree = ET.parse(args.pytest)
    root = tree.getroot()
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    tests = sum(int(s.attrib.get("tests", 0)) for s in suites)
    failures = sum(int(s.attrib.get("failures", 0)) for s in suites)
    errors = sum(int(s.attrib.get("errors", 0)) for s in suites)

    if error_findings or tests == 0 or failures > 0 or errors > 0:
        print(
            f"[GATE FAIL] ERROR 탐지: {len(error_findings)}건, "
            f"Pytest 총 {tests}개 중 실패 {failures}건 / 오류 {errors}건",
            file=sys.stderr,
        )
        return 1

    print(f"[GATE PASS] ERROR 0건, Pytest {tests}개 통과.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
