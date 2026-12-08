import argparse
import json
import xml.etree.ElementTree as ET
from pathlib import Path


def read_semgrep(path: Path) -> list[dict]:
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return data.get("results", [])


def read_pytest(path: Path) -> dict[str, int]:
    stats = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0, "present": 0}
    if not path.exists():
        return stats
    stats["present"] = 1
    tree = ET.parse(path)
    root = tree.getroot()
    suites = [root] if root.tag == "testsuite" else list(root.findall("testsuite"))
    for s in suites:
        stats["tests"] += int(s.attrib.get("tests", 0))
        stats["failures"] += int(s.attrib.get("failures", 0))
        stats["errors"] += int(s.attrib.get("errors", 0))
        stats["skipped"] += int(s.attrib.get("skipped", 0))
    return stats


def collect_validation_summaries(reports_dir: Path) -> list[str]:
    if not reports_dir.exists():
        return []
    lines: list[str] = []
    for val_file in sorted(reports_dir.rglob("*_validation.json")):
        try:
            payload = json.loads(val_file.read_text(encoding="utf-8"))
            status = payload.get("status", "UNKNOWN")
            reason = payload.get("reason", "")
            rel = val_file.as_posix()
            lines.append(f"- `{rel}` -> **{status}** ({reason})")
        except Exception as exc:
            lines.append(f"- `{val_file.as_posix()}` -> 파싱 오류: {exc}")
    return lines


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--semgrep", type=Path, required=True)
    parser.add_argument("--pytest", type=Path, required=True)
    parser.add_argument("--pytest-log", type=Path, required=False)
    parser.add_argument("--inspect-log", type=Path, required=False)
    parser.add_argument("--reports-dir", type=Path, default=Path("AI-security/reports"))
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    findings = read_semgrep(args.semgrep)
    py = read_pytest(args.pytest)

    blocking = [
        f for f in findings
        if f.get("extra", {}).get("severity", "").upper() in {"ERROR", "WARNING"}
    ]
    errors_only = [
        f for f in findings
        if f.get("extra", {}).get("severity", "").upper() == "ERROR"
    ]

    passed = (
        py["present"] == 1
        and py["tests"] > 0
        and py["failures"] == 0
        and py["errors"] == 0
        and len(errors_only) == 0
    )

    gate_label = "✅ **PASS (병합 가능)**" if passed else "❌ **BLOCKED (병합 차단)**"

    lines = [
        "<!-- AI-SECURITY-GATE-REPORT -->",
        "## 🛡️ PR 보안 게이트 및 테스트 분석 결과",
        f"- **게이트 판정:** {gate_label}",
        f"- **Semgrep 탐지:** 전체 `{len(findings)}`건 / `ERROR` `{len(errors_only)}`건 / `ERROR+WARNING` `{len(blocking)}`건 (`AI-security/vulnerability_tests/` 제외)",
        f"- **Pytest 결과:** 총 `{py['tests']}`개 (실패 `{py['failures']}`, 오류 `{py['errors']}`, 스킵 `{py['skipped']}`)",
        "",
        "### 1. Semgrep 탐지 상세",
    ]

    if not findings:
        lines.append("- 탐지된 취약점 규칙이 없습니다.")
    else:
        for item in findings[:25]:
            rule = item.get("check_id", "unknown")
            file_path = item.get("path", "unknown")
            line_no = item.get("start", {}).get("line", "?")
            sev = item.get("extra", {}).get("severity", "INFO")
            msg = str(item.get("extra", {}).get("message", "")).strip()
            lines.append(f"- `[{sev}]` `{file_path}:{line_no}` — `{rule}`: {msg}")

    val_lines = collect_validation_summaries(args.reports_dir)
    if val_lines:
        lines.extend(["", "### 2. 기존 후보 검증 리포트 현황(`*_validation.json`)"])
        lines.extend(val_lines)

    if args.pytest_log and args.pytest_log.exists():
        log_tail = "\n".join(args.pytest_log.read_text(encoding="utf-8", errors="replace").splitlines()[-35:])
        lines.extend([
            "",
            "<details><summary>3. Pytest 실행 로그 (최근 35줄)</summary>",
            "",
            "```text",
            log_tail,
            "```",
            "</details>",
        ])

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
