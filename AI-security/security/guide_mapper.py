"""기존 Semgrep JSON(result.json) → 취약점 유형 및 시큐어코딩 가이드 매핑."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

GUIDES_PATH = Path(__file__).with_name('security_guides.json')


def load_guides(path: Path = GUIDES_PATH) -> dict[str, dict]:
    raw = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(raw, dict):
        raise ValueError('보안 가이드 JSON은 객체여야 합니다.')
    return raw


def category_for_rule(check_id: str, message: str = '') -> str | None:
    """룰 ID가 1차 기준이며, 오탐 가능성이 높은 일반 메시지 추측은 피함."""
    rule = check_id.lower()
    if 'django' in rule:  # 첨부 결과의 Django CSRF/SQL 경고는 Flask 대상과 무관
        return None
    if 'sql' in rule and any(x in rule for x in ('injection', 'tainted', 'raw-query', 'concat')):
        return 'SQL_INJECTION'
    if 'xss' in rule or 'safe-filter' in rule:
        return 'XSS'
    if 'command' in rule or 'subprocess-shell-true' in rule or 'dangerous-shell' in rule:
        return 'COMMAND_INJECTION'
    if 'path-traversal' in rule or 'directory-traversal' in rule:
        return 'PATH_TRAVERSAL'
    if any(x in rule for x in ('hardcoded', 'hard-coded', 'secret', 'api-key')):
        return 'HARDCODED_SECRET'
    if any(x in rule for x in ('weak-', 'md5', 'weak-hash', 'sha1-password')):
        return 'WEAK_CRYPTO'
    if 'debug-enabled' in rule or 'debug-mode' in rule:
        return 'DEBUG_MODE'
    return None


def normalized_path(value: str) -> str:
    
    path = str(value).replace('\\', '/')
    return path[2:] if path.startswith('./') else path


def map_findings(raw: dict[str, Any], guides: dict | None = None) -> tuple[list[dict], dict]:
    """규칙 중복 경고 통합. 실증된 취약성 여부는 별도 수동/동적 검증 필요."""
    guides = guides or load_guides()
    findings: list[dict] = []
    ignored: list[str] = []
    for item in raw.get('results', []):
        rule_id = str(item.get('check_id', ''))
        category = category_for_rule(rule_id, str(item.get('extra', {}).get('message', '')))
        if not category or category not in guides:
            ignored.append(rule_id)
            continue
        path = normalized_path(str(item.get('path', '')))
        line = int(item.get('start', {}).get('line', 0))
        if not path or line < 1:
            continue
        severity = str(item.get('extra', {}).get('severity', 'INFO')).upper()
        f = {
            'category': category,
            'title': guides[category]['title'],
            'file': path,
            'line': line,
            'severity': severity,
            'rules': [rule_id],
            'message': str(item.get('extra', {}).get('message', '')),
            'guide': guides[category],
        }
        # 동일 파일/취약점의 근접 라인에서 여러 룰이 동일한 위치를 탐지한 경우 통합.
        # 서로 다른 MD5 호출(5행, 11행)은 개별로 유지.
        duplicate = next((old for old in findings
                          if old['file'] == path and old['category'] == category
                          and abs(old['line'] - line) <= 1), None)
        if duplicate:
            if rule_id not in duplicate['rules']:
                duplicate['rules'].append(rule_id)
            if severity == 'ERROR':
                duplicate['severity'] = 'ERROR'
        else:
            findings.append(f)
    findings.sort(key=lambda x: (x['file'], x['line'], x['category']))
    stats = {'raw_count': len(raw.get('results', [])), 'mapped_count': len(findings),
             'deduplicated_count': len(raw.get('results', [])) - len(ignored) - len(findings),
             'ignored_rules': ignored, 'scanner_errors': raw.get('errors', [])}
    return findings, stats


def load_semgrep_results(path: str | Path) -> dict:
    obj = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(obj, dict) or not isinstance(obj.get('results'), list):
        raise ValueError('Semgrep JSON에는 results 배열이 있어야 합니다.')
    return obj
