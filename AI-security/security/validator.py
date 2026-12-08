"""수정 코드를 별도 임시 사본에서 재스캔하고 Pytest 실행 후 PASS/FAIL/INCONCLUSIVE 판정.

주의: Pytest는 코드를 실행하며 이 모듈의 임시 폴더는 OS 샌드박스가 아님.
신뢰할 수 없는 AI 코드는 Docker/VM 등의 격리 환경에서만 --run-pytest를 사용해야 함.
"""
from __future__ import annotations

import ast
from collections import Counter
import difflib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Callable

from .ai_fixer import redact_secret_literals
from .guide_mapper import map_findings, normalized_path
from .semgrep_runner import scan_project, ScanError

IGNORE_COPY = {'.git', '.venv', 'venv', '__pycache__', '.pytest_cache', 'reports',
               '.security_output', '.mypy_cache', 'node_modules', '.env', '.env.*', 'evidence', 'examples'}
ALLOWED_SUFFIXES = {'.py', '.html'}


class ValidationError(RuntimeError):
    pass


def get_safe_target(root: Path, rel: str) -> Path:
    root = Path(root).resolve()
    relative = Path(rel)
    if relative.is_absolute() or '..' in relative.parts or not relative.parts:
        raise ValidationError('파일 경로가 프로젝트 외부를 가리킵니다.')
    if relative.parts[0] in ('security', 'tests', '.github') or relative.name in ('custom_rules.yml', 'run_security_pipeline.py'):
        raise ValidationError('보안 시스템/테스트 설정 파일의 자동 수정은 허용하지 않습니다.')
    unresolved = root / relative
    target = unresolved.resolve()
    if not target.is_relative_to(root) or not target.is_file() or any((root.joinpath(*relative.parts[:i])).is_symlink() for i in range(1, len(relative.parts)+1)):
        raise ValidationError('프로젝트 내 일반 파일만 수정할 수 있습니다.')
    if target.suffix.lower() not in ALLOWED_SUFFIXES or target.stat().st_size > 256_000:
        raise ValidationError('지원되지 않는 파일 형식 또는 과도한 파일 크기입니다.')
    return target


def run_webapp_tests(root: Path, timeout: int = 90) -> dict:
    test_path = root / 'tests' / 'test_webapp.py'
    if not test_path.exists():
        return {'status': 'NOT_RUN', 'output': 'tests/test_webapp.py 없음'}
    # 테스트 실행은 OS 격리가 아니므로 사용자 명시 동의 후 격리 환경에서만 실행해야 함.
    env = {k: v for k, v in os.environ.items() if not any(
        key in k.upper() for key in ('API_KEY', 'TOKEN', 'PASSWORD', 'SECRET', 'CREDENTIAL'))}
    env['PYTHONUTF8'] = '1'
    env['PYTHONIOENCODING'] = 'utf-8'
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    env['PYTEST_DISABLE_PLUGIN_AUTOLOAD'] = '1'
    try:
        p = subprocess.run([sys.executable, '-m', 'pytest', '-q', 'tests/test_webapp.py'],
                           cwd=root, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout,
                           check=False)
    except subprocess.TimeoutExpired:
        return {'status': 'ERROR', 'output': 'Pytest timeout'}
    output = (p.stdout + '\n' + p.stderr)[-3000:]
    if p.returncode == 0 and not re.search(r'\bskipped\b', output, re.IGNORECASE):
        status = 'PASS'
    elif p.returncode == 0:
        status = 'INCONCLUSIVE'
    else:
        status = 'FAIL'
    return {'status': status, 'output': output}


def validate_candidate(project_root: Path, finding: dict, replacement_source: str,
                       *, scanner: Callable = scan_project,
                       run_pytest: bool = False,
                       pytest_runner: Callable = run_webapp_tests) -> dict:
    project_root = Path(project_root).resolve()
    target = get_safe_target(project_root, finding['file'])
    if target.suffix.lower() == '.py':
        try:
            ast.parse(replacement_source)
        except SyntaxError as exc:
            return {'status': 'FAIL', 'reason': f'Python 문법 오류: {exc.msg}',
                    'scan_before': None, 'scan_after': None,
                    'tests_before': {'status': 'NOT_RUN'}, 'tests_after': {'status': 'NOT_RUN'}}
    before_text = target.read_text(encoding='utf-8')
    if re.search(r'(?i)(?:nosemgrep|semgrep\s*:\s*ignore)', replacement_source):
        return {'status': 'FAIL', 'reason': '검사 우회 지시문이 포함된 수정안', 'scan_before': None, 'scan_after': None, 'tests_before': {'status': 'NOT_RUN'}, 'tests_after': {'status': 'NOT_RUN'}}
    raw_diff = ''.join(difflib.unified_diff(before_text.splitlines(True),
                                           replacement_source.splitlines(True),
                                           fromfile=f'a/{finding["file"]}',
                                           tofile=f'b/{finding["file"]}'))
    result = {'status': 'INCONCLUSIVE', 'reason': '', 'diff': redact_secret_literals(raw_diff),
              'target_category': finding['category'], 'target_file': finding['file'],
              'scan_before': None, 'scan_after': None,
              'tests_before': {'status': 'NOT_RUN'}, 'tests_after': {'status': 'NOT_RUN'}}
    if not raw_diff:
        result.update(status='FAIL', reason='수정 코드가 기존 코드와 동일함')
        return result
    with tempfile.TemporaryDirectory(prefix='vibe-secops-') as temp:
        candidate_root = Path(temp) / 'candidate'
        shutil.copytree(project_root, candidate_root,
                        ignore=shutil.ignore_patterns(*IGNORE_COPY))
        if run_pytest:
            result['tests_before'] = pytest_runner(candidate_root)
        try:
            raw_before = scanner(candidate_root)
            ensure_scan_result(raw_before, finding['file'])
            original, _ = map_findings(raw_before)
        except (ScanError, OSError, ValueError) as exc:
            result['reason'] = f'기준 Semgrep 재검사 실패: {exc}'
            return result
        before_target = [f for f in original if f['file'] == finding['file'] and f['category'] == finding['category']]
        result['scan_before'] = {'all_findings': len(original), 'target_findings': len(before_target)}
        if not before_target:
            result['reason'] = '현재 Rule 기준 원본에서도 대상 취약점이 탐지되지 않아 수정 성공 판정 불가'
            return result
        staged_target = get_safe_target(candidate_root, finding['file'])
        staged_target.write_text(replacement_source, encoding='utf-8')
        try:
            raw_after = scanner(candidate_root)
            ensure_scan_result(raw_after, finding['file'])
            after, _ = map_findings(raw_after)
        except (ScanError, OSError, ValueError) as exc:
            result['reason'] = f'수정 후 Semgrep 재검사 실패: {exc}'
            return result
        after_target = [f for f in after if f['file'] == finding['file'] and f['category'] == finding['category']]
        # 매핑되지 않은 규칙의 새 ERROR도 실패 처리 (fail closed).
        def error_rule_counts(raw):
            return Counter((normalized_path(str(f.get('path', ''))), str(f.get('check_id', '')))
                           for f in raw.get('results', [])
                           if str(f.get('extra', {}).get('severity', '')).upper() == 'ERROR')
        before_errors = error_rule_counts(raw_before)
        after_errors = error_rule_counts(raw_after)
        new_errors = {str(k): v - before_errors[k] for k, v in after_errors.items() if v > before_errors[k]}
        result['scan_after'] = {'all_findings': len(after), 'target_findings': len(after_target),
                                'new_error_findings': new_errors}
        if run_pytest:
            result['tests_after'] = pytest_runner(candidate_root)
        if after_target or new_errors:
            result.update(status='FAIL', reason='대상 취약점 잔존 또는 새로운 ERROR 발견')
        elif not run_pytest:
            result['reason'] = 'Semgrep 기준 개선 확인, 하지만 Pytest를 실행하지 않아 최종 PASS 불가'
        elif result['tests_after']['status'] == 'FAIL' and result['tests_before']['status'] == 'PASS':
            result.update(status='FAIL', reason='수정 후 기능 테스트 실패')
        elif result['tests_before']['status'] != 'PASS' or result['tests_after']['status'] != 'PASS':
            result['reason'] = '기능 테스트가 실패/미실행/건너뜀 (자동 승인 불가)'
        else:
            result.update(status='PASS', reason='Semgrep 대상 탐지 제거 및 기능 테스트 통과')
    return result


def ensure_scan_result(raw: dict, file: str) -> None:
    if not isinstance(raw, dict) or not isinstance(raw.get('results'), list) or raw.get('errors'):
        raise ScanError('Semgrep 검사 결과 누락 또는 오류')
    # 라이브 스캔은 paths.scanned를 제공해야 한다. 주입된 테스트 더블은 별도 테스트용.
    if 'paths' in raw:
        scanned = raw['paths'].get('scanned', [])
        if normalized_path(file) not in {normalized_path(p) for p in scanned}:
            raise ScanError('대상 파일이 실제 검사 범위에 포함되지 않음')
