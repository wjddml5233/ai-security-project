"""Semgrep CLI를 이용한 현재 코드 정적 재검사 (저장된 result.json을 재검증으로 사용하지 않음)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path


class ScanError(RuntimeError):
    pass


def scan_project(project_root: Path, config: str = 'custom_rules.yml', timeout: int = 120) -> dict:
    project_root = Path(project_root).resolve()
    if not shutil.which('semgrep'):
        raise ScanError('Semgrep 실행 파일이 없습니다. pip install semgrep 후 다시 실행하세요.')
    rulefile = (project_root / config).resolve()
    if not rulefile.is_file() or not rulefile.is_relative_to(project_root):
        raise ScanError(f'스캔 규칙이 없습니다: {config}')
    command = ['semgrep', 'scan', '--config', config, '--json', '--disable-version-check', '--metrics', 'off',
               '--exclude', 'tests', '--exclude', 'reports', '--exclude', '.pytest_cache',
               '--exclude', '.venv', '--exclude', 'venv', '--exclude', '.security_output', '--exclude', 'examples', '--exclude', 'evidence',
               '--disable-nosem', '--exclude', '.env*', '.']
    # Windows Python/Semgrep 자식 프로세스까지 UTF-8 강제. JSON은 손실 없이 디코딩.
    env = {k: v for k, v in os.environ.items() if not any(x in k.upper() for x in
           ('API_KEY', 'TOKEN', 'PASSWORD', 'SECRET', 'CREDENTIAL'))}
    env.update(PYTHONUTF8='1', PYTHONIOENCODING='utf-8', SEMGREP_SEND_METRICS='off')
    try:
        result = subprocess.run(command, cwd=project_root, capture_output=True,
                                env=env, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ScanError(f'Semgrep 실행 제한 시간({timeout}초) 초과') from exc
    except OSError as exc:
        raise ScanError(f'Semgrep 실행 실패 ({type(exc).__name__})') from None
    try:
        data = json.loads(result.stdout.decode('utf-8-sig'))
    except (UnicodeError, ValueError, TypeError) as exc:
        # stderr에는 소스/비밀정보가 들어갈 수 있으므로 원문 대신 유형만 표시.
        stderr = result.stderr.decode('utf-8', errors='replace')
        hint = ' (Semgrep 내부 문자 인코딩 오류: Windows UTF-8 환경 또는 WSL2 사용)' if 'codec' in stderr or 'UnicodeDecodeError' in stderr else ''
        raise ScanError(f'Semgrep JSON 파싱 실패 ({type(exc).__name__}, exit={result.returncode}){hint}') from None
    if not isinstance(data, dict) or not isinstance(data.get('results'), list) or not isinstance(data.get('paths'), dict) or not isinstance(data['paths'].get('scanned'), list):
        raise ScanError('Semgrep 결과 또는 실제 검사 파일 목록 누락')
    if result.returncode not in (0, 1) or data.get('errors'):
        raise ScanError(f'Semgrep 검사 실패 (exit={result.returncode}, errors={len(data.get("errors") or [])})')
    return data
