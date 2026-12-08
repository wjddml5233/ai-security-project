from pathlib import Path
import pytest
from security.validator import ValidationError, get_safe_target, validate_candidate


def _fake_scan(root):
    src = (root / 'templates/post.html').read_text(encoding='utf-8')
    findings = []
    if '{{ post.content | safe }}' in src:
        findings = [{'check_id': 'flask-xss-safe-filter', 'path': 'templates/post.html',
                     'start': {'line': 3}, 'extra': {'severity': 'ERROR', 'message': 'unsafe'}}]
    return {'results': findings, 'errors': []}


def _setup_project(tmp_path):
    (tmp_path / 'templates').mkdir()
    (tmp_path / 'templates/post.html').write_text('HEADER\nPOST\n{{ post.content | safe }}\n', encoding='utf-8')
    return {'category': 'XSS', 'file': 'templates/post.html', 'line': 3}


def test_does_not_change_original_and_tests_before_after(tmp_path):
    f = _setup_project(tmp_path)
    source = (tmp_path / f['file']).read_text(encoding='utf-8')
    calls = []
    def fake_tests(root):
        calls.append((root / 'templates/post.html').read_text(encoding='utf-8'))
        return {'status': 'PASS'}
    result = validate_candidate(tmp_path, f, source.replace(' | safe', ''),
                                scanner=_fake_scan, run_pytest=True, pytest_runner=fake_tests)
    assert result['status'] == 'PASS'
    assert result['scan_before']['target_findings'] == 1
    assert result['scan_after']['target_findings'] == 0
    assert len(calls) == 2
    assert source == (tmp_path / f['file']).read_text(encoding='utf-8')


def test_without_tests_is_inconclusive(tmp_path):
    f = _setup_project(tmp_path)
    src = (tmp_path / f['file']).read_text(encoding='utf-8')
    result = validate_candidate(tmp_path, f, src.replace(' | safe', ''), scanner=_fake_scan)
    assert result['status'] == 'INCONCLUSIVE'


def test_no_fix_fails(tmp_path):
    f = _setup_project(tmp_path)
    src = (tmp_path / f['file']).read_text(encoding='utf-8')
    result = validate_candidate(tmp_path, f, src, scanner=_fake_scan)
    assert result['status'] == 'FAIL'


def test_unfound_baseline_is_inconclusive(tmp_path):
    f = _setup_project(tmp_path)
    src = (tmp_path / f['file']).read_text(encoding='utf-8')
    result = validate_candidate(tmp_path, f, src.replace(' | safe', ''),
                                scanner=lambda _: {'results': [], 'errors': []})
    assert result['status'] == 'INCONCLUSIVE'


def test_path_escape_blocked(tmp_path):
    with pytest.raises(ValidationError):
        get_safe_target(tmp_path, '../app.py')


def test_python_syntax_error_rejected(tmp_path):
    (tmp_path / 'app.py').write_text('x = 1\n', encoding='utf-8')
    result = validate_candidate(tmp_path, {'category':'SQL_INJECTION', 'file':'app.py'},
                                'def broken(\n', scanner=_fake_scan)
    assert result['status'] == 'FAIL'
