"""Gemini SDK 계약 모의 테스트. 실제 네트워크를 호출하지 않는다."""
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
import pytest
from security.ai_fixer import GeminiProvider, ImportedProvider, FixGenerationError
from security.guide_mapper import map_findings, load_semgrep_results

ROOT = Path(__file__).resolve().parents[1]
F = next(f for f in map_findings(load_semgrep_results(ROOT/'result.json'))[0] if f['category']=='XSS')
SOURCE = (ROOT/F['file']).read_text(encoding='utf-8')


def fake_sdk(monkeypatch, payload=None, failure=None):
    seen = {}
    class Client:
        def __init__(self, **kwargs):
            seen['client'] = kwargs
            self.models = SimpleNamespace(generate_content=self.generate)
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def generate(self, **kwargs):
            seen['request'] = kwargs
            if failure: raise failure
            return SimpleNamespace(text=payload)
    monkeypatch.setitem(sys.modules, 'google', SimpleNamespace(genai=SimpleNamespace(Client=Client)))
    monkeypatch.setenv('GEMINI_API_KEY', 'fake-key-not-real')
    return seen


@pytest.mark.parametrize('backend,vertex',[('vertex', True), ('developer', False)])
def test_gemini_contract(monkeypatch, backend, vertex):
    seen = fake_sdk(monkeypatch, json.dumps({'replacement_source':SOURCE.replace(' | safe',''), 'explanation':'test', 'security_notes':'mock'}))
    result = GeminiProvider('test-model',backend).generate(F,SOURCE)
    assert seen['client']['vertexai'] == vertex
    assert seen['request']['config']['response_mime_type'] == 'application/json'
    assert 'original_source_redacted' in json.loads(seen['request']['contents'])
    assert result['model'] == 'test-model' and backend in result['provenance']
    assert ' | safe' not in result['replacement_source']


def test_ping(monkeypatch):
    seen = fake_sdk(monkeypatch, 'OK')
    GeminiProvider('test-model','vertex').ping()
    assert seen['request']['contents'] == 'Reply only with OK.'


def test_bad_json(monkeypatch):
    fake_sdk(monkeypatch, 'not json')
    with pytest.raises(FixGenerationError): GeminiProvider('test-model','vertex').generate(F,SOURCE)


def test_missing_key(monkeypatch):
    monkeypatch.delenv('GEMINI_API_KEY',raising=False)
    with pytest.raises(FixGenerationError, match='GEMINI_API_KEY'): GeminiProvider('test-model','vertex').ping()


def test_error_redacted(monkeypatch):
    fake_sdk(monkeypatch, failure=RuntimeError('secret-fake-key-not-real'))
    with pytest.raises(FixGenerationError) as exc: GeminiProvider('test-model','vertex').ping()
    assert 'secret-fake-key' not in str(exc.value)


def test_candidate_tamper_rejected(tmp_path):
    path=tmp_path/'proposal.json'
    path.write_text(json.dumps({'file':F['file'],'category':F['category'],'source_sha256':hashlib.sha256(SOURCE.encode()).hexdigest(),'candidate_sha256':'bad','replacement_source':'changed','provenance':'Google Gemini API (mock)','model':'test-model'}),encoding='utf-8')
    with pytest.raises(FixGenerationError, match='수정안 해시'): ImportedProvider(path).generate(F,SOURCE)
