"""Offline contract tests for Windows UTF-8 and service account auth; no credentials/network."""
import json
import sys
from types import SimpleNamespace
from pathlib import Path
import pytest
from security.ai_fixer import GeminiProvider, FixGenerationError, service_account_info
from security.semgrep_runner import scan_project, ScanError
import gemini_start


def fake_key(tmp_path):
    path = tmp_path / 'fake.json'
    path.write_text(json.dumps({'type':'service_account','project_id':'example-project',
                                'private_key':'fake-private-key','client_email':'fake@example.invalid'}),encoding='utf-8')
    return path


def test_adc_client(monkeypatch,tmp_path):
    path = fake_key(tmp_path)
    monkeypatch.setenv('GOOGLE_APPLICATION_CREDENTIALS', str(path))
    monkeypatch.delenv('GOOGLE_CLOUD_PROJECT',raising=False)
    monkeypatch.delenv('GOOGLE_CLOUD_LOCATION',raising=False)
    seen = {}
    def creds(filename, scopes):
        seen['filename'] = filename
        assert scopes == ['https://www.googleapis.com/auth/cloud-platform']
        return 'fake-credentials'
    def client(**kwargs):
        seen.update(kwargs)
        return 'fake-client'
    monkeypatch.setitem(sys.modules,'google',SimpleNamespace(genai=SimpleNamespace(Client=client)))
    monkeypatch.setitem(sys.modules,'google.oauth2',SimpleNamespace(service_account=SimpleNamespace(Credentials=SimpleNamespace(from_service_account_file=creds))))
    assert GeminiProvider('test-model','adc')._client() == 'fake-client'
    assert seen['project']=='example-project' and seen['location']=='global'
    assert seen['credentials']=='fake-credentials' and 'api_key' not in seen
    assert seen['filename']==str(path)


def test_invalid_json(tmp_path):
    path=tmp_path/'bad.json'; path.write_text('{"private_key":"fake-secret"}',encoding='utf-8')
    with pytest.raises(FixGenerationError) as exc: service_account_info(str(path))
    assert 'fake-secret' not in str(exc.value)


def test_private_key_rejected(monkeypatch):
    monkeypatch.setenv('GEMINI_API_KEY','-----BEGIN PRIVATE KEY----- fake')
    with pytest.raises(FixGenerationError,match='API 키가 아닙니다'): GeminiProvider('test-model','vertex')._client()


def test_start_adc_restores_environment(monkeypatch,tmp_path):
    path=fake_key(tmp_path); monkeypatch.delenv('GOOGLE_APPLICATION_CREDENTIALS',raising=False)
    monkeypatch.setenv('GEMINI_API_KEY','existing-fake-key')
    calls=[]
    def main(args):
        import os
        assert os.environ['GOOGLE_APPLICATION_CREDENTIALS']==str(path)
        assert 'GEMINI_API_KEY' not in os.environ
        calls.append(args); return 0
    monkeypatch.setattr(gemini_start,'main',main)
    assert gemini_start.start(['--credentials',str(path),'--check-only'])==0
    assert calls[0][0]=='check-gemini'
    import os
    assert 'GOOGLE_APPLICATION_CREDENTIALS' not in os.environ and os.environ['GEMINI_API_KEY']=='existing-fake-key'


def test_utf8_child(monkeypatch,tmp_path):
    (tmp_path/'custom_rules.yml').write_text('rules: []',encoding='utf-8')
    monkeypatch.setattr('security.semgrep_runner.shutil.which',lambda _: 'semgrep')
    monkeypatch.setenv('GOOGLE_APPLICATION_CREDENTIALS','fake-path')
    def run(*args,**kw):
        assert kw['env']['PYTHONUTF8']=='1' and kw['env']['PYTHONIOENCODING']=='utf-8'
        assert 'GOOGLE_APPLICATION_CREDENTIALS' not in kw['env']
        assert 'encoding' not in kw
        return SimpleNamespace(stdout=json.dumps({'results':[{'message':'한글'}],'paths':{'scanned':['app.py']},'errors':[]},ensure_ascii=False).encode('utf-8'),stderr=b'',returncode=0)
    monkeypatch.setattr('security.semgrep_runner.subprocess.run',run)
    assert scan_project(tmp_path)['results'][0]['message']=='한글'


def test_bad_utf8_fails_closed(monkeypatch,tmp_path):
    (tmp_path/'custom_rules.yml').write_text('rules: []',encoding='utf-8')
    monkeypatch.setattr('security.semgrep_runner.shutil.which',lambda _: 'semgrep')
    monkeypatch.setattr('security.semgrep_runner.subprocess.run',lambda *a,**kw: SimpleNamespace(stdout=b'\xff',stderr=b'UnicodeDecodeError: secret',returncode=2))
    with pytest.raises(ScanError) as exc: scan_project(tmp_path)
    assert 'secret' not in str(exc.value)
