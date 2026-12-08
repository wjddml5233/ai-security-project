"""AI-assisted implementation review: actual template rendering + negative-path tests."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import sys
import pytest
from security.ai_fixer import ImportedProvider, OpenAIProvider, FixGenerationError, check_proposal
from security.validator import validate_candidate
from security.guide_mapper import map_findings, load_semgrep_results

ROOT = Path(__file__).resolve().parents[1]
F = next(f for f in map_findings(load_semgrep_results(ROOT/'result.json'))[0] if f['category']=='XSS')
SOURCE = (ROOT/F['file']).read_text(encoding='utf-8')
PROPOSAL = ROOT/'examples/chatgpt_xss_proposal.json'


def test_imported_ai_candidate_is_bound_to_source():
    result = ImportedProvider(PROPOSAL).generate(F, SOURCE)
    assert 'ChatGPT' in result['provenance']
    with pytest.raises(FixGenerationError):
        ImportedProvider(PROPOSAL).generate(F, SOURCE+'\n')


def test_real_jinja_render_before_after():
    from jinja2 import Environment, select_autoescape
    env = Environment(autoescape=select_autoescape(default_for_string=True))
    post = dict(title='일반 제목', author='test', created_at='2026-11-24', content='<b>검증용 문자열</b>', id=1)
    render = lambda src: env.from_string(src).render(post=post, can_delete=True)
    old = render(SOURCE)
    new = render(ImportedProvider(PROPOSAL).generate(F,SOURCE)['replacement_source'])
    assert '<b>검증용 문자열</b>' in old
    assert '&lt;b&gt;검증용 문자열&lt;/b&gt;' in new
    assert '<b>검증용 문자열</b>' not in new
    assert '일반 제목' in new and '/delete/1' in new


def test_mock_openai_contract(monkeypatch):
    seen = {}
    def create(**kwargs):
        seen.update(kwargs)
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps({'replacement_source':'fixed', 'explanation':'test','security_notes':'mock'})))])
    monkeypatch.setenv('OPENAI_API_KEY','test-placeholder')
    monkeypatch.setitem(sys.modules,'openai',SimpleNamespace(OpenAI=lambda **kw: SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))))
    assert OpenAIProvider('test-model').generate(F,SOURCE)['replacement_source']=='fixed'
    assert seen['response_format']=={'type':'json_object'}
    assert 'original_source_redacted' in json.loads(seen['messages'][1]['content'])


@pytest.mark.parametrize('value',[None, {}, {'replacement_source':''}, {'replacement_source':123}])
def test_bad_ai_output_rejected(value):
    with pytest.raises(FixGenerationError): check_proposal(value)


def setup(tmp_path):
    (tmp_path/'templates').mkdir()
    (tmp_path/F['file']).write_text(SOURCE,encoding='utf-8')
    return ImportedProvider(PROPOSAL).generate(F,SOURCE)['replacement_source']


def scan(root):
    src=(root/F['file']).read_text(encoding='utf-8')
    results=[]
    if '| safe' in src:
        results=[{'check_id':'flask-xss-safe-filter','path':F['file'],'start':{'line':1},'extra':{'severity':'ERROR'}}]
    return {'results':results,'errors':[],'paths':{'scanned':[F['file']]}}


def test_residual_issue_rejected(tmp_path):
    setup(tmp_path)
    assert validate_candidate(tmp_path,F,SOURCE+'\n',scanner=scan)['status']=='FAIL'


def test_scan_error_cannot_pass(tmp_path):
    candidate=setup(tmp_path)
    assert validate_candidate(tmp_path,F,candidate,scanner=lambda _: {'results':[],'errors':['failed']})['status']=='INCONCLUSIVE'


def test_skipped_target_cannot_pass(tmp_path):
    candidate=setup(tmp_path)
    def scanner(root):
        data=scan(root)
        if not data['results']: data['paths']['scanned']=[]
        return data
    assert validate_candidate(tmp_path,F,candidate,scanner=scanner)['status']=='INCONCLUSIVE'


def test_regression_fails(tmp_path):
    candidate=setup(tmp_path)
    statuses=iter(['PASS','FAIL'])
    assert validate_candidate(tmp_path,F,candidate,scanner=scan,run_pytest=True,pytest_runner=lambda _: {'status':next(statuses)})['status']=='FAIL'


def test_nosemgrep_rejected(tmp_path):
    candidate=setup(tmp_path)
    assert validate_candidate(tmp_path,F,candidate+'<!-- nosemgrep -->',scanner=scan)['status']=='FAIL'


def test_new_error_rejected(tmp_path):
    candidate=setup(tmp_path)
    def scanner(root):
        data=scan(root)
        if not data['results']: data['results']=[{'check_id':'unmapped-new-error','path':F['file'],'start':{'line':1},'extra':{'severity':'ERROR'}}]
        return data
    assert validate_candidate(tmp_path,F,candidate,scanner=scanner)['status']=='FAIL'
