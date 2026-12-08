from pathlib import Path
import pytest
from security.ai_fixer import DemoProvider, FixGenerationError, redact_secret_literals, build_request
from security.guide_mapper import load_semgrep_results, map_findings

ROOT = Path(__file__).resolve().parents[1]


def _xss_finding():
    return next(f for f in map_findings(load_semgrep_results(ROOT / 'result.json'))[0]
                if f['category'] == 'XSS')


def test_demo_provider_generates_xss_fix():
    src = (ROOT / 'templates' / 'post.html').read_text(encoding='utf-8')
    result = DemoProvider().generate(_xss_finding(), src)
    assert '{{ post.content | safe }}' not in result['replacement_source']
    assert '{{ post.content }}' in result['replacement_source']
    assert src != result['replacement_source']


def test_demo_provider_refuses_unsupported_file():
    f = dict(_xss_finding(), file='app.py')
    with pytest.raises(FixGenerationError):
        DemoProvider().generate(f, 'hello')


def test_prompt_masks_simple_hardcoded_secrets():
    src = 'API_KEY = "super-private-string"\nADMIN_PASSWORD = "secret-password"\n'
    prompt = build_request(_xss_finding(), src)
    assert 'super-private-string' not in prompt
    assert 'secret-password' not in prompt
    assert '[REDACTED]' in redact_secret_literals(src)
