from pathlib import Path
from security.guide_mapper import category_for_rule, load_guides, load_semgrep_results, map_findings

ROOT = Path(__file__).resolve().parents[1]


def test_guide_categories():
    guides = load_guides()
    assert {'SQL_INJECTION', 'XSS', 'COMMAND_INJECTION', 'PATH_TRAVERSAL',
            'HARDCODED_SECRET', 'WEAK_CRYPTO'} <= set(guides)
    assert guides['SQL_INJECTION']['cwe'] == ['CWE-89']


def test_mapping_from_uploaded_semgrep_results():
    raw = load_semgrep_results(ROOT / 'result.json')
    mapped, stats = map_findings(raw)
    assert stats['raw_count'] == 12
    assert stats['mapped_count'] == 8
    assert stats['deduplicated_count'] == 1
    assert len(stats['ignored_rules']) == 3
    assert sum(f['category'] == 'SQL_INJECTION' for f in mapped) == 1
    assert sum(f['category'] == 'WEAK_CRYPTO' for f in mapped) == 2
    assert any(f['category'] == 'XSS' and f['file'] == 'templates/post.html' for f in mapped)


def test_django_rule_is_excluded_from_flask_sample():
    assert category_for_rule('python.django.security.django-no-csrf-token') is None
    assert category_for_rule('python.django.security.injection.tainted-sql-string.tainted-sql-string') is None


def test_unknown_rule_not_auto_promoted():
    assert category_for_rule('random-lint-rule') is None
