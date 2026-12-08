"""CLI: saved Semgrep results → 가이드 매핑 → AI 수정 제안 → 격리 사본 검증."""
from __future__ import annotations

import argparse
import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path
import sys

from security.ai_fixer import OpenAIProvider, GeminiProvider, DemoProvider, ImportedProvider, FixGenerationError
from security.guide_mapper import load_semgrep_results, map_findings
from security.semgrep_runner import scan_project, ScanError
from security.validator import get_safe_target, validate_candidate, ValidationError

ROOT = Path(__file__).resolve().parent


def save_json(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False), encoding='utf-8')


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Vibe-SecOps 3~5단계: 가이드 매핑, 수정안 제안, 재검증')
    sub = parser.add_subparsers(dest='command', required=True)
    for name in ('inspect', 'fix'):
        p = sub.add_parser(name)
        p.add_argument('--results', default='result.json', help='기존 Semgrep 결과 JSON (기본 result.json)')
        p.add_argument('--live-scan', action='store_true', help='저장된 JSON 대신 현재 프로젝트를 Semgrep으로 검사')
        p.add_argument('--output-dir', default='reports', help='생성 결과 저장 폴더')
    fix = sub.choices['fix']
    fix.add_argument('--category', required=True, help='예: XSS / SQL_INJECTION')
    fix.add_argument('--file', help='동일 범주의 취약점이 여러 파일에 있을 때 지정')
    fix.add_argument('--provider', choices=['openai', 'gemini', 'demo', 'imported'], default='gemini')
    fix.add_argument('--proposal', help='imported 모드의 수정안 JSON 경로')
    fix.add_argument('--model', help='AI 모델명 (GEMINI_MODEL 또는 OPENAI_MODEL)')
    fix.add_argument('--backend', choices=['vertex', 'developer', 'adc'], help='Gemini API 백엔드')
    ping = sub.add_parser('check-gemini', help='Gemini API 연결 테스트 (소량 API 호출)')
    ping.add_argument('--model')
    ping.add_argument('--backend', choices=['vertex', 'developer', 'adc'])
    fix.add_argument('--run-pytest', action='store_true', help='격리된 Docker/VM에서만 사용 (AI 코드 실행 위험)')
    args = parser.parse_args(argv)
    root = ROOT
    try:
        if args.command == 'check-gemini':
            provider = GeminiProvider(args.model, args.backend)
            provider.ping()
            print(f'Gemini API 연결 성공: {provider.backend} / {provider.model}')
            return 0
        raw = scan_project(root) if args.live_scan else load_semgrep_results(root / args.results)
        findings, stats = map_findings(raw)
        outdir = (root / args.output_dir).resolve()
        if not outdir.is_relative_to(root):
            raise ValueError('결과 경로는 프로젝트 내부여야 합니다.')
        if args.command == 'inspect':
            save_json(outdir / 'guide_mapping.json', {'stats': stats, 'findings': findings})
            print(f'원본 {stats["raw_count"]}건 → 매핑 {stats["mapped_count"]}건 '
                  f'(중복 {stats["deduplicated_count"]}, 제외 {len(stats["ignored_rules"])})')
            for f in findings:
                print(f'  {f["category"]:19} {f["file"]}:{f["line"]} '
                      f'[{", ".join(f["rules"])}]')
            print('저장:', outdir / 'guide_mapping.json')
            return 0
        matching = [f for f in findings if f['category'] == args.category and
                    (not args.file or f['file'] == args.file)]
        if not matching:
            raise ValueError('지정한 범주의 탐지 결과가 없습니다. inspect로 확인하세요.')
        # 다중 위치는 파일별 API 수정안을 생성해야 하므로 명시적 선택 요구.
        if len(set(f['file'] for f in matching)) > 1:
            raise ValueError('여러 파일이 탐지되었습니다. --file로 하나를 선택하세요.')
        if args.run_pytest and args.provider != 'imported':
            raise ValueError('API와 후보 실행을 분리하세요. 먼저 수정안을 생성하고, 격리 VM에서 imported --proposal ... --run-pytest로 검증하세요.')
        finding = matching[0]
        source = get_safe_target(root, finding['file']).read_text(encoding='utf-8')
        if args.provider == 'imported':
            if not args.proposal:
                raise ValueError('--proposal 경로가 필요합니다.')
            provider = ImportedProvider(Path(args.proposal))
        else:
            provider = (OpenAIProvider(args.model) if args.provider == 'openai' else
                        GeminiProvider(args.model, args.backend) if args.provider == 'gemini' else DemoProvider())
        proposal = provider.generate(finding, source)
        name = f'{args.provider}_{finding["category"].lower()}_{Path(finding["file"]).stem}'
        outdir.mkdir(parents=True, exist_ok=True)
        provenance = proposal.get('provenance', 'OpenAI API' if args.provider == 'openai' else 'fixed rule demo')
        model = proposal.get('model', getattr(provider, 'model', None))
        source_hash = hashlib.sha256(source.encode('utf-8')).hexdigest()
        candidate_hash = hashlib.sha256(proposal['replacement_source'].encode('utf-8')).hexdigest()
        # Save the exact candidate before validation, for a separate no-key VM replay.
        save_json(outdir / f'{name}_proposal.json', {**proposal, 'file': finding['file'],
                  'category': finding['category'], 'source_sha256': source_hash,
                  'candidate_sha256': candidate_hash, 'provenance': provenance, 'model': model,
                  'recorded_at_utc': datetime.now(timezone.utc).isoformat()})
        result = validate_candidate(root, finding, proposal['replacement_source'],
                                    run_pytest=args.run_pytest)
        (outdir / f'{name}.diff').write_text(result.get('diff', ''), encoding='utf-8')
        # 실제 대외비는 설명/소스에 포함될 수 있으므로 결과는 공유 전 검토해야 함.
        report = {k: v for k, v in result.items() if k != 'diff'}
        report.update(provider=args.provider, finding={k: v for k, v in finding.items() if k != 'guide'},
                      explanation=proposal['explanation'], security_notes=proposal['security_notes'])
        report.update(source_sha256=hashlib.sha256(source.encode('utf-8')).hexdigest(),
                      candidate_sha256=hashlib.sha256(proposal['replacement_source'].encode('utf-8')).hexdigest(),
                      provenance=provenance, model=model,
                      initial_scan='live' if args.live_scan else 'saved',
                      recorded_at_utc=datetime.now(timezone.utc).isoformat(),
                      merge_allowed=False, scope='single_file_candidate_only')
        save_json(outdir / f'{name}_validation.json', report)
        print('수정안(JSON):', outdir / f'{name}_proposal.json')
        print('수정안(diff):', outdir / f'{name}.diff')
        print('검증 결과:', outdir / f'{name}_validation.json')
        print('최종 상태:', result['status'], '/', result['reason'])
        return {'PASS': 0, 'FAIL': 1, 'INCONCLUSIVE': 2}[result['status']]
    except (ValueError, OSError, FixGenerationError, ValidationError, ScanError) as exc:
        print('오류:', exc, file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
