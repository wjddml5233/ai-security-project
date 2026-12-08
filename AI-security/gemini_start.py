"""Windows 간편 실행: 서비스 계정 JSON 또는 API 키 → 실제 Gemini + Semgrep."""
import argparse
import getpass
import os
from security.ai_fixer import service_account_info, FixGenerationError
from run_security_pipeline import main


def start(argv=None):
    parser = argparse.ArgumentParser(description='Gemini API XSS 실험 (후보 코드는 실행하지 않음)')
    parser.add_argument('--backend', choices=['adc', 'vertex', 'developer'], default='adc')
    parser.add_argument('--credentials', help='프로젝트 외부 서비스 계정 JSON 경로 (adc 전용)')
    parser.add_argument('--model', default=os.environ.get('GEMINI_MODEL') or 'gemini-3.8-flash')
    parser.add_argument('--location', help='Vertex 지역, 기본 global')
    parser.add_argument('--check-only', action='store_true', help='API 연결만 확인')
    parser.add_argument('--category', default='XSS')
    parser.add_argument('--file', default='templates/post.html')
    parser.add_argument('--output-dir', default='reports/gemini_live')
    args = parser.parse_args(argv)
    names = ('GOOGLE_APPLICATION_CREDENTIALS', 'GOOGLE_CLOUD_LOCATION', 'GEMINI_API_KEY', 'GOOGLE_API_KEY')
    old = {name: os.environ.get(name) for name in names}
    try:
        if args.backend == 'adc':
            value = args.credentials or old['GOOGLE_APPLICATION_CREDENTIALS'] or input('서비스 계정 JSON 파일 전체 경로: ')
            path, _ = service_account_info(value)
            os.environ['GOOGLE_APPLICATION_CREDENTIALS'] = str(path)
            os.environ.pop('GEMINI_API_KEY', None)
            os.environ.pop('GOOGLE_API_KEY', None)
            if args.location:
                os.environ['GOOGLE_CLOUD_LOCATION'] = args.location
        elif not old['GEMINI_API_KEY']:
            key = getpass.getpass('Gemini API key (입력은 표시되지 않음): ').strip()
            if not key:
                print('API 키가 필요합니다.')
                return 2
            os.environ['GEMINI_API_KEY'] = key
        opts = ['--backend', args.backend, '--model', args.model]
        if args.check_only:
            return main(['check-gemini', *opts])
        status = main(['inspect', '--live-scan', '--output-dir', args.output_dir])
        if status:
            return status
        status = main(['check-gemini', *opts])
        if status:
            return status
        return main(['fix', '--live-scan', '--category', args.category, '--file', args.file,
                     '--provider', 'gemini', '--output-dir', args.output_dir, *opts])
    except (FixGenerationError, EOFError, KeyboardInterrupt) as exc:
        print('오류:', str(exc) or '입력이 취소되었습니다.')
        return 2
    finally:
        for name, value in old.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


if __name__ == '__main__':
    raise SystemExit(start())
