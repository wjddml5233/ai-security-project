> 최신 인수인계 및 실제 검증 결과: `HANDOFF.md`, `LIVE_RESULTS.md` 참고.

# Gemini 간편 실행

**GCP 서비스 계정 JSON(Vertex AI), Vertex Express 및 Gemini Developer API 지원.** 설치 후 `python -X utf8 gemini_start.py`를 실행하고 프로젝트 외부 JSON 파일 경로를 입력하세요. API 키 방식은 `--backend vertex` 또는 `--backend developer`를 명시하세요. 전체 단계와 Docker 격리 검증은 `START_GEMINI.md`에 있습니다. 아래 기존 안내 중 API 생성과 Pytest를 동시에 실행하는 방식은 이제 지원하지 않습니다.

# Vibe-SecOps — 보안 가이드 매핑 · AI 수정 제안 · 재검증 (제안서 3~5번)

기존 Flask/SQLite 테스트 게시판, 취약점 테스트 코드, `custom_rules.yml`, `result.json`을 **보존**하면서 추가한 교육용 구현입니다. 원본 코드를 자동으로 수정하거나 AI 결과를 Git에 커밋하지 않습니다.

## 구조

- `security/guide_mapper.py` / `security/security_guides.json`: Semgrep JSON → 유형(CWE)과 보안 가이드 매핑, 근접 중복 제거, 무관한 Django Rule 제외
- `security/ai_fixer.py`: OpenAI API(JSON 응답)로 **단일 파일의 전체 교체 코드** 제안, Diff 출력; API 키를 소스에 넣지 않음
- `security/validator.py`: 임시 사본에 수정 적용 후 Semgrep 재검사 및 Pytest를 실행; 성공/실패/검증 불충분 판정
- `security/semgrep_runner.py`: 저장된 `result.json`과 구분된 **실시간 Semgrep** 실행
- `run_security_pipeline.py`: 위 기능을 연결하는 CLI
- `tests/`: 매핑·생성·검증 로직의 단위 테스트 및 Flask 회귀 테스트

## 설치

Python 3.10 이상에서 프로젝트 폴더에 진입한 뒤:

```bash
python -m pip install -r requirements.txt
```

가상환경을 권장합니다. `semgrep --version`, `python -m pytest --version`으로 확인하세요.

## 1. 기존 Semgrep 분석 결과 보안 가이드 매핑

```bash
python run_security_pipeline.py inspect --results result.json
# 최신 로컬 Custom Rule 기준 다시 매핑하려면
python run_security_pipeline.py inspect --live-scan
```

`reports/guide_mapping.json`에서 CWE/가이드/탐지 원본 Rule 및 중복 통계를 확인합니다. **가이드 매핑은 취약점의 실제 악용 가능성을 입증하지 않습니다.**

## 2. OpenAI API로 수정안 생성 및 검증

운영체제 환경변수 `OPENAI_API_KEY`를 **직접 설정**하세요(키를 코드나 `README`, Git 기록에 저장하지 마세요). 모델은 `OPENAI_MODEL` 또는 `--model`에서 변경할 수 있습니다.

```bash
# macOS / Linux
export OPENAI_API_KEY="발급받은키"
python run_security_pipeline.py fix --results result.json --category XSS --provider openai
```

위 명령은 AI 수정안을 생성한 뒤 실제 Semgrep 재검사까지 시도하지만 **Pytest를 실행하지 않기 때문에 최종 상태는 INCONCLUSIVE**입니다. 테스트 코드 실행은 위험할 수 있으므로, 반드시 **네트워크·시크릿·호스트 접근이 제한된 Docker/VM**에서 아래처럼 명시적으로 실행합니다.

```bash
python run_security_pipeline.py fix --live-scan --category XSS --provider imported --proposal reports/openai_xss_post_proposal.json --run-pytest
```

수정한 소스코드는 원본에 덮어쓰지 않고 임시 폴더에서 재검증합니다. 결과는 `reports/openai_xss_post.diff`, `reports/openai_xss_post_validation.json`에 저장됩니다. 검증된 후에도 담당자가 Diff를 반드시 검토해야 합니다. 실제 보안 민감 코드나 개인 정보는 외부 AI에 전송하기 전에 별도 승인이 필요합니다. 이 프로젝트의 간단한 문자열 마스킹은 완전한 비밀정보 제거를 보장하지 않습니다.

### API 키가 없는 경우: XSS 데모

```bash
python run_security_pipeline.py fix --results result.json --category XSS --provider demo
```

`demo`는 정해진 `templates/post.html`의 `| safe` 문자열을 지우는 **고정 규칙 기반 예제**일 뿐 **AI가 아닙니다**. API 호출 성공으로 기록하면 안 됩니다. 실시간 Semgrep이 미설치되면 결과는 `INCONCLUSIVE`가 됩니다.

## 판정 규칙

| 상태 | 의미 |
|---|---|
| PASS | 원본에선 대상 취약점이 탐지되었고 수정 후 탐지되지 않으며, 새로운 ERROR가 없고, 수정 전후 Pytest 모두 통과 |
| FAIL | 수정되지 않음, 대상 탐지 잔존, 새 ERROR, Python 문법 오류, 수정 후 기능 회귀 등 |
| INCONCLUSIVE | Semgrep 부재/기준 불일치, Pytest 미실행/건너뜀/기준 테스트 실패 등 **안전 판정 불가** |

실제 보안 검증에서 SAST와 테스트의 통과는 취약점 완전 제거를 증명하지 않습니다. `semgrep scan`으로 확인한 룰의 범위를 넘어선 취약점은 남을 수 있습니다.

## 테스트

```bash
python -m pytest -q tests/test_mapping.py tests/test_ai_fixer.py tests/test_validation.py
# Flask 설치 환경이라면 기존 사이트 회귀 테스트 (격리 환경에서만 실행)
python -m pytest -q tests/test_webapp.py
```

기존 `app.py`, `templates/post.html`, `vulnerability_tests/`은 **의도된 취약성 테스트 자료**입니다. 실제 서버에 공개하거나 실사용 계정으로 접속하지 마세요. 기존 `users.db`에는 교육용 예제 데이터가 포함되어 있습니다.

## 앞으로 남은 작업

- GitHub Actions/브랜치 보호(제안서 6번) 연동
- 추가 취약점별 LLM 생성 결과 검증 및 회귀 테스트 증빙 정리
- 최종 성능 평가 및 오탐 수동 확인

### Windows PowerShell 명령 예시

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python run_security_pipeline.py inspect
$env:OPENAI_API_KEY = "본인_API_키"
python run_security_pipeline.py fix --category XSS --provider openai
```

`--run-pytest`는 Docker/VM 격리 환경에서만 사용하세요. PowerShell 창을 닫으면 해당 세션의 환경변수는 유지되지 않습니다. `.env.example`은 설정 형식 예시이며 자동 로딩되지 않습니다.

## 교수 피드백 반영 보완 (2026-11-24)

실제 ChatGPT 대화에서 작성한 XSS 수정 예제를 별도로 저장했다. `imported`는 외부 AI 수정안 가져오기이며 자동 OpenAI API 호출도, 고정 규칙 demo도 아니다. 원본 파일 SHA-256과 수정 대상이 일치해야 한다. 예시는 `examples/chatgpt_xss_proposal.json`에 있다. 실제 Jinja2 렌더링 테스트로 HTML 이스케이프 전후와 제목·삭제 UI 유지 여부를 확인했다. 당시 실험 환경에서는 실시간 Semgrep / Flask / API 호출이 미검증이었다. 이후 실제 Gemini API 및 Semgrep 결과를 확보했으며 `LIVE_RESULTS.md` 참고.

```bash
python -m pytest -q tests/test_mapping.py tests/test_ai_fixer.py tests/test_validation.py tests/test_feedback.py
python run_security_pipeline.py fix --category XSS --provider imported --proposal examples/chatgpt_xss_proposal.json
```

실시간 Semgrep이 설치된 격리 VM에서 네트워크와 비밀정보 접근을 차단한 상태로 `--provider imported --proposal <수정안 JSON> --run-pytest`를 사용하여 검증한다. 자동 API 호출 단계와 후보 실행 단계는 별도 환경에서 수행하는 것이 안전하다. `--run-pytest`는 자동 격리 기능이 아니다. 검사 오류·대상 누락·검사 우회 지시문·새 ERROR·회귀 실패는 승인할 수 없다. 결과 파일명은 `reports/{provider}_{category}_{file_stem}.diff` 및 `_validation.json`이다. `merge_allowed: false`는 후보 검증이 실제 병합 승인과 다름을 명시한다. 종료 코드는 수정안 PASS=0, FAIL=1, INCONCLUSIVE/실행 오류=2. `inspect`의 0은 매핑 성공만 뜻한다.

다음 팀원은 `HANDOFF.md`를 참고한다. 실제 PR HEAD에 대한 별도 전체 검사 없이는 후보 검증 PASS라도 병합하면 안 된다.
