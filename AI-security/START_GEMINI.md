> 최신 인수인계 및 실제 검증 결과: `HANDOFF.md`, `LIVE_RESULTS.md` 참고.

# Gemini 실험 A to Z (Windows PowerShell)

제안서 3~5번 전용. 기존 취약 코드를 보존하고, GitHub Actions/병합 차단은 다음 담당자 범위이다. 실제 API 키나 결제 계정은 포함되지 않는다. 39개 모듈 테스트와 사용자 PC의 실제 Gemini API 및 Semgrep 결과를 확보했다. 현재 실험 상태는 `LIVE_RESULTS.md` 참고.

## 1. 설치
Python 3.12 64비트 및 VS Code 설치. ZIP을 새 폴더에 풀고 `AI-security` 폴더에서 PowerShell을 연다.

```powershell
py -3.12 -m venv .venv
Set-ExecutionPolicy -Scope Process Bypass
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
semgrep --version
python -m pytest --version
```

Semgrep Windows 설치가 실패하면 WSL2 Ubuntu에서 Python 가상환경을 만들고 동일한 명령을 Linux 방식(`python3 -m venv .venv`, `source .venv/bin/activate`)으로 실행한다.

## 2. 실제 Gemini API + Semgrep (서비스 계정 JSON 권장: 보유한 키가 JSON인 경우)

서비스 계정 JSON 파일의 `type`이 `service_account`이면 `private_key` 값만 복사하지 않는다. JSON 전체를 프로젝트 **외부**에 보관한다. 예: `C:\credentials\gcp-key.json`. 파일을 GitHub, Docker 이미지, 보고서, 채팅, 공유 ZIP에 넣지 않는다. GCP 콘솔에서 해당 프로젝트의 Vertex AI API(aiplatform.googleapis.com), 결제/크레딧, 서비스 계정의 Vertex AI User(roles/aiplatform.user) 권한을 확인한다. 크레딧 적용 및 사용 비용은 계정 조건에 따르며 무료라고 보장하지 않는다. 일반 Vertex AI의 프로젝트 ID는 JSON에서 자동 읽고 위치는 global을 기본으로 한다. 필요하면 `--location`으로 변경한다.

PowerShell에서 먼저 Windows UTF-8 설정과 실제 Semgrep을 확인한다.

```powershell
chcp 65001
$env:PYTHONUTF8 = "1"
$env:PYTHONIOENCODING = "utf-8"
python -X utf8 run_security_pipeline.py inspect --live-scan
```

JSON 인증만 독립적으로 확인 (소량 API 요청 발생):

```powershell
python -X utf8 gemini_start.py --check-only
```

프롬프트에는 JSON의 **파일 경로**만 붙여넣는다. 키 본문을 입력하지 않는다. JSON 경로는 명령행 인자 `--credentials "C:\credentials\gcp-key.json"`로 지정해도 된다. `Gemini API 연결 성공`이면 실제 요청 성공이다.

전체 XSS 실험:

```powershell
python -X utf8 gemini_start.py
```

다시 JSON 파일 경로를 입력한다. 실제 Semgrep 검사/매핑 → API 연결 확인 → XSS 수정안 생성 → 동일 룰로 원본/후보 재검사를 실행한다. 원본은 변경하지 않는다. 모델은 기본 gemini-3.8-flash이며, 404 발생 시 GCP 모델 카탈로그의 사용 가능한 모델을 확인하여 `--model gemini-3.6-flash` 등으로 명시한다. `--location`은 모델 지원 위치를 확인하여 지정한다. API 키 인증을 사용할 경우에만 `--backend vertex`(Express) 또는 `--backend developer`(AI Studio)를 명시하고 한 줄 API 키를 숨김 입력한다.

403은 프로젝트 및 Vertex AI 권한, API 활성화/결제 확인; 401은 서비스 계정 키 상태 확인; 429는 할당량/결제 확인. 인증이 실패하면 프로젝트 코드를 외부에 보내지 않으므로 먼저 연결 확인 단계를 해결한다. CP949 오류가 계속되면 같은 터미널의 UTF-8 설정을 확인하고 WSL2에서 실행한다. WSL에서는 Windows 경로를 `/mnt/c/...` 형태로 입력하고 Linux 가상환경을 별도로 생성한다.

## 3. 결과 확인
`reports/gemini_live/`의 새 파일:
- `guide_mapping.json`: 실제 스캔 결과 매핑
- `gemini_xss_post_proposal.json`: 정확한 후보 코드와 원본/후보 SHA-256, API 출처, 모델, 기록 시각 (공유 전 민감정보 확인)
- `gemini_xss_post.diff`: 수정 전후 비교 (마스킹된 검토용)
- `gemini_xss_post_validation.json`: 원본/수정 후 Semgrep 대상 건수, 새 ERROR, Pytest 결과, 최종 상태

```powershell
Get-Content reports/gemini_live/gemini_xss_post_validation.json -Encoding UTF8
```

대상 탐지가 1→0이고 새 ERROR가 없으면 정적 검사 범위에서 개선된 것이다. Pytest 미실행이면 INCONCLUSIVE(종료 코드 2)가 정상이다. 실제 건수는 실행 결과에 따라 다르다. API 오류 또는 재검사 실패도 2이므로 반드시 reason과 새 파일 생성 여부를 확인한다. 기존 `reports/`의 데모 결과는 실제 API 실험 결과가 아니다.

## 4. 자체 개발 코드 검증
```powershell
python -m pytest -v tests/test_mapping.py tests/test_ai_fixer.py tests/test_validation.py tests/test_feedback.py tests/test_gemini.py tests/test_windows_adc.py
```
39개 테스트를 예상하되 실제 출력값을 기록한다. 모의 API 테스트는 실제 API 호출 증거가 아니다.

## 5. 동일 후보를 격리된 환경에서 Pytest까지 검증
Docker Desktop (Linux containers, WSL2 backend)을 설치/실행한다. 아래 명령은 프로젝트 폴더에서 실행한다. API 키를 Docker에 전달하지 않으며, 이미지를 구축할 때만 의존성 설치를 위해 네트워크를 사용한다. 검증 컨테이너는 네트워크 차단, 비특권 사용자, capability 제거, 후보 JSON만 읽기 전용 마운트로 실행한다. Docker는 완전한 보안 경계가 아니므로 신뢰할 수 없는 코드는 별도 VM을 권장한다.

```powershell
docker build -f Dockerfile.verify -t vibe-secops-verify .
$proposal = (Resolve-Path reports/gemini_live/gemini_xss_post_proposal.json).Path
docker run --name vibe-verify-xss --network none --cap-drop ALL --security-opt no-new-privileges --memory 2g --cpus 2 --pids-limit 256 --mount "type=bind,source=$proposal,target=/input/proposal.json,readonly" vibe-secops-verify fix --live-scan --category XSS --file templates/post.html --provider imported --proposal /input/proposal.json --run-pytest
docker cp vibe-verify-xss:/project/reports ./reports/gemini_verified
docker rm vibe-verify-xss
```

Docker run의 종료 코드가 1/2여도 결과 파일이 생성됐는지 확인하기 위해 docker cp를 실행한다. 같은 컨테이너 이름이 이미 있으면 기존 결과 복사 후 삭제하거나 새 이름 사용. `reports/gemini_verified/imported_xss_post_validation.json` (또는 복사 대상에 따라 그 하위 `reports/` 폴더)을 열어 scan_before/after, tests_before/after를 확인한다. 후보 SHA-256은 API 생성 때의 값과 동일해야 한다. PASS는 대상 취약점 후보 검증 성공이며 전체 PR 승인과는 다르다. 환경 문제면 INCONCLUSIVE, 대상 잔존/새 ERROR/회귀 실패면 FAIL이다.

VM을 사용한다면 프로젝트와 후보 JSON을 복사하고 라이브러리를 먼저 설치한 뒤 네트워크 및 공유 폴더를 끊고, API 키 없이 아래 실행한다.

```powershell
python run_security_pipeline.py fix --live-scan --category XSS --file templates/post.html --provider imported --proposal reports/gemini_live/gemini_xss_post_proposal.json --run-pytest
```

## 6. 추가 SQL Injection 실험 (선택)
서비스 계정 JSON 방식:

```powershell
python -X utf8 gemini_start.py --category SQL_INJECTION --file app.py --output-dir reports/gemini_sql
```

같은 JSON 파일 경로를 입력한다. API 키 사용자는 `--backend vertex` 또는 `--backend developer`를 추가한다. 위 단계와 동일한 격리 검증 방식을 사용하되 파일/범주/후보 경로를 바꾼다.

## 7. 보고서 및 인수인계
API 연결 성공 화면(키 제외), 실제 매핑 JSON, 수정 Diff, API 사용량 기록, 실제 Semgrep 검증 JSON, 자체 모듈 테스트 출력, 격리 Pytest 결과를 확보한다. 이전 보고서의 미검증 상태는 실제 결과를 확보한 뒤에만 변경한다. `HANDOFF.md`와 결과 파일을 다음 담당자에게 전달한다. 실제 API 키는 전달하지 않는다. 후보 PASS는 병합 승인이 아니다.

참고: https://docs.cloud.google.com/vertex-ai/generative-ai/docs/samples/googlegenaisdk-vertexai-express-mode 및 https://ai.google.dev/gemini-api/docs/quickstart
