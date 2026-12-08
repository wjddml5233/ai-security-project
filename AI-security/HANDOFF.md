# 다음 담당자 인수인계 — 제안서 6번 CI/CD

## 현재 전달 범위

- 담당: 김기정 1~2번, 공민성 3~5번, 홍정의 6~7번. 검증 및 최종보고서는 전원 공동 담당.
- Windows / Python 3.10.11 / Pytest 9.2.0에서 39개 자체 개발 코드 테스트 모두 통과(제공된 실행 화면 기준).
- Google Gemini API (ADC), 모델 gemini-3.8-flash 실제 호출 성공. XSS 수정 후보 생성 완료.
- Semgrep 실제 수정 전후 검사: 전체 탐지 10→9, 대상 XSS 1→0, 새 ERROR 0.
- 보존된 실제 실행 JSON의 판정은 INCONCLUSIVE, tests_before/after는 NOT_RUN. 원본 PR 승인 아님. 별도 환경에서 회귀 테스트 성공했다고 팀원이 보고했으나 상세 로그는 이 ZIP에 없으며 최종보고서에 첨부 예정.
- `reports/gemini_live/`에는 실제 제출된 후보 JSON, Diff, 검증 JSON 3개를 포함한다. 과거 `reports/guide_mapping.json`은 이전 저장 결과이며 이번 실시간 매핑 원본은 미첨부. 이전 데모/모의 테스트 결과와 혼동하지 않는다.
- `custom_rules.yml`, `security/ai_fixer.py`의 XSS 경고는 룰/수정 예시 문자열 자체 탐지 가능성이 있으므로 CI 정책 범위를 검토한다. 진짜 취약점은 우회하지 않는다.
- 다음 작업: 제안서 6~7번 GitHub Actions, PR 실제 HEAD 검사 및 필수 상태 검사, 병합 제한, 분석 결과 제공. API 인증 정보는 포함하지 않으며 다음 담당자가 독립적으로 구성한다.

## 실행 인터페이스
1. Python 3.10+, 의존성 설치: `python -m pip install -r requirements.txt`.
2. `python run_security_pipeline.py inspect --live-scan`: 현재 코드 스캔/매핑. 종료 0은 매핑 성공이지 보안 통과가 아니다.
3. `python run_security_pipeline.py fix --live-scan --category XSS --provider openai`: API 수정안 생성/정적 검증. 실제 API 키는 환경변수로만 관리. 키 미설정/오류는 2.
4. API 없는 수정안 예시: `python run_security_pipeline.py fix --category XSS --provider imported --proposal examples/chatgpt_xss_proposal.json --run-pytest` (시크릿 없는 네트워크 제한 VM 안에서만 실행). 원본이 변경되면 해시 검증 실패하므로 새 후보 필요.
5. `reports/{provider}_{category}_{file_stem}_validation.json`에는 status, reason, source/candidate SHA-256, provenance, scan_before/after, tests_before/after가 기록된다. Diff는 마스킹된 검토용이라 자동 적용하지 말 것. 후보 종료코드 0/1/2는 PASS/FAIL/INCONCLUSIVE(또는 실행 오류). 모든 비정상/미검증 상태는 차단.

## 6~7번 담당자가 구현할 것 (아직 미구현)
- PR 생성/갱신 시 Actions에서 실제 PR HEAD의 정적 검사와 회귀 테스트를 실행하고 필수 상태 검사로 지정. 권한 최소화. 신뢰하지 않는 PR 코드에 API 키를 제공하지 않으며 비밀이 필요한 생성 작업은 별도 신뢰 환경에서 수행.
- 후보의 PASS는 검토 가능한 수정 제안일 뿐 원본 PR 승인 아님. 담당자 Diff 검토 → 수정 코드를 실제 PR에 반영 → 새 HEAD 전체 스캔(미매핑 규칙도 정책에 포함) 및 테스트 → 필수 검사 통과 → 병합. 검사 실패/미실행은 병합 금지.
- 실습용 취약 코드가 상시 검사에 남으면 전체 게이트가 계속 실패한다. 취약 테스트 자료를 격리하거나 명시적 실험 브랜치로 분리하고, 병합 대상 애플리케이션의 정책 범위를 고정한다. 운영 PR에서 취약점을 예외 처리하는 방식으로 게이트를 우회하지 않는다.
- 검증 엔진/룰/테스트/Workflow는 신뢰된 기준 브랜치의 버전을 사용하거나 별도 검토를 강제한다. 생성 코드 실행은 독립 VM/컨테이너에서 네트워크·비밀·호스트 접근을 차단.
- 제공된 실제 API 생성 사례 및 Semgrep 전후 결과를 활용하고, 회귀 테스트 상세 로그, 실패 PR 병합 차단 및 수정 PR 통과 화면을 확보. PR 분석 결과 출력(7번)도 구현. API 키 없는 ChatGPT 외부 생성 사례와 고정 데모를 실제 API 결과로 기록하지 말 것.

## Gemini 추가 구현
- `python -X utf8 gemini_start.py` (서비스 계정 JSON), `python gemini_start.py --backend vertex` (Vertex Express), `python gemini_start.py --backend developer` (AI Studio). 기본 모델 gemini-3.8-flash, `--model`로 변경.
- 실제 생성 시 `_proposal.json`에 원본/후보 SHA-256, 생성 출처, 모델 기록. 동일 후보를 별도 환경에서 imported로 검증.
- API와 후보 실행 단계 분리 강제. `START_GEMINI.md`의 Docker 예시 참고.
- 39개 모듈 테스트 및 실제 Gemini API / Semgrep 재검사 결과 확보. 회귀 테스트 상세 로그는 최종보고서에 첨부 예정.

서비스 계정 JSON은 프로젝트 밖에 보관하고 경로만 지정한다. CI에는 팀의 보안 정책에 맞는 별도 인증(가능하면 Workload Identity Federation)을 사용하며 JSON/비밀값을 공유하지 않는다. Semgrep 자식 프로세스 UTF-8 강제 및 UTF-8 strict JSON 파싱 적용.
