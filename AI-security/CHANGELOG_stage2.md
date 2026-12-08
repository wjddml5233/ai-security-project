# 2차 작업 변경 내역 (2026-11-21)

## 기존 첨부 프로젝트에서 유지한 것
- Flask/SQLite `app.py`, `templates/`, `users.db`
- `vulnerability_tests/`의 취약 테스트 파일 4개
- 기존 `result.json`의 원본 12건 분석 결과
- 기존 4종 Semgrep 커스텀 룰 (추가 룰 3개와 함께 유지)

## 새로 구현한 것
1. `security/security_guides.json` - CWE/OWASP 기반 7종 취약점 대응 가이드
2. `security/guide_mapper.py` - JSON 매핑, 중복 그룹화 및 Flask에 부적절한 Django 룰 제외
3. `security/ai_fixer.py` - 실제 OpenAI API 코드 수정안(JSON) 요청, 마스킹, XSS 데모 공급자
4. `security/semgrep_runner.py` - 라이브 Semgrep 스캔 수행
5. `security/validator.py` - 원본 보존, 임시 복사본 검증, 재검사, 기능 테스트 조건부 판정
6. `run_security_pipeline.py` - CLI inspect/fix, diff와 검증 보고서 생성
7. `tests/` - 보안 모듈 단위 테스트 및 Flask 회귀 테스트
8. `requirements.txt`, `.gitignore`, `.env.example`, `README.md`

## 이번 환경에서 확인한 결과
- `result.json` 12건 중 동일 위치 중복 1건, Django 기반 무관 규칙 3건 제외 → 매핑 탐지 8건
- 보안 모듈 단위 테스트 13개 통과
- Flask 회귀 테스트 파일은 준비했으나 Flask 미설치로 실제 실행 1건 skipped
- Semgrep 미설치로 라이브 재검사는 불가능하여 데모 결과는 `INCONCLUSIVE`
- OPENAI_API_KEY 미제공으로 **실제 LLM API 요청 성공 여부는 미확인**

## 다음 실습 환경에서 수행할 일
1. `pip install -r requirements.txt` 후 `semgrep scan --config custom_rules.yml --json .` 확인
2. 격리 VM/Docker에서 Flask 회귀 테스트 실행
3. API 키 설정 후 XSS 등의 실제 AI 수정 제안 생성, 코드 검토, 재검증
4. GitHub Actions 연동 및 브랜치 병합 제한(제안서 6번)

주의: 정상적인 PASS 상태의 CI 실사용 기능이 구현·검증되었다는 주장은 아직 할 수 없습니다.

## 교수 피드백 보완 (2026-11-24)
- ChatGPT 외부 생성 XSS 후보 JSON, 원본/후보 해시 및 출처 기록, imported 입력 모드 추가.
- 실제 Jinja2 렌더링 전후 확인 및 모의 API/실패 경로 테스트 추가(26 passed, 1 skipped 전체).
- 스캔 오류/대상 파일 누락/검사 우회/수정 후 기능 회귀 차단 보강.
- CLI 후보 검증 PASS/FAIL/INCONCLUSIVE 종료 0/1/2, 실제 PR 승인과 구분.
- HANDOFF.md 및 evidence/ 추가. 실 Semgrep/Flask/API 검증 및 GitHub Actions는 미완료.
