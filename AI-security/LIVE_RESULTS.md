# 2026-11-24 실제 실험 및 인수인계 상태

- 담당: 김기정 1~2번, 공민성 3~5번, 홍정의 6~7번. 검증 및 최종보고서는 전원 공동 담당.
- Windows / Python 3.10.11 / Pytest 9.2.0에서 39개 자체 개발 코드 테스트 모두 통과(제공된 실행 화면 기준).
- Google Gemini API (ADC), 모델 gemini-3.8-flash 실제 호출 성공. XSS 수정 후보 생성 완료.
- Semgrep 실제 수정 전후 검사: 전체 탐지 10→9, 대상 XSS 1→0, 새 ERROR 0.
- 보존된 실제 실행 JSON의 판정은 INCONCLUSIVE, tests_before/after는 NOT_RUN. 원본 PR 승인 아님. 별도 환경에서 회귀 테스트 성공했다고 팀원이 보고했으나 상세 로그는 이 ZIP에 없으며 최종보고서에 첨부 예정.
- `reports/gemini_live/`에는 실제 제출된 후보 JSON, Diff, 검증 JSON 3개를 포함한다. 과거 `reports/guide_mapping.json`은 이전 저장 결과이며 이번 실시간 매핑 원본은 미첨부. 이전 데모/모의 테스트 결과와 혼동하지 않는다.
- `custom_rules.yml`, `security/ai_fixer.py`의 XSS 경고는 룰/수정 예시 문자열 자체 탐지 가능성이 있으므로 CI 정책 범위를 검토한다. 진짜 취약점은 우회하지 않는다.
- 다음 작업: 제안서 6~7번 GitHub Actions, PR 실제 HEAD 검사 및 필수 상태 검사, 병합 제한, 분석 결과 제공. API 인증 정보는 포함하지 않으며 다음 담당자가 독립적으로 구성한다.
