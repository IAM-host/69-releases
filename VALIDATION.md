# 검증 기록

운영 데이터와 분리된 가짜 Firestore·Firebase·OAuth·Telegram·GitHub 응답으로 검증했습니다. 테스트 중 실제 외부 서비스 요청은 차단합니다.

| 검증 | 결과 |
| --- | --- |
| 금액 계산·한국시간 월 경계·지급 기간 | 정책 검사 48개 통과 |
| 실제 추천 적립·정산 모듈 | 통합 시나리오 28개 통과 |
| 실제 `/deposit-sms` 및 관리자 어댑터 연결 | 시나리오 10개 통과 |
| 기존 PC 서명·Firebase JWT·APK 배포 코드 계약 | 검사 20개 통과 |
| 실제 관리자 HTML/JS를 실행한 Chromium 화면 | 19개 확인 항목 통과 |
| 전체 JavaScript 문법 및 상대 경로 | 24개 파일 통과 |
| HTML ID 및 로컬 스크립트 | ID 127개 중복 없음, 스크립트 9개 확인 |
| Worker ESM 번들 | esbuild 완료 |

핵심 회귀 검증에는 같은 입금의 동시 자동/수동 승인, 서로 다른 입금의 동시 적립, 저장 실패, 저장 성공 후 응답 유실, 월 경계, 지급 완료 중복 요청, 새 달 적립 보존, 계좌 변경, 기존 잔액 이월, 회원 삭제와 동시 적립, 502명 조회, 여러 요청에 걸친 월 마감 이어가기 등이 포함됩니다.

화면 테스트는 지급 완료 체크와 중복 클릭, CSV 수식 차단, 월 변경 뒤 늦게 도착한 응답 무시, 로그아웃 뒤 개인정보 삭제, 390px 모바일 화면을 확인했습니다. PC 서명 클라이언트와 서버 검증기는 별도의 계약 테스트로 검증했습니다. 실제 운영 PC의 TPM과 은행 송금은 이번 오프라인 검증 범위에 포함하지 않습니다.

재실행 명령(저장소 루트):

```sh
node --test tests/finance-policy.test.mjs tests/finance-integration.test.mjs
node tests/finance-route-glue.test.mjs
node tests/check-update-contract.mjs
python tests/source-integrity.py

# Playwright와 Chromium이 설치된 검증 환경에서
node tests/finance-ui.test.cjs

# 번들 확인
npx --yes --package=esbuild esbuild worker/src/index.js --bundle --format=esm --platform=browser --outfile=tests/worker-bundle.js
```

Node 환경에서 기존 `package.json`에 `type`이 없어 ESM 자동 판별 경고가 표시되지만 검사 실패는 없었습니다. Cloudflare Worker의 기존 모듈 구조는 유지했습니다.

실제 운영 Worker/Firebase Hosting 배포, 실제 로그인·입금·송금은 수행하지 않았습니다.
