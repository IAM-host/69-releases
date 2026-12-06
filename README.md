# EUNORA 마일리지 사용 수정본

내 정보의 마일리지 금액 오른쪽에 작은 '마일리지 사용' 버튼을 추가했습니다.
확인창에서 동의하면 10만 마일리지를 사용해 기존 현금 결제와 같은 30일을 연장합니다.
이용 중이면 기존 만료일부터, 만료된 상태면 처리 시점부터 30일을 적용합니다.
버튼을 사용하지 않으면 기존 현금 정산 방식을 유지합니다.

## 적용 순서 — 기존 프로젝트 폴더에서 작업

### 1. Worker 먼저

압축 안 worker 내용을 기존 Worker 프로젝트의 같은 경로에 복사해 덮어씁니다.
src/index.js, src/referral-finance.js, 새 src/mileage-api.js, wrangler.jsonc입니다.
기존 Worker 프로젝트에서 src와 package.json이 함께 보이는 위치에 CMD를 열고 실행합니다.

```cmd
npm install
npm run deploy
```

기존 서버 비밀값을 유지합니다. Firestore 컬렉션은 서버에서 생성하며 별도 데이터베이스/규칙 변경은 필요하지 않습니다.
기존 매일 만료 처리와 매월 자동 마감도 유지합니다.

### 2. 관리자 웹

압축 안 admin/public의 index.html, app.js, finance-admin.js를 기존 관리자 웹의 public에 덮어씁니다.
기존 관리자 웹에서 public과 firebase.json이 함께 보이는 위치에 CMD를 열고 실행합니다.

```cmd
npx firebase-tools deploy --only hosting --project eunora-host
```

배포 후 홈페이지에서 Ctrl+F5를 누릅니다.

### 3. EUNORA 앱

압축 안 android/app/src/main/java/com/example/wheelprobe의 MainActivity.kt, MemberLicense.kt, AppUpdater.kt를
기존 Android Studio 프로젝트의 app/src/main/java/com/example/wheelprobe에 덮어씁니다.
MainActivity.kt가 AppUpdater.kt의 StartupUpdateGate를 사용합니다. 이전 ZIP의 두 파일을 이미 적용했다면 AppUpdater.kt만 추가로 교체합니다.
기존 앱 서명을 유지하고, 현재 배포한 것보다 높은 versionCode로 새 APK를 빌드해 설치·배포합니다.
관리자 웹만 배포해서는 휴대폰 앱의 새 버튼이 생기지 않으므로 새 APK 적용이 필요합니다.
검증용 별도 빌드 설정이나 다른 서명 APK는 전달본에 포함하지 않았습니다.

## 적용된 정산 기준

- 마일리지 연장도 추천인에게 2만원을 적립합니다.
- 10% 공제 여부와 공제액은 연장 사용 전 월 총 적립금으로 계산합니다.
- 예: 12만원 적립 → 10만원 연장 사용 → 공제 1만2천원 → 현금 지급 8천원.
- 공제할 금액을 남겨두고, 이번 달의 사용 가능한 적립금으로만 연장할 수 있습니다.
- 이미 마감되어 현금 지급 대상으로 잡힌 지난달 금액은 연장에 중복 사용할 수 없습니다.
- 홈페이지 정산 표·상세·CSV에 총 적립금, 연장 사용, 공제, 현금 지급액을 반영합니다.
- 현금 지급액이 0원이면 송금 없이 정산 완료합니다. 공제액만 남은 경우에도 공제를 정확히 기록합니다.

금액 차감·기간 연장·추천 적립·사용 내역은 서버에서 함께 저장합니다.
같은 요청 재전송이나 응답 유실로 두 번 처리되지 않게 했고, 앱은 서버 확인 후에만 잔액과 만료일을 갱신합니다.
만료된 기기에서도 내 정보를 통해 사용할 수 있으며, 연장 확인 전에는 메인 기능을 열지 않습니다.
서버 실패나 통신이 끊긴 경우 마일리지 사용을 다시 눌러 이전 요청 결과를 확인할 수 있습니다.

기존 결제 기록·회원·자동 업데이트·지원 앱 콜 처리 소스를 보존했습니다.
테스트 자료, 서비스 계정 키, 인증 코드 메모는 압축에 포함하지 않았습니다.
이 전달본은 소스 수정본입니다. Android 검증 빌드와 모의 서버·화면 검증은 완료했으며 운영 배포나 실제 결제는 수행하지 않았습니다.
