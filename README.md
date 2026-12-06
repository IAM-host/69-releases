# 관리자 웹 결제 목록 시작일 수정

결제 확인 · 추천인 확인 목록은 한국시간 2026년 12월 6일 00시부터 확인된 결제만 표시합니다.
시작일을 고정하므로 다음 날 접속해도 12월 6일 이후 기록은 계속 표시됩니다.
기존 서버 결제 기록과 중복 승인 방지는 유지합니다. 이전 문구 정리 수정도 포함합니다.

1. 압축 안 public의 index.html, finance-admin.js 두 파일을 기존 관리자 웹 프로젝트의 public에 복사해 덮어씁니다.
2. 기존 관리자 웹 폴더에서 public과 firebase.json이 함께 보이는 위치에 CMD를 엽니다.
3. 아래 명령을 실행합니다.

```cmd
npx firebase-tools deploy --only hosting --project eunora-host
```

4. 배포 후 홈페이지에서 Ctrl+F5를 누릅니다.

이번 수정은 관리자 웹 파일 두 개만 교체합니다. Worker 배포는 필요하지 않습니다.
