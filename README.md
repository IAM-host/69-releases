# EUNORA 월 정산 화면 정리

결제 확인 · 추천인 확인 표와 기존 잔액 이월 메뉴를 제거하고 자동 조회를 조용히 실행하도록 수정했습니다.
이전에 요청한 설명·예시·빈 목록 안내 문구 제거도 포함합니다.
회원별 월 정산, 지급 완료 처리, 확인이 필요한 입금 기능은 유지합니다.

1. 압축 안 public의 index.html, app.js, finance-admin.js 세 파일을 기존 관리자 웹 프로젝트의 public에 복사해 덮어씁니다.
2. 기존 관리자 웹 폴더에서 public과 firebase.json이 함께 보이는 위치에 CMD를 엽니다.
3. 아래 명령을 실행합니다.

```cmd
npx firebase-tools deploy --only hosting --project eunora-host
```

4. 배포 후 홈페이지에서 Ctrl+F5를 누릅니다.

이번 수정은 관리자 웹 파일 세 개만 교체합니다. Worker 재배포는 필요하지 않습니다.
운영 데이터나 결제 중복 방지 기록을 삭제하지 않습니다. 테스트 자료는 압축에 포함하지 않았습니다.
