# 관리자 웹 문구 수정본

월 정산 화면의 설명·예시·빈 목록 안내 문구를 제거했습니다.

1. 압축 안 public 폴더의 index.html, finance-admin.js 두 파일을 기존 관리자 웹 프로젝트의 public 폴더에 복사하고 덮어씁니다.
2. 기존 관리자 웹 프로젝트에서 public 폴더와 firebase.json이 함께 보이는 위치의 탐색기 주소창에 cmd를 입력합니다.
3. 아래 명령을 실행합니다.

```cmd
npx firebase-tools deploy --only hosting --project eunora-host
```

4. 배포가 끝나면 홈페이지에서 Ctrl+F5를 누릅니다.

이번 수정은 관리자 웹 파일 두 개만 변경합니다. 테스트 자료는 이 압축에 포함하지 않았습니다.
