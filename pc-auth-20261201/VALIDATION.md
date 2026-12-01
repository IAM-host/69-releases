# 검증 기록 — 2026-12-01 (한국 시간)

- Go 1.27.4 공식 Linux amd64 배포 SHA-256 검증 후 사용.
- `go test -race ./...` 성공: 로컬 Origin/Host/콘텐츠 형식, 실제 RSA 서명 검증, 동시 중복 요청, 만료·잘못된 경로·필드 검사, 공개키 파싱.
- Go/JavaScript 공개 테스트 벡터: 동일 payload SHA-256와 실제 RS256 서명 검증 성공.
- `node integration/test/pc-auth.test.mjs`: 29 tests, 29 pass. WebCrypto 및 SQLite에서 실행한 D1 참조 SQL 검증.
- Windows amd64 전체 `go vet ./...` 성공.
- `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ...` 성공, PE32+ Windows 10 GUI x86-64 확인.
- 외부 Go 모듈, 외부 DLL 동봉, 키·토큰·암호 동봉 없음. Windows 시스템 CNG/GUI DLL을 사용.

실제 Windows에서의 TPM 생성/키 지속성/GUI 표시/브라우저 로컬 연결은 이 환경에서 실행하지 못했습니다. 첫 실행의 키 생성 버튼이 실제 TPM 서명·공개키 검증까지 자체 검사합니다. 기존 운영 Worker·홈페이지·Firestore 규칙에는 적용하지 않았습니다.
