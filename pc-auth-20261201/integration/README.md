# PC 인증 서버 연결 참조본

이 폴더는 EXE와 함께 사용할 **미연결 참조 코드**입니다. 현재 배포된 관리자 홈페이지·Worker·Firestore 규칙을 변경하지 않습니다. EXE 실행만으로 기존 관리자 사이트가 지정 PC로 제한되는 것은 아닙니다.

## 연결 원칙

1. Worker가 Firebase ID 토큰의 서명·발급자·대상·만료를 검증하고, 서버 설정의 관리자 UID와 대조합니다. 단순 JWT 디코딩이나 브라우저가 보낸 UID는 검증이 아닙니다. `identity` 객체는 이 검증 후 서버가 만듭니다.
2. 사이트에서 수행할 작업의 HTTP 메서드·정확한 경로/쿼리·본문 바이트를 고정합니다. Worker는 허용된 관리자 API 목록에 있는 작업만 인증 요청을 발급합니다.
3. Worker는 미리 승인된 PC 공개키를 조회하고 60초짜리 일회용 요청을 DB에 저장합니다. 반환값은 `{ "v": 1, "payload": "..." }`입니다.
4. 사이트가 로컬 EXE의 `POST http://127.0.0.1:32145/v1/sign`에 `{ "payload": "..." }`를 보냅니다. EXE에는 Firebase 토큰을 전달하지 않습니다.
5. EXE는 요청 내용을 점검하고 TPM 키로 서명합니다. 사이트는 원래 API 요청에 `X-Eunora-PC-Challenge`, `X-Eunora-PC-Signature` 헤더를 추가합니다.
6. Worker는 현재 Firebase 토큰·작업·본문·공개키·유효기간·서명을 확인하고, DB에서 일회용 요청을 원자적으로 사용 처리합니다. 이 검증이 성공한 후에만 실제 관리자 작업을 수행합니다.

실제 처리가 실패해 재시도할 때도 새 요청을 발급해야 합니다. PC 인증의 일회용 요청은 비즈니스 작업의 중복 실행 방지 키가 아닙니다. 결제·마일리지·배포 작업에는 별도의 트랜잭션/중복 방지가 필요합니다.

## 서명 규격

`payload`는 아래 JSON의 UTF-8 바이트를 padding 없는 base64url로 표현한 값입니다. 서버는 발급한 정확한 바이트의 해시를 보관하므로 임의로 JSON을 재직렬화하지 않습니다.

```
v, aud, origin, uid, keyId, deviceEpoch,
tokenHash, method, path, bodyHash, nonce, iat, exp
```

- `v`: `1`.
- `aud`: `https://eunora-worker.eunora.workers.dev`.
- `origin`: `https://eunora-host.web.app`.
- `uid`: 검증된 관리자 UID. 브라우저가 제출한 값으로 승인하지 않습니다.
- `keyId`: RFC 7638 방식 RSA 공개 JWK thumbprint, SHA-256, base64url 43자.
- `deviceEpoch`: 승인된 키의 정수 세대 번호, 1 이상.
- `tokenHash`: 현재 요청의 검증된 Firebase ID 토큰 UTF-8 바이트의 SHA-256 소문자 hex.
- `method`: 대문자 `GET/POST/PUT/PATCH/DELETE` 중 하나.
- `path`: `URL.pathname + URL.search`의 정확한 ASCII 문자열, 최대 2048바이트. 쿼리 순서와 인코딩도 유지합니다. 제어문자·fragment·역슬래시·다른 호스트·정규화 전후가 다른 경로는 허용하지 않습니다.
- `bodyHash`: 실제 전송할 본문 바이트의 SHA-256 소문자 hex. 빈 본문도 해시합니다.
- `nonce`: 암호학적 난수 32바이트의 padding 없는 base64url.
- `iat/exp`: Unix 초. 서버 발급 TTL 60초, 검증 상한 120초, 미래 시각 허용 30초, 만료된 요청은 거절합니다.

서명할 정확한 바이트는 ASCII `EUNORA-PC-AUTH-V1\n` 뒤에 ASCII `payload`를 붙인 값입니다. RSA 2048 / PKCS#1 v1.5 / SHA-256 (`RS256`)을 사용하며, 서명 256바이트는 base64url로 전달합니다.

공개 JWK에는 `kty/n/e`와 선택적인 `alg: RS256`, `use: sig`만 허용합니다. 개인키 항목은 허용하지 않습니다. 인코딩된 payload 상한은 8192자입니다. 참조 API의 본문은 `application/json` 또는 `application/json; charset=utf-8`만 허용하고 메서드 변경 헤더는 거절합니다. 다른 서명되지 않은 헤더로 사용자·권한·처리 경로를 바꾸는 API를 이 규격에 그대로 연결하면 안 됩니다.

## 파일

- `pc-auth.mjs`: 서버 검증 핵심. 실제 Firebase 검증기를 포함하지 않으며 검증된 identity를 요구합니다. 허용 경로 함수가 없으면 동작하지 않습니다.
- `d1-store.mjs`, `schema.sql`: D1 저장소 참조. nonce 생성·사용 처리 모두 단일 SQL로 활성 키/세대 상태를 함께 확인합니다. KV의 read-then-write로 바꾸면 동시 재사용을 막지 못합니다.
- `browser-client.mjs`: 홈페이지 연결 예시. 제안된 `/admin/pc-auth/challenge` 경로는 현재 서버에 존재하지 않습니다. 이 참조 클라이언트·검증기는 1 MiB 이하 본문만 처리합니다. 큰 APK 업로드·기존 다른 관리자 API는 별도 연결 검토가 필요합니다.
- `test/pc-auth.test.mjs`: WebCrypto와 실제 SQLite SQL로 일회용 처리/위변조/폐기 검증을 실행합니다. 운영 계정이나 실기기 키를 사용하지 않습니다.

```
node integration/test/pc-auth.test.mjs
```

## 승인·교체·복구

관리자 1개 UID에 활성 PC 슬롯은 1·2 두 개입니다. 공개키 등록은 기존 공유 관리자 로그인만으로 허용하지 않습니다. 처음 두 키와 교체 키는 신뢰할 수 있는 운영자가 각 PC에서 TPM 제공자·비내보내기 설정·키 ID를 확인한 뒤, 인증된 클라우드 관리 경로로 승인해야 합니다. 이 참조본은 공개 등록/승인 API나 기본 승인 키를 제공하지 않습니다.

기존 PC 교체는 단일 트랜잭션으로 해당 슬롯의 이전 키를 폐기하고 새 키를 승인합니다. 키를 재활성화한다면 `epoch`를 증가시켜 이전 요청이 살아나지 않게 합니다. 잃어버린 PC의 키는 폐기하고, 두 PC를 모두 잃은 경우 클라우드 계정의 별도 복구 절차로 처리합니다. 웹에서 상시 우회 가능한 복구 비밀번호를 두지 않습니다.

EXE는 TPM 제공자와 비내보내기 설정을 로컬에서 확인합니다. 서버가 공개 JWK만 받는 것으로 TPM 사용을 원격 증명하지는 못합니다. TPM 원격 증명이 필요한 요구사항은 별도의 key attestation 검증을 추가해야 합니다. 로컬 관리자 권한을 가진 악성 프로그램이 해당 PC의 서명 기능을 사용하는 위협까지 이 방식이 해결하지는 않습니다.

## 실제 홈페이지 적용 전에 필요한 나머지 작업

현재 사이트가 Firebase SDK로 Firestore를 직접 읽고 수정하는 경로까지 Worker의 PC 인증 경로로 옮겨야 합니다. 그렇지 않으면 UI에 PC 확인만 붙여도 기존 직접 데이터 접근 경로가 남습니다. 이후 Firestore의 웹 관리자 전체 접근 허용을 제거하고 기존 모바일 공지·문의 권한은 보존해야 합니다.

기존 배포·공지·회원·문의·관리자 기기·링크 발급 API도 각각 보호 범위를 정해야 합니다. 브라우저 CORS 검사만으로 권한을 부여하면 안 됩니다. 오류 응답에도 허용된 Origin용 CORS 헤더를 붙이고, 검증 실패는 실제 관리자 처리 전에 종료해야 합니다. 실제 D1 리소스 생성·바인딩·기기 승인·웹/Worker 배포는 이 폴더에서 수행하지 않았습니다.
