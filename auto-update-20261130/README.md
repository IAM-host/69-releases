# EUNORA 자동 업데이트 — 2026-11-30

첫 배포: versionName 1.0.0 / versionCode 1. 이후 배포마다 versionCode를 2, 3…으로 올립니다.

관리자 배포 → GitHub APK 업로드·공개 → 버전·해시 저장 → 화면에 표시하지 않는 FCM 신호 → EUNORA가 서버 버전 확인·다운로드·검증 → 사전 승인된 루트 권한으로 설치합니다.

## 파일 적용

TXT는 각 파일의 전체 코드입니다. 해당 파일 전체를 교체합니다. index-changes.txt만 부분 수정 안내입니다. 적용용 실행 파일이나 ZIP은 없습니다.

| 제공 파일 | 기존 프로젝트 위치 |
| --- | --- |
| MainActivity.txt | app/src/main/java/com/example/wheelprobe/MainActivity.kt |
| AppUpdater.txt | app/src/main/java/com/example/wheelprobe/AppUpdater.kt |
| UpdateMessagingService.txt | app/src/main/java/com/example/wheelprobe/UpdateMessagingService.kt (새 파일) |
| app-build.gradle.kts.txt | app/build.gradle.kts |
| AndroidManifest.txt | app/src/main/AndroidManifest.xml |
| eunora-updates.js.txt | Worker src/eunora-updates.js |
| eunora-update-push.js.txt | Worker src/eunora-update-push.js (새 파일) |
| index-changes.txt | Worker src/index.js의 표시된 네 부분만 수정 |

콜 감지·수락·GPS 훅 파일과 공지사항 앱, 관리자 홈페이지 화면은 이번 수정 대상이 아닙니다. MainActivity는 최신 SET 화면 코드를 유지하고 업데이트 함수만 바꿨습니다.

## Firebase 연결 — 실제 푸시 동작에 필요한 설정

현재 제공된 EUNORA 소스에는 본앱 Firebase 설정이 없습니다. 설정 없이도 빌드와 실행 시·주기적 업데이트 검사는 가능하지만, 배포 직후 푸시 수신은 설정을 넣어야 동작합니다.

1. Firebase 콘솔에서 기존 eunora-host 프로젝트를 엽니다.
2. 톱니바퀴 → 프로젝트 설정 → 일반 → 내 앱을 확인합니다.
3. Android 앱 중 패키지가 com.example.wheelprobe인 항목을 선택합니다. 없다면 Android 앱 추가에서 이 패키지로 등록합니다. com.eunora.official 설정과 혼동하지 마세요.
4. 해당 앱의 google-services.json을 내려받아 WheelProbe/app/google-services.json에 넣습니다.
5. Android Studio에서 Gradle Sync 후 APK를 빌드합니다.

Worker는 기존 FIREBASE_CLIENT_EMAIL/FIREBASE_PRIVATE_KEY로 FCM HTTP v1을 호출합니다. 해당 서비스 계정에 메시지 전송 권한과 FCM API 활성화가 필요합니다. 서비스 계정 비밀키를 APK나 공개 저장소에 넣지 마세요.

## 최초 설치와 배포 순서

1. 위 코드를 앱/Worker 프로젝트에 적용하고 Firebase 설정을 넣습니다.
2. 앱을 같은 서명 키로 계속 서명할 수 있도록 준비합니다. 최초 설치와 이후 배포 APK의 서명은 같아야 합니다.
3. 기존 개발본 versionCode 15에서 새 기준 1로 가는 것은 버전 내림입니다. 기존 테스트 기기의 최초 설치는 별도로 처리해야 하며, 이 자동 업데이터는 버전을 강제로 내리지 않습니다.
4. 새 EUNORA를 설치·실행하고 로그인 후 Magisk의 루트 권한을 영구 승인합니다. 업데이트 때마다 승인하는 방식이 아닙니다.
5. 수정한 Worker를 본인 서버에 배포합니다. 기존 관리자 홈페이지의 배포 버튼을 그대로 사용합니다.
6. 첫 관리자 배포는 1.0.0 / 1, 다음 업데이트 시험은 1.0.1 / 2로 합니다. APK 내부의 버전 값도 입력한 값과 일치해야 합니다.

## 동작과 확인

- 업데이트 안내창·다운로드 토스트·Android 설치 확인 화면을 열지 않습니다.
- 푸시는 APK 주소를 지시하지 못합니다. 앱은 정해진 Worker 주소에서 내려받은 메타데이터만 사용합니다.
- HTTPS/GitHub 배포 위치·파일 크기·SHA-256·앱 패키지·버전·설치된 앱과의 서명을 검사합니다.
- 실행할 때와 약 1시간마다 확인하는 보완 경로가 있습니다. 네트워크와 Android의 작업 제한에 따라 실행 시각은 달라집니다.
- Worker가 FCM 메시지 접수를 확인한 것과 실제 기기의 설치 완료는 다릅니다. 앱은 실제 설치 버전으로 완료를 확인합니다.
- 네트워크가 끊겼던 기기는 신호 수신 또는 후속 검사로 최신 버전을 받습니다. 앱을 강제 종료했다면 다시 실행해야 백그라운드 처리가 재개됩니다.
- Worker 신호 전송 실패는 APK 배포 성공과 별도로 기록되고 기존 Worker 예약 작업에서 재시도합니다.
- 본앱 APK가 바뀌어도 이미 실행 중인 대상 앱의 LSPosed 모듈 코드는 새 프로세스에서 로드됩니다. 변경된 훅의 적용 확인은 대상 앱 재실행 후 진행합니다.

Windows CMD 진단:

```cmd
adb logcat -v time -s EUNORA_UPDATE:I
adb shell dumpsys package com.example.wheelprobe | findstr /i "versionCode versionName"
```

Update signal subscription ready: 푸시 구독 성공. Push not configured: Firebase 설정 파일 없음. install_started는 설치 요청 전달이고, installed가 실제 버전 확인 결과입니다.

## 검증 범위

Worker 배포·푸시 처리의 오프라인 검증 20개가 통과했습니다. 앱의 실제 검증 함수·상태 처리 37개와 생성한 셸의 설치 성공·실패 처리 8개 검증도 통과했습니다. Firebase 설정 파일 처리는 실제 계정 정보가 아닌 일회성 빌드 전용 설정으로 확인했습니다. 최종 디버그 Kotlin 컴파일과 릴리스 APK 빌드(R8·release lint 포함)가 통과했고, APK에서 versionName 1.0.0 / versionCode 1을 확인했습니다. 이 작업에서 사용자 서버에 실제 배포하거나 기기에 설치하지는 않았습니다. 실제 FCM 수신·Magisk 권한·기기 설치 확인은 본앱 Firebase 설정과 테스트 기기가 필요합니다.
