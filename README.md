EUNORA 로지2 21.55 / versionCode 632 연결 수정

교체 파일: app/src/main/java/com/example/wheelprobe/E05.kt

1. 기존 E05.kt를 백업하고 이 폴더의 E05.kt 전체로 교체합니다.
   E05.txt는 내용이 동일한 대체본입니다. 사용할 때 파일명을 E05.kt로 바꿉니다.
2. 기존 EUNORA 프로젝트에서 다시 빌드하여 휴대폰에 설치합니다.
3. LSPosed에서 EUNORA의 로지2(com.logisoft.Logi5) 적용 상태를 확인하고 로지2를 완전히 종료한 후 재실행합니다.
4. EUNORA에서 오늘 OFF / 내일 ON, 감지 ON으로 설정합니다.
   실제 내일 콜이 최소 금액·최대 거리·포함/제외 단어 조건에도 맞는지 확인합니다.

변경 내용
- 실제 업로드한 로지2 APK의 클래스·필드·메서드 및 수락 응답 경로를 대조했습니다.
- 기존 로지1 전용 연결 제한에 검증된 로지2 21.55/632를 추가했습니다.
- 실제 패키지와 버전이 일치하는지 검사하는 제한은 유지됩니다.
- 로지2 시작 로그에 D2_21.55_632 프로필이 표시됩니다.

이번 수정은 로그에서 확인된 로지2 초기화 차단을 해결합니다.
오늘/내일 판정 규칙을 바꾼 수정은 아닙니다. 실제 내일 콜 감지·수락 결과는 단말에서 확인해야 합니다.
단말 실행이나 전체 APK 빌드를 완료했다고 주장하는 결과물이 아닙니다.

수정 후 시작 로그 수집 (Windows CMD)

adb shell dumpsys package com.logisoft.Logi5 | findstr /i /c:"versionName=" /c:"versionCode=" > logi2-after-version.txt
start "LOGI2 LOG" cmd /k "adb logcat -b all -v time -T 1 > logi2-after.txt 2>&1"
adb shell am force-stop com.logisoft.Logi5
adb shell am start -W -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -p com.logisoft.Logi5

새 로그 창을 열어 둔 채 로지2 콜 화면과 EUNORA 감지를 실행합니다.
실제 내일 콜이 보이는 구간을 포함해 기록한 뒤 새 로그 창에서 Ctrl+C를 누릅니다.
logi2-after.txt와 logi2-after-version.txt는 위 명령을 실행한 CMD의 현재 폴더에 저장됩니다.
현재 폴더 확인: cd
현재 폴더 열기: explorer .

초기화 성공 확인 문구:
LOGI: exact acceptance hooks installed profile=D2_21.55_632

그 이후 날짜 판정 로그와 다른 조건의 제외 이유를 함께 확인합니다.
콜마너2의 원인이 해결됐다는 뜻은 아닙니다. 이전 콜마너2 로그에는 실제 내일 콜 판정이 없었습니다.
