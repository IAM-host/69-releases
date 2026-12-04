EUNORA 시작·복귀 자동 업데이트 적용본

동작
- 회원/관리자 승인이 완료된 EUNORA를 실행하거나, 홈·다른 앱에서 돌아오면 새 버전을 확인합니다.
- 같은 화면 진입에서는 확인을 중복 요청하지 않습니다.
- 새 버전은 검증 후 기존 루트 권한으로 교체 설치합니다. 업데이트/나중에 창이나 Android 설치 확인 화면을 열지 않습니다.
- 최초 설정 때 Magisk에서 EUNORA 루트 권한을 영구 허용해야 합니다.
- APK 자체 교체 중에는 Android가 기존 앱 프로세스를 종료할 수 있습니다.

적용 기준
이 채팅에서 마지막으로 받은 EUNORA main.zip을 기준으로 MainActivity.kt와 AppUpdater.kt 두 파일만 수정했습니다.
나머지 56개 파일은 동일하며, 직전에 전달한 로지2 21.55/632 수정도 포함되어 있습니다.
OFFICIAL, 콜마너 날짜 판정, 콜 수락 코드의 추가 수정은 포함하지 않았습니다.

전체 소스 적용 방법
1. 현재 프로젝트를 백업합니다. app/src/main 폴더와 앱 Gradle 설정도 따로 보관합니다.
2. 기존 app/src/main 폴더를 백업 위치로 옮기고, 이 압축의 main 폴더를 app/src/main 위치에 넣습니다.
   이 방법은 구형 SET3 프로젝트와 최신 SET6 소스가 섞이는 것을 방지합니다.
3. app/build.gradle.kts의 기존 dependencies 안에 GRADLE-DEPENDENCIES.txt의 두 라이브러리가 있는지 확인하고, 없으면 추가합니다.
   applicationId, namespace, 서명 설정, 기존 나머지 의존성은 프로젝트의 값을 유지합니다.
4. versionCode를 현재 설치본과 서버 배포본보다 큰 값으로 올립니다. 과거 예제의 versionCode 1 또는 15를 그대로 복사하지 않습니다.
5. 기존 설치 APK와 같은 서명키로 빌드합니다.
6. 기존 팝업 방식 사용자에게는 이 변경본을 최초 한 번 설치합니다. 이전 앱이 새 자동 설치 기능을 스스로 실행할 수는 없습니다.
7. EUNORA를 열어 회원/관리자 확인을 완료하고, Magisk 최초 승인 요청이 있으면 영구 허용합니다.
8. 이후 새 버전은 관리자 페이지의 EUNORA 항목에 정상 게시합니다. 사용자 앱의 시작·복귀 시 새 버전을 확인해 자동 설치합니다.

이미 최신 main 기반인 프로젝트
replacement-files 폴더는 전체 교체 파일과 내용이 동일한 TXT 사본입니다.
MainActivity.kt / AppUpdater.kt / UpdateMessagingService.kt는 app/src/main/java/com/example/wheelprobe/ 아래,
AndroidManifest.xml은 app/src/main/ 아래에 적용합니다. TXT는 읽기·복사용 사본이며 KT와 중복 추가할 필요가 없습니다.
오래된 전체 프로젝트에 이 네 파일만 넣는 것보다 위 전체 main 적용 방법을 사용하세요.

기존 업데이트 기능
기존의 예약 확인과 FCM 신호 처리는 유지됩니다. 시작·복귀 확인 자체에는 Firebase 설정이 필요하지 않습니다.
FCM을 사용 중이면 EUNORA 본앱용 google-services.json과 기존 설정을 유지합니다.
OFFICIAL용 Firebase 앱 설정을 EUNORA에 복사하지 않습니다.

검증 범위와 남은 확인
검증 결과는 VALIDATION.txt에 있습니다. 이 ZIP은 소스이며 사용자 설치용으로 서명한 APK를 포함하지 않습니다.
실제 사용자 휴대폰의 루트 승인·동일 서명 교체와 운영 서버 배포 상태는 실제 기기에서 확인해야 합니다.
