# IWID KeyGuard와 IWID Auth 사용 가이드

이 공개 시험판은 내 PC 한 대와 휴대폰 한 대를 연결합니다. 연결 후에는 사용자가 승인한 5분 동안 키보드의 추가와 제거를 확인합니다. 인터넷이나 IWID 계정은 필요하지 않습니다. Windows 보안 업데이트와 Defender가 자체 정책에 따라 수행하는 통신은 별개입니다.

## 설치하기

| 기기 | 준비와 설치 |
| --- | --- |
| Windows | 지원 중인 x64 Windows, .NET Framework 4.8, 활성 Microsoft Defender가 필요합니다. [설치 파일](https://github.com/iwidofficial-cloud/iwid-keyguard/releases/download/v0.3.0/IWID-KeyGuard-Windows-0.3.0.msi)을 열고 **Install**과 **Finish**를 누릅니다. 시작 메뉴의 IWID KeyGuard로 실행합니다. 설치 시 관리자 권한을 요구하지 않도록 구성했습니다. |
| 무설치 PC | [ZIP](https://github.com/iwidofficial-cloud/iwid-keyguard/releases/download/v0.3.0/IWID-KeyGuard-Windows-0.3.0-portable.zip)의 전체 내용을 새 폴더에 풀고 `IWID-KeyGuard.exe`를 실행하세요. DLL과 라이선스 파일을 함께 두세요. 기존 0.2 실행 파일은 종료하세요. |
| Android | [IWID Auth APK](https://github.com/iwidofficial-cloud/iwid-keyguard/releases/download/v0.3.0/IWID-Auth-0.3.0.apk)는 화면 잠금과 후면 카메라가 있는 Android 11 이상을 대상으로 합니다. Android의 패키지 설치 화면에서 앱 이름을 확인하세요. 앱 실행 후 카메라 권한은 스캔할 때만 필요합니다. 인터넷, 주소록, 문자, 접근성 서비스 권한을 요청하지 않습니다. |
| iPhone | 표준 TOTP 인증 앱에서 PC의 **표준 인증 앱 연결** QR을 읽습니다. 이번 릴리스에는 iOS용 자체 앱이 없습니다. 다른 서비스의 QR이나 인증번호를 입력하지 마세요. |

Windows 설치본과 프로그램은 Authenticode 미서명입니다. Android 파일은 Google Play 등록본이 아니며 IWID 전용 인증서로 직접 서명했습니다. 설치가 차단되면 진행을 멈추세요. SmartScreen·Play Protect·조직 정책을 끄지 마세요. 기기에서 설치 출처를 허용한 경우 설치 후 해당 출처의 설치 권한을 다시 꺼 두세요.

[SHA256SUMS.txt](https://github.com/iwidofficial-cloud/iwid-keyguard/releases/download/v0.3.0/SHA256SUMS.txt)의 파일명과 SHA-256 값이 일치하는지 확인하세요. 해시는 파일 변경 여부를 확인하는 데 쓰입니다. 같은 배포처에 있는 해시만으로 게시자 신원을 검증할 수는 없습니다.

```powershell
Get-FileHash -Algorithm SHA256 .\IWID-KeyGuard-Windows-0.3.0.msi
Get-FileHash -Algorithm SHA256 .\IWID-Auth-0.3.0.apk
```

Android 패키지는 `kr.iwid.keyguard.auth`입니다. [apksigner](https://developer.android.com/tools/apksigner)로 `apksigner verify --verbose --print-certs IWID-Auth-0.3.0.apk`를 실행할 수 있습니다. 서명 인증서 SHA-256은 `8829bd02f9f408e3ffc058685cc4ef5fd2d69a06554e86e95bcae0174e60e5a8`입니다.

## 처음 연결할 때

1. 기존 키보드가 의도한 장치인지 직접 확인합니다. 내 PC에서 KeyGuard를 실행하고 Defender 상태가 확인될 때까지 기다립니다.
2. **IWID Auth 연결**을 누르고 휴대폰의 **연결 QR 스캔**으로 화면을 읽습니다. 두 기기의 연결 ID를 대조합니다. 다른 사람이 보낸 QR이나 원격 지원 중 표시된 QR은 사용하지 마세요. 등록 QR은 연결 비밀키를 포함합니다.
3. **새 PC 연결**이 맞으면 **기기 인증으로 승인**을 누릅니다. 지문 등 강한 생체 인증 또는 기기 잠금으로 확인합니다. 휴대폰의 8자리를 PC 화면의 숫자 버튼으로 누르고 **확인**을 선택합니다. 유효시간은 PC에서 QR을 만든 시점부터 2분입니다.
4. 확인 중에 **변경 알림 시험**을 누르면 경고가 유지됩니다. 장치 및 보호 상태를 점검한 후 대기로 돌아갑니다. 다음에는 **휴대폰으로 확인 시작**으로 새 QR을 읽으세요. 등록 QR을 다시 쓰지 않습니다.

표준 앱은 최초 연결 때만 QR이 나타납니다. 30초마다 바뀌는 6자리를 사용하세요. 새 번호가 나올 때까지 기다려야 할 수 있습니다. 이 방식은 요청 종류를 구분하지 못하므로 번호를 다른 사람에게 알려주지 마세요.

## 확인 중과 검사

- Windows의 실제 위협 탐지와 차단은 [Microsoft Defender 실시간 보호](https://learn.microsoft.com/en-us/defender-endpoint/configure-real-time-protection-microsoft-defender-antivirus)가 담당합니다. 앱이 시작되기 전부터 연결된 키보드나 이미 감염된 PC의 안전성을 판정하지 않습니다.
- 연결·해제 신호, 잠금 및 세션 전환, 절전, 5초를 넘는 감시 공백, 보호 상태 상실 시 진행 중인 확인이 중단됩니다. 사용 중인 앱에 대한 입력 자체는 계속 가능합니다. 알림이 뜨면 입력을 멈추고 Windows 보안에서 원인을 먼저 확인하세요.
- **빠른 검사**와 **전체 검사**는 사용자가 확인한 후 [Defender 검사 도구](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)를 호출합니다. Windows 관리자 동의 창이 나타날 수 있습니다. 컴퓨터의 정책에 따라 파일이 격리될 수 있습니다. 최종 결과는 Windows 보안의 보호 기록에서 확인하세요. 앱을 닫아도 검사가 계속될 수 있습니다.
- KeyGuard는 다른 프로그램을 종료하거나 키를 가로채지 않습니다. 키로거 전용 커널 드라이버, 자동 백그라운드 서비스, 다른 앱의 로그인 잠금 기능은 없습니다. 5분 확인이 종료된 뒤에는 Windows의 기존 보호 설정이 유지됩니다.

## 문제가 생겼을 때

| 상황 | 할 일 |
| --- | --- |
| 확인 버튼이 비활성화됨 | **Windows 보안 열기**에서 실시간 보호, 보안 업데이트, 활성 위협을 확인하세요. 관리자 정책이나 다른 백신 때문에 Defender가 수동 모드이거나 조회할 수 없으면 확인을 시작할 수 없습니다. 기존 보안을 임의로 끄지 마세요. |
| QR이 만료됨 | 두 기기의 자동 날짜·시간을 켜고 새 요청을 만드세요. 연결에 성공하기 전 휴대폰에만 등록이 남았다면 앱의 **이 휴대폰의 연결 지우기**로 초기화하고 다시 시작하세요. |
| 승인번호 오류 | 숫자의 앞자리 0까지 확인하세요. 등록된 연결은 5회 연속 실패하면 60초 동안 잠깁니다. 새 QR을 만들고 다시 시도하세요. 승인번호와 QR을 고객 지원이나 다른 사람에게 보내지 마세요. |
| 연결을 끊거나 기기를 교체함 | PC에서 먼저 **휴대폰 연결 해제**를 누르고 휴대폰에서 해제 요청을 확인하세요. PC에서 완료된 뒤 휴대폰의 연결도 지웁니다. 앱 삭제 전에 해제하세요. |
| 휴대폰 분실 또는 연결 파일 손상 | 이 도구의 확인은 로컬 세션에만 적용됩니다. 정상 해제가 불가능하면 KeyGuard를 종료하고 Windows 계정의 신뢰성을 확인한 후 `%LOCALAPPDATA%\IWID\KeyGuard`의 `pair.v3` 파일만 제거하여 새로 연결할 수 있습니다. 이전 키는 복구되지 않습니다. 해당 Windows 계정에 접근 가능한 사람도 이 작업을 할 수 있습니다. |
| 제거 | 연결을 해제한 뒤 Windows 설정의 설치된 앱에서 IWID KeyGuard를 제거합니다. 무설치판은 실행을 종료한 다음 압축을 푼 폴더를 삭제합니다. 설치본과 무설치판이 공유하는 계정별 연결 정보는 프로그램 제거만으로 삭제되지 않습니다. |

## 구현 규격

전용 QR의 형식은 `IWID3.목적.ID.난수.만료시간.필드`입니다. ASCII 대문자 16진수로 인코딩한 연결 ID 8바이트와 매 요청마다 새로 만든 난수 16바이트를 사용합니다. 만료시간은 10자리 Unix 초입니다. 마지막 점 전까지의 ASCII를 본문으로 씁니다. P는 최초 등록, C는 확인 시작, U는 연결 해제입니다.

- 최초 등록 필드는 무작위 32바이트 공유키입니다. 이 QR을 복제하면 같은 승인번호를 계산할 수 있습니다. 최초 등록은 양쪽 기기와 주변 환경을 신뢰할 수 있는 장소에서만 진행하세요.
- HMAC-SHA-256을 사용해 공유키에서 `IWID3/request`와 `IWID3/response` 도메인별 키를 만듭니다. C와 U는 요청 키로 본문에 계산한 32바이트 MAC을 마지막 필드로 사용합니다. 앱이 연결 ID와 MAC을 먼저 확인합니다.
- 응답 키로 본문에 계산한 MAC을 동적 절단해 8자리 십진수로 표시합니다. 기기 인증은 Android Keystore의 응답 키 연산마다 요구합니다. 성공한 요청은 PC에서 즉시 소모합니다. 같은 요청을 휴대폰에 다시 보여 주면 만료 전 같은 번호가 나올 수 있습니다.
- 표준 경로는 [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html)의 HMAC-SHA-1, 무작위 20바이트 키와 [otpauth URI](https://github.com/google/google-authenticator/wiki/Key-Uri-Format)를 사용합니다. 현재 시점 앞뒤 한 구간을 허용하고 이전에 수락한 구간과 같거나 더 오래된 번호를 거부합니다.
- 요청 확인은 로컬 상태를 사용합니다. 은행 로그인이나 결제 권한은 부여하지 않습니다. [KG2](KG2.md)는 별도의 SDK입니다. [보안 경계](SECURITY.md)와 [검증 기록](VALIDATION.md)을 확인하세요.
