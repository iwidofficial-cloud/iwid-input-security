# IWID Input Security 1.4.1 설치와 사용

지원 중인 Windows x64와 .NET Framework 4.8이 필요합니다. 파일 검사와 차단은 휴대폰 연결 없이도 쓸 수 있습니다. 휴대폰 승인에는 인터넷이나 IWID 계정이 필요하지 않습니다. 기존 백신은 계속 사용하세요.

| 기기 | 준비와 설치 |
| --- | --- |
| Windows | [MSI](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/IWID-Input-Security-Windows-1.4.1.msi)를 열고 **Install**과 **Finish**를 누릅니다. 시작 메뉴에서 IWID Input Security를 실행합니다. 현재 사용자 계정에 설치됩니다. 업데이트 전 이전 버전을 종료하세요. |
| 무설치 PC | [ZIP](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/IWID-Input-Security-Windows-1.4.1-portable.zip) 전체를 새 폴더에 풀고 `IWID-Input-Security.exe`를 실행합니다. DLL과 라이선스를 함께 두세요. |
| Android | [IWID Auth](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/IWID-Auth-1.4.1.apk)는 화면 잠금과 후면 카메라가 있는 Android 11 이상을 대상으로 합니다. 카메라 권한은 QR 스캔에 사용합니다. 인터넷·문자·연락처·접근성 서비스 권한을 요청하지 않습니다. |
| iPhone | iOS 16 이상용 [Xcode 프로젝트](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/IWID-Auth-iPhone-1.4.1-Xcode.zip)는 빌드용 소스입니다. Mac과 [Apple 기기 서명](https://developer.apple.com/documentation/xcode/distributing-apps-to-your-development-devices)이 필요합니다. 서명 환경이 없으면 기존 표준 TOTP 앱을 사용할 수 있습니다. |

Windows 설치본과 프로그램은 Authenticode 미서명입니다. Android 파일은 Google Play 등록본이 아니며 IWID 전용 인증서로 직접 서명했습니다. 설치가 차단되면 진행을 멈추세요. SmartScreen·Play Protect·조직 정책을 끄지 마세요. 기기에서 설치 출처를 허용한 경우 설치 후 해당 출처의 설치 권한을 다시 꺼 두세요.

[SHA256SUMS.txt](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/SHA256SUMS.txt)의 파일명과 SHA-256 값이 일치하는지 확인하세요. 해시는 파일 변경 여부를 확인하는 데 쓰입니다. 같은 배포처에 있는 해시만으로 게시자 신원을 검증할 수는 없습니다.

```powershell
Get-FileHash -Algorithm SHA256 .\IWID-Input-Security-Windows-1.4.1.msi
Get-FileHash -Algorithm SHA256 .\IWID-Auth-1.4.1.apk
```

Android 패키지는 `kr.iwid.keyguard.auth`입니다. [apksigner](https://developer.android.com/tools/apksigner)로 `apksigner verify --verbose --print-certs IWID-Auth-1.4.1.apk`를 실행할 수 있습니다. 서명 인증서 SHA-256은 `8829bd02f9f408e3ffc058685cc4ef5fd2d69a06554e86e95bcae0174e60e5a8`입니다.

## 업데이트

- **Windows 설치판**은 기존 앱을 완전히 종료한 뒤 같은 Windows 계정에서 새 MSI를 실행하세요. 1.4.0의 시작 메뉴 항목은 **IWID Input Security**로 바뀝니다. 무설치판은 새 폴더에 압축을 풀고 새 실행 파일을 여세요. 기존 실행 파일과 동시에 실행하지 마세요.
- **기존 연결과 실행 제한**은 이전 버전의 저장 위치와 암호화 방식을 유지합니다. 사용자 데이터 폴더의 이름은 직접 바꾸지 마세요. 표준 인증 앱에 이미 등록된 항목에는 예전 제품명이 남을 수 있습니다. PC의 연결 ID를 확인하세요.
- **IWID Auth**는 모바일 앱 이름과 식별자를 유지합니다. Android는 기존 설치를 삭제하지 않고 같은 서명의 APK로 업데이트하세요. iPhone은 Xcode 소스로 제공합니다.
- **개발자용 SDK**는 `iwid-input-security` 명령, `iwid_input_security` Python 모듈, `input-security.mjs` 파일을 사용합니다. 기존 `iwid-keyguard` 명령과 `iwid_keyguard`, `keyguard.mjs` 경로도 지원합니다. 브라우저 모듈을 직접 배포하는 경우 두 파일을 같은 폴더에 두세요. KG1·KG2 및 IWID3 규격은 유지됩니다.

## 처음 연결할 때

1. 기존 키보드가 의도한 장치인지 직접 확인합니다. 내 PC에서 IWID Input Security를 실행하고 실행 파일 검사가 끝날 때까지 기다립니다.
2. **IWID Auth 연결**을 누르고 휴대폰의 **연결 QR 스캔**으로 화면을 읽습니다. 두 기기의 연결 ID를 대조합니다. 다른 사람이 보낸 QR이나 원격 지원 중 표시된 QR은 사용하지 마세요. 등록 QR은 연결 비밀키를 포함합니다.
3. **새 PC 연결**이 맞으면 **기기 인증으로 승인**을 누릅니다. 지문 등 강한 생체 인증 또는 기기 잠금으로 확인합니다. 휴대폰의 8자리를 PC 화면의 숫자 버튼으로 누르고 **확인**을 선택합니다. 유효시간은 PC에서 QR을 만든 시점부터 2분입니다.
4. 확인 중에 **변경 알림 시험**을 누르면 경고가 유지됩니다. 장치 및 보호 상태를 점검한 후 대기로 돌아갑니다. 다음에는 **휴대폰으로 확인 시작**으로 새 QR을 읽으세요. 등록 QR을 다시 쓰지 않습니다.

표준 앱은 최초 연결 때만 QR이 나타납니다. 30초마다 바뀌는 6자리를 사용하세요. 새 번호가 나올 때까지 기다려야 할 수 있습니다. 이 방식은 요청 종류를 구분하지 못하므로 번호를 다른 사람에게 알려주지 마세요.

## 실행 파일 검사와 차단

- 매 검사 후 약 15초 뒤 로컬에서 실행 중인 앱을 다시 확인합니다. 접근할 수 있는 고정 NTFS 디스크의 최대 256 MiB EXE를 대상으로 합니다. 보호된 프로세스나 잠긴 파일은 건너뜁니다. 정상 앱도 입력 관찰, 현재 창 확인, 저장 또는 통신 기능을 함께 사용할 수 있습니다.
- **검토 목록**은 추가 확인이 필요한 경로를 보여 줍니다. **EXE 차단 · 해제**로 직접 파일을 선택할 수도 있습니다. 내 사용자 폴더 아래의 본인 소유 단일 파일만 변경할 수 있습니다. AppData, 이 프로그램의 실행 폴더와 그 아래, 시스템 파일과 다중 하드링크는 제외합니다. 네트워크 공유와 이동식 디스크에는 적용되지 않습니다.
- **실행 차단**은 파일의 명시적 실행 거부 규칙을 추가합니다. 다른 사용자를 포함해 이 파일의 새 실행을 막습니다. 파일 내용은 지우지 않습니다. 이미 실행 중이면 제한이 적용되더라도 현재 프로세스는 계속 동작할 수 있습니다. 같은 프로그램을 다른 경로로 복사하면 별개의 파일입니다.
- **차단 해제**에는 같은 Windows 계정, 같은 파일, 변경되지 않은 내용·권한과 로컬 기록이 필요합니다. 변경·이동·재설치 전 해제하세요. 정상 해제에 실패했다면 유지된 제한을 임의로 덮어쓰지 말고 관리자에게 원래 파일과 권한을 확인받으세요.
- 키보드 연결 변화, 잠금·절전, 5초를 넘는 감시 공백, 검토 대상 추가, 차단한 파일과 동일한 실행 파일 확인, 45초 이상 오래된 검사 결과는 확인 세션 중단 사유입니다. 다른 앱의 입력은 중단시키지 않습니다.

## 관리자용 정책

여러 경로의 동일한 프로그램에 정책이 필요하면 전체 소스 ZIP의 `windows/Export-IwidPolicy.ps1`을 검토하세요. 조직에서 허용하는 Windows PowerShell 5.1과 ConfigCI 모듈이 필요합니다. 권한 또는 실행 정책이 허용하지 않으면 진행을 멈추세요. 다음 명령은 검토가 끝난 시험 파일과 사용자가 별도로 확인한 SHA-256을 입력받습니다.

```powershell
$file = Read-Host 'Reviewed EXE path'
$hash = Read-Host 'Reviewed SHA-256'
.\windows\Export-IwidPolicy.ps1 -File $file -ExpectedSha256 $hash -OutputFolder .\review-policy
```

새 폴더에 Windows 기본 템플릿 사본과 감사용·적용용 XML 및 CIP를 생성합니다. 이 도구는 정책을 설치하지 않습니다. 생성물은 내부 검토용으로 관리하세요. 정책은 Windows가 계산한 실행 이미지 해시로 일치 여부를 판단합니다. 변경된 다른 이미지에는 별도 검토가 필요합니다. 기존 정책에 규칙을 자동 병합하지 않습니다. [Microsoft의 독립 차단 정책 지침](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/create-appcontrol-deny-policy)에 따라 별도의 시험 장치에서 감사 이벤트와 복구 절차부터 확인하세요. 실제 정책 강제 적용은 이 프로젝트의 자동 시험에 포함되지 않습니다.

## 문제가 생겼을 때

| 상황 | 할 일 |
| --- | --- |
| 확인 버튼이 비활성화됨 | 실행 파일 검사 결과, 차단 기록과 일치한 프로그램, 연결 파일의 상태를 확인하세요. 검사를 진행 중이면 잠시 기다리세요. |
| QR이 만료됨 | 두 기기의 자동 날짜·시간을 켜고 새 요청을 만드세요. 연결에 성공하기 전 휴대폰에만 등록이 남았다면 앱의 **이 휴대폰의 연결 지우기**로 초기화하고 다시 시작하세요. |
| 승인번호 오류 | 숫자의 앞자리 0까지 확인하세요. 등록된 연결은 5회 연속 실패하면 60초 동안 잠깁니다. 새 QR을 만들고 다시 시도하세요. 승인번호와 QR을 고객 지원이나 다른 사람에게 보내지 마세요. |
| 연결을 끊거나 기기를 교체함 | PC에서 먼저 **휴대폰 연결 해제**를 누르고 휴대폰에서 해제 요청을 확인하세요. PC에서 완료된 뒤 휴대폰의 연결도 지웁니다. 앱 삭제 전에 해제하세요. |
| 휴대폰 분실 또는 연결 파일 손상 | 이 도구의 확인은 로컬 세션에만 적용됩니다. 정상 해제가 불가능하면 프로그램을 종료하고 Windows 계정의 신뢰성을 확인한 후 `%LOCALAPPDATA%\IWID\KeyGuard`의 `pair.v3` 파일만 제거하여 새로 연결할 수 있습니다. 이전 키는 복구되지 않습니다. 해당 Windows 계정에 접근 가능한 사람도 이 작업을 할 수 있습니다. |
| 제거 | 필요한 파일 차단과 휴대폰 연결을 해제한 뒤 Windows 설정의 설치된 앱에서 IWID Input Security를 제거합니다. 무설치판은 실행을 종료한 다음 압축을 푼 폴더를 삭제합니다. 설치본과 무설치판이 공유하는 계정별 연결 정보는 프로그램 제거만으로 삭제되지 않습니다. |

## 구현 규격

전용 QR의 형식은 `IWID3.목적.ID.난수.만료시간.필드`입니다. ASCII 대문자 16진수로 인코딩한 연결 ID 8바이트와 매 요청마다 새로 만든 난수 16바이트를 사용합니다. 만료시간은 10자리 Unix 초입니다. 마지막 점 전까지의 ASCII를 본문으로 씁니다. P는 최초 등록, C는 확인 시작, U는 연결 해제입니다.

- 최초 등록 필드는 무작위 32바이트 공유키입니다. 이 QR을 복제하면 같은 승인번호를 계산할 수 있습니다. 최초 등록은 양쪽 기기와 주변 환경을 신뢰할 수 있는 장소에서만 진행하세요.
- HMAC-SHA-256을 사용해 공유키에서 `IWID3/request`와 `IWID3/response` 도메인별 키를 만듭니다. C와 U는 요청 키로 본문에 계산한 32바이트 MAC을 마지막 필드로 사용합니다. 앱이 연결 ID와 MAC을 먼저 확인합니다.
- 응답 키로 본문에 계산한 MAC을 동적 절단해 8자리 십진수로 표시합니다. 기기 인증은 Android Keystore의 응답 키 연산마다 요구합니다. 성공한 요청은 PC에서 즉시 소모합니다. 같은 요청을 휴대폰에 다시 보여 주면 만료 전 같은 번호가 나올 수 있습니다.
- 표준 경로는 [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html)의 HMAC-SHA-1, 무작위 20바이트 키와 [otpauth URI](https://github.com/google/google-authenticator/wiki/Key-Uri-Format)를 사용합니다. 현재 시점 앞뒤 한 구간을 허용하고 이전에 수락한 구간과 같거나 더 오래된 번호를 거부합니다.
- 요청 확인은 로컬 상태를 사용합니다. 은행 로그인이나 결제 권한은 부여하지 않습니다. [KG2](KG2.md)는 별도의 SDK입니다. [보안 경계](SECURITY.md)와 [검증 기록](VALIDATION.md)을 확인하세요.
