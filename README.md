# IWID Input Security

아이위드 입력보안 · Windows용 실행 파일 검토 및 키보드 연결 알림

**Windows에서 실행 중인 프로그램을 검토하고, 확인한 파일의 새 실행을 제한하세요. 휴대폰으로 키보드 연결 확인을 시작할 수 있습니다.**

[1.4.1 릴리스](https://github.com/iwidofficial-cloud/iwid-input-security/releases/tag/v1.4.1) · [처음 설치하기](MOBILE.md) · [검증 결과](VALIDATION.md) · [보안 범위](SECURITY.md) · [변경 기록](CHANGELOG.md)

| 원하는 작업 | 다운로드와 안내 |
| --- | --- |
| 내 PC에 설치 | [Windows x64 설치 파일 · MSI](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/IWID-Input-Security-Windows-1.4.1.msi) |
| 압축을 풀어 실행 | [Windows 무설치 ZIP](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/IWID-Input-Security-Windows-1.4.1-portable.zip) |
| Android에 설치 | [IWID Auth · Android 11 이상 · APK](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/IWID-Auth-1.4.1.apk) |
| iPhone 앱 개발 및 빌드 | [iOS 16 이상 · Xcode 프로젝트 ZIP](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/IWID-Auth-iPhone-1.4.1-Xcode.zip) · 기기 설치에는 Apple 서명이 필요합니다. |
| 직접 확인하거나 개발 | [해시](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/SHA256SUMS.txt) · [전체 소스](https://github.com/iwidofficial-cloud/iwid-input-security/releases/download/v1.4.1/iwid-input-security-1.4.1.zip) · [기여하기](CONTRIBUTING.md) |

## 기존 사용자의 업데이트

1.4.1부터 제품명이 **IWID Input Security**로 바뀌었습니다. 기존 프로그램을 종료하고 새 MSI를 실행하세요. Windows 연결 정보와 실행 제한 기록은 같은 위치에서 읽습니다. 모바일 앱은 **IWID Auth**로 유지됩니다. [업데이트 안내](MOBILE.md#업데이트)

## Windows에서 바로 사용하기

1. MSI를 열고 **Install**과 **Finish**를 누릅니다. 시작 메뉴에서 **IWID Input Security**를 엽니다. 휴대폰 연결 없이도 실행 파일을 검토하고 제한할 수 있습니다.
2. **검토 목록**에서 여러 위험 신호가 함께 관찰된 프로그램을 확인합니다. **다시 검사**는 캐시를 건너뜁니다. 파일의 용도와 출처를 확인하세요. 정상적인 단축키 도구와 접근성 앱도 표시될 수 있습니다.
3. **EXE 차단 · 해제**에서 본인이 소유한 파일을 고릅니다. 경로와 해시를 확인하고 위험한 파일이라고 판단한 경우에만 **실행 차단**을 누릅니다. 파일을 옮기거나 수정하거나 프로그램을 제거하기 전에 같은 메뉴에서 해제할 수 있습니다.

**어디까지 보호하나요?**
IWID의 로컬 검사는 Defender 설치 여부와 관계없이 동작합니다. 파일별 차단은 Windows의 NTFS 권한으로 모든 계정에 해당 파일의 새 실행을 제한합니다. 실행 중인 프로세스를 종료하거나 다른 파일까지 자동으로 막지 않습니다. 관리자는 [별도 App Control 정책](MOBILE.md#관리자용-정책)을 만들어 동일한 이미지의 실행 규칙을 배포할 수 있습니다. 앱이 기존 보안 설정을 끄거나 PC 전체 정책을 자동 적용하지 않습니다.

모든 키로거를 식별하거나 다른 앱의 입력을 보호한다고 보장할 수 없습니다. 파일 검사 결과와 승인번호는 안전 인증이 아닙니다. Windows 프로그램과 MSI에는 Authenticode 서명이 없습니다. 보안 정책이 설치를 차단하면 진행을 멈추세요.

## 휴대폰으로 확인 시작

1. 후면 카메라와 화면 잠금이 설정된 휴대폰에 IWID Auth를 준비합니다. Android는 직접 배포용 APK입니다. iPhone은 현재 Xcode 소스와 시뮬레이터 검증을 제공합니다. App Store, TestFlight와 서명된 IPA 배포는 준비되지 않았습니다. iPhone에서 바로 사용하려면 **표준 인증 앱 연결**과 호환 TOTP 앱을 사용하세요.
2. PC에서 **IWID Auth 연결**을 누르고 휴대폰으로 등록 QR을 스캔합니다. 등록 QR에는 비밀키가 포함됩니다. 촬영하거나 공유하지 마세요.
3. 두 화면의 연결 ID와 요청 종류를 대조합니다. 기기 인증 후 나타나는 8자리를 PC의 숫자 버튼으로 입력합니다. 표준 앱은 6자리를 사용하며 요청 종류를 구분하지 못합니다.
4. 5분 동안 키보드 연결과 해제, 검사 중단, 새 검토 항목을 확인합니다. **변경 알림 시험**을 누르면 경고를 확인할 수 있습니다. 경고가 뜨면 입력을 멈추고 원인을 확인하세요.

실물 휴대폰에서의 카메라 판독과 생체 인증은 아직 검증하지 못했습니다. [현재 시험 범위](VALIDATION.md)를 확인하세요.

## 개발자용 거래 승인 예제

[빠른 시작](#빠른-시작) · [직접 입력 시험](#직접-입력-시험) · [KG2 연동 규격](KG2.md) · [보안 범위](SECURITY.md)

Python 검증기와 Web Crypto 입력 모듈을 사용합니다. PC에서 거래를 시작하면 등록 기기에 따로 보관한 수취인과 사용자가 입력한 금액을 대조합니다. 확인이 끝나면 민감한 필드를 암호화하고 거래 요청과 함께 서명합니다. 서버는 등록 상태와 원래 거래를 다시 확인하고 승인 기록을 한 번만 확정합니다.

이 예제는 Windows 확인 세션과 분리되어 있습니다. 모의 데이터만 사용하세요. 실제 계좌, 비밀번호, 은행 인증번호를 입력하지 마세요. 금융망과 연결되지 않으며 한 브라우저의 두 화면에는 물리적으로 분리된 기기의 보호 경계가 없습니다.

## 빠른 시작

기존 저장소를 복제한 개발자는 `git remote set-url origin https://github.com/iwidofficial-cloud/iwid-input-security.git`로 원격 주소를 갱신할 수 있습니다. 새 패키지 이름은 `iwid-input-security`입니다. 이전 배포판과 일부 Python 모듈을 공유하므로 새 가상 환경에서 설치하세요. 기존 명령어와 모듈 경로는 [호환 안내](MOBILE.md#업데이트)를 참고하세요.

Python 3.12와 Git으로 시작합니다. 아래 명령은 Windows PowerShell 기준입니다.

```powershell
git clone https://github.com/iwidofficial-cloud/iwid-input-security.git
cd iwid-input-security
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install --no-deps .
.\.venv\Scripts\iwid-input-security.exe demo
```

macOS 또는 Linux에서는 저장소를 받은 뒤 아래 명령을 사용하세요.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install --no-deps .
iwid-input-security demo
```

첫 요청은 승인되고 재전송은 거절되면 `Accepted 1 synthetic operations. Duplicate refused. No payment.`가 출력됩니다. 참조 환경의 런타임 의존성은 `requirements.txt`에 버전과 배포 파일 해시를 고정했습니다. 소스 빌드에는 별도의 빌드 도구가 필요합니다.

두 키를 요구하는 모의 승인은 Windows에서 `.\.venv\Scripts\iwid-input-security.exe demo --dual`, 활성화한 가상 환경에서는 `iwid-input-security demo --dual`로 실행합니다.

## 직접 입력 시험

추가로 Node.js 24와 npm, Web Crypto X25519를 지원하는 브라우저가 필요합니다. Windows에서는 저장소 안에서 다음을 실행합니다.

```powershell
npm.cmd ci --ignore-scripts
npm.cmd run build
.\.venv\Scripts\python.exe demo.py
```

macOS와 Linux에서는 활성화된 가상 환경에서 `npm ci --ignore-scripts`, `npm run build`, `python demo.py` 순서로 실행합니다. 터미널에 출력된 `http://127.0.0.1:…/` 주소를 여세요. 실험 서버는 기본 10분 뒤에 종료됩니다. Ctrl+C로도 끝낼 수 있습니다.

1. **보호 입력 직접 시험**을 고르고 휴대폰 영역에서 `2 → 5 → 0 → 000`을 누릅니다. 견본 청구 금액은 250,000원입니다.
2. **요청과 대조**를 누르고 수취인, 전체 계좌, 출금 계좌, 금액과 수수료를 확인합니다.
3. **250,000원 확인 후 시험 입력**을 누릅니다. 표시된 시험 글자 네 개를 눌러 **암호화하고 서명**을 선택합니다.
4. 새 요청에서 다른 글자를 입력해 거절되는지 확인합니다. 이 문구는 화면에 공개된 테스트 값이며 본인 인증 수단으로 쓸 수 없습니다.

| 다른 시나리오 | 기대 결과 |
| --- | --- |
| 두 기기 교차 승인 | 첫 기기에서 250,000원을 확인한 뒤 두 번째 모의 기기에 같은 금액을 독립적으로 입력합니다. 한쪽이 취소하면 두 서명 모두 전송하지 않습니다. |
| 응답 유실 후 승인 결과 복구 | 서버에 확정한 직후 응답이 끊어집니다. 기존 결과만 다시 조회합니다. |
| 정상 거래 | 기기 서명과 암호화된 고정 시험값을 확인하고 한 건 승인 |
| 같은 끝자리의 다른 계좌 | 전체 계좌가 달라 서명 전 중단 |
| 금액이 열 배로 변경됨 | 원래 금액 250,000원을 입력하면 서명 전 중단 |
| 서명 직후 기기 등록 해제 | 서버에서 거절 |
| 같은 승인 두 번 제출 | 첫 번째만 승인 |

KG2는 거래 요청을 기기별로 암호화합니다. 직접 입력 시험에서는 사용자가 누른 시험 글자 네 개를 추가로 암호화하고, 다른 시나리오에서는 고정된 모의 표식을 사용합니다. 데모의 견본 청구서와 시험 글자는 공개된 예시입니다. 두 기기 시나리오는 한 브라우저에서 **서로 다른 두 키**를 사용합니다. 실제 서비스에는 독립된 기기와 신뢰 경로, TLS가 필요합니다.

## 무엇을 가져다 쓸 수 있나요?

| 구성 | 역할 |
| --- | --- |
| [iwid_private.py](iwid_private.py) | KG2 기기 등록과 해제, 기준 금액, 가명 인덱스, 일회 승인과 결과 조회 |
| [iwid_sealed.py](iwid_sealed.py) | KG2 고정 길이 요청, 역할별 기기 서명 |
| [iwid_input_security.py](iwid_input_security.py) | [KG1 호환 API](PROTOCOL.md)와 공통 SQLite 처리 |
| [iwid_protocol.py](iwid_protocol.py) | 서명 검증, HPKE 암호화, Python 기기 예제와 입력 형식 |
| [input-security.mjs](input-security.mjs) | Web Crypto 키 생성, 거래 대조, 동의 뒤 입력 요청 및 암호화 |
| [demo.py](demo.py)와 [phone.mjs](phone.mjs) | 독립된 두 로컬 출처에서 실행하는 모의 앱 |
| [iwid_watch.py](iwid_watch.py) | 선택형 Windows 키보드 연결·해제 알림 |

Windows 콘솔 알림은  `.\.venv\Scripts\iwid-keyboards.exe --check`로 등록과 해제를 확인한 뒤 `.\.venv\Scripts\iwid-keyboards.exe --seconds 60`을 실행하세요. 어떤 키를 눌렀는지, 장치 일련번호가 무엇인지 읽지 않습니다. 장치 신뢰성을 판정하거나 연결을 차단하는 기능은 없습니다.

서버 연동을 시작할 때 [기기 등록과 신뢰 설정](KG2.md), [운영 전 확인 사항](SECURITY.md)을 먼저 읽어 주세요. 실행 가능한 통합 예제는 [Python](iwid_cli.py)과 [브라우저](phone.mjs)에서 확인할 수 있습니다. 새 구현은 [기여 지침](CONTRIBUTING.md)의 테스트로 호환성을 확인할 수 있습니다.

## English quick start

IWID Input Security 1.4.1 reviews accessible Windows executables and can deny execution of a confirmed local file using NTFS permissions. The local scanner does not depend on Defender. It cannot guarantee keylogger detection or protect an already compromised OS. The Android APK and iPhone Xcode project implement offline approval. iOS device signing and physical phone tests remain outstanding. The separate KG2 SDK uses synthetic data for transaction approval.

With Python 3.12 in a fresh virtual environment, run `python -m pip install -r requirements.txt`, `python -m pip install --no-deps .` and `iwid-input-security demo`. For the browser demo, run `npm ci --ignore-scripts`, `npm run build` and `python demo.py`. Open the printed loopback URL and enter `250000` in the simulated phone. See the [wire format](KG2.md#wire-format) and [security boundaries](SECURITY.md).

Copyright © 2026 IWID. [MIT License](LICENSE).
