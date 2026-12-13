# IWID KeyGuard

**Windows의 키보드 연결 변화를 확인하고, 내 휴대폰으로 5분 확인을 시작하세요.**

[0.3.0 공개 시험판](https://github.com/iwidofficial-cloud/iwid-keyguard/releases/tag/v0.3.0) · [설치와 문제 해결](MOBILE.md) · [검증 기록](VALIDATION.md) · [변경 기록](CHANGELOG.md) · [자동 검증](https://github.com/iwidofficial-cloud/iwid-keyguard/actions/workflows/verify.yml)

| 원하는 작업 | 다운로드와 안내 |
| --- | --- |
| 내 PC에 설치 | [Windows x64 설치 파일 · MSI](https://github.com/iwidofficial-cloud/iwid-keyguard/releases/download/v0.3.0/IWID-KeyGuard-Windows-0.3.0.msi) |
| 내 휴대폰에 설치 | [IWID Auth · Android 11 이상 · APK](https://github.com/iwidofficial-cloud/iwid-keyguard/releases/download/v0.3.0/IWID-Auth-0.3.0.apk) |
| 압축을 풀어 실행 | [Windows 무설치 ZIP](https://github.com/iwidofficial-cloud/iwid-keyguard/releases/download/v0.3.0/IWID-KeyGuard-Windows-0.3.0-portable.zip) |
| 직접 확인하거나 개발 | [파일 해시](https://github.com/iwidofficial-cloud/iwid-keyguard/releases/download/v0.3.0/SHA256SUMS.txt) · [전체 소스 ZIP](https://github.com/iwidofficial-cloud/iwid-keyguard/releases/download/v0.3.0/iwid-keyguard-0.3.0.zip) · [기여하기](CONTRIBUTING.md) |

**보호 범위**
PC 전체에서 알려진 악성 프로그램을 탐지하고 차단하는 주체는 Microsoft Defender입니다. KeyGuard는 이 보호 상태와 키보드 연결 변화를 확인하며 빠른 검사와 전체 검사를 시작할 수 있습니다. 다른 앱의 키 입력을 가로채지 않습니다. 미탐지 악성 코드, 감염된 OS, 하드웨어 키로거까지 차단할 수는 없습니다. 확인 중인 5분은 안전 보증 시간이 아닙니다.

## PC와 휴대폰 연결

1. 지원 중인 Windows x64에서 MSI를 열고 **Install**과 **Finish**를 차례로 누릅니다. 시작 메뉴에서 **IWID KeyGuard**를 엽니다. Defender 실시간 보호와 동작 감시가 필요합니다.
2. 화면 잠금이 설정된 Android에 **IWID Auth**를 설치합니다. Windows에서 **IWID Auth 연결**을 누르고, 휴대폰에서 **연결 QR 스캔**을 선택합니다. 등록 QR에는 비밀키가 들어 있습니다. 공유하거나 캡처하지 마세요.
3. 두 화면의 연결 ID와 요청을 대조하고 휴대폰에서 기기 잠금이나 생체 인증으로 승인합니다. **8자리**가 보이면 PC의 KeyGuard 숫자 버튼으로 입력합니다. 이후 확인을 시작할 때마다 새 요청 QR을 스캔합니다.
4. iPhone은 **표준 인증 앱 연결**에서 시간 기반 일회용 번호를 지원하는 앱을 이용합니다. 이 경로는 **6자리** 번호만 사용하며 요청별 승인과 IWID Auth 전용 앱은 Android에 제공됩니다.
5. **변경 알림 시험**을 눌러 경고가 유지되는지 확인합니다. 모르는 장치가 나타나거나 보호가 중단되면 입력을 멈추고 Windows 보안과 연결된 장치를 확인하세요.

Windows 배포본에는 Authenticode 서명이 없습니다. Android APK는 IWID 전용 키로 서명한 직접 배포판입니다. 설치 전 [서명과 해시 확인 방법](MOBILE.md)을 확인하세요. 운영체제가 설치를 막으면 보안 정책을 해제하지 마세요. 실물 휴대폰 조합과 실제 위협 차단률은 검증하지 않았습니다.

## 개발자용 거래 승인 예제

[빠른 시작](#빠른-시작) · [직접 입력 시험](#직접-입력-시험) · [KG2 연동 규격](KG2.md) · [보안 범위](SECURITY.md)

Python 검증기와 Web Crypto 입력 모듈을 사용합니다. PC에서 거래를 시작하면 등록 기기에 따로 보관한 수취인과 사용자가 입력한 금액을 대조합니다. 확인이 끝나면 민감한 필드를 암호화하고 거래 요청과 함께 서명합니다. 서버는 등록 상태와 원래 거래를 다시 확인하고 승인 기록을 한 번만 확정합니다.

이 예제는 Windows 확인 세션과 분리되어 있습니다. 모의 데이터만 사용하세요. 실제 계좌, 비밀번호, 은행 인증번호를 입력하지 마세요. 금융망과 연결되지 않으며 한 브라우저의 두 화면에는 물리적으로 분리된 기기의 보호 경계가 없습니다.

## 빠른 시작

Python 3.12와 Git으로 시작합니다. 아래 명령은 Windows PowerShell 기준입니다.

```powershell
git clone https://github.com/iwidofficial-cloud/iwid-keyguard.git
cd iwid-keyguard
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip install --no-deps .
.\.venv\Scripts\iwid-keyguard.exe demo
```

macOS 또는 Linux에서는 저장소를 받은 뒤 아래 명령을 사용하세요.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install --no-deps .
iwid-keyguard demo
```

첫 요청은 승인되고 재전송은 거절되면 `Accepted 1 synthetic operations. Duplicate refused. No payment.`가 출력됩니다. 참조 환경의 런타임 의존성은 `requirements.txt`에 버전과 배포 파일 해시를 고정했습니다. 소스 빌드에는 별도의 빌드 도구가 필요합니다.

두 키를 요구하는 모의 승인은 Windows에서 `.\.venv\Scripts\iwid-keyguard.exe demo --dual`, 활성화한 가상 환경에서는 `iwid-keyguard demo --dual`로 실행합니다.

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
| [iwid_keyguard.py](iwid_keyguard.py) | [KG1 호환 API](PROTOCOL.md)와 공통 SQLite 처리 |
| [iwid_protocol.py](iwid_protocol.py) | 서명 검증, HPKE 암호화, Python 기기 예제와 입력 형식 |
| [keyguard.mjs](keyguard.mjs) | Web Crypto 키 생성, 거래 대조, 동의 뒤 입력 요청 및 암호화 |
| [demo.py](demo.py)와 [phone.mjs](phone.mjs) | 독립된 두 로컬 출처에서 실행하는 모의 앱 |
| [iwid_watch.py](iwid_watch.py) | 선택형 Windows 키보드 연결·해제 알림 |

Windows 콘솔 알림은  `.\.venv\Scripts\iwid-keyboards.exe --check`로 등록과 해제를 확인한 뒤 `.\.venv\Scripts\iwid-keyboards.exe --seconds 60`을 실행하세요. 어떤 키를 눌렀는지, 장치 일련번호가 무엇인지 읽지 않습니다. 장치 신뢰성을 판정하거나 연결을 차단하는 기능은 없습니다.

서버 연동을 시작할 때 [기기 등록과 신뢰 설정](KG2.md), [운영 전 확인 사항](SECURITY.md)을 먼저 읽어 주세요. 실행 가능한 통합 예제는 [Python](iwid_cli.py)과 [브라우저](phone.mjs)에서 확인할 수 있습니다. 새 구현은 [기여 지침](CONTRIBUTING.md)의 테스트로 호환성을 확인할 수 있습니다.

## English quick start

IWID KeyGuard is a developer preview for sealed requests, encrypted input and single-use approvals. KG2 can require two distinct registered key pairs based on amount plus fee. The unsigned Windows installer adds a Defender status check, user-initiated scans and phone-confirmed keyboard connection monitoring. System-wide malware protection depends on Defender detection. The Android app uses offline QR requests. Standard TOTP is an optional fallback without request binding. See [setup and limitations](MOBILE.md). The separate SDK pairs a Python verifier with a Web Crypto client. Use synthetic data only. The local demo simulates two roles on one machine. Enrollment, trusted device isolation, login and payment execution belong to the integrating application.

With Python 3.12 in a fresh virtual environment, run `python -m pip install -r requirements.txt`, `python -m pip install --no-deps .` and `iwid-keyguard demo`. For the browser demo, run `npm ci --ignore-scripts`, `npm run build` and `python demo.py`. Open the printed loopback URL and enter `250000` in the simulated phone. See the [wire format](KG2.md#wire-format) and [security boundaries](SECURITY.md).

Copyright © 2026 IWID. [MIT License](LICENSE).
