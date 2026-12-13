# IWID KeyGuard

**키보드에 남길 민감한 입력을 줄이고, 사용자가 확인한 한 건에만 승인을 연결합니다.**

[빠른 시작](#빠른-시작) · [직접 입력 시험](#직접-입력-시험) · [연동 규격](PROTOCOL.md) · [검증 기록](VALIDATION.md) · [보안 범위](SECURITY.md) · [기여하기](CONTRIBUTING.md)

IWID가 공개하는 Python 검증기와 Web Crypto 입력 모듈입니다. PC에서 거래를 시작하면 등록 기기가 별도로 알고 있는 수취인과 사용자가 직접 입력한 금액을 대조합니다. 확인을 마친 뒤에만 민감한 필드에 쓸 바이트를 받고, 암호화한 결과와 거래 요청을 함께 서명합니다. 서버는 등록 상태와 원래 거래를 다시 확인하고 승인 기록을 한 번만 확정합니다.

> **0.1.0 개발자 프리뷰 · MIT**
>
> 모의 데이터 전용 예제입니다. 실제 비밀번호, 인증번호, 계좌 정보는 넣지 마세요. 금융망 연결, 운영용 기기 등록, OS 전체의 키로거 차단은 포함하지 않습니다. 두 화면을 한 브라우저에 띄우는 데모는 독립된 기기 두 대의 보안 경계를 제공하지 않습니다.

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

## 직접 입력 시험

추가로 Node.js 24와 npm이 필요합니다. Windows에서는 저장소 안에서 다음을 실행합니다.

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
| 정상 거래 | 기기 서명과 암호화된 고정 시험값을 확인하고 한 건 승인 |
| 같은 끝자리의 다른 계좌 | 전체 계좌가 달라 서명 전 중단 |
| 금액이 열 배로 변경됨 | 원래 금액 250,000원을 입력하면 서명 전 중단 |
| 서명 직후 기기 등록 해제 | 서버에서 거절 |
| 같은 승인 두 번 제출 | 첫 번째만 승인 |

보호 입력 시나리오에서 암호화하는 대상은 입력한 네 글자입니다. 다른 시나리오에서는 고정된 모의 표식을 사용합니다. 금액과 전체 계좌는 검토할 수 있도록 서명된 요청 안에 들어가며, 별도 암호화 대상에서 제외됩니다. 실제 연동에는 TLS가 필요합니다.

## 무엇을 가져다 쓸 수 있나요?

| 구성 | 역할 |
| --- | --- |
| [iwid_keyguard.py](iwid_keyguard.py) | 서버 기기 등록과 폐기, 발급·취소·재발급, SQLite 승인 확정 |
| [iwid_protocol.py](iwid_protocol.py) | 서명 검증, HPKE 암호화, Python 기기 예제와 입력 형식 |
| [keyguard.mjs](keyguard.mjs) | Web Crypto 키 생성, 거래 대조, 동의 뒤 입력 요청 및 암호화 |
| [demo.py](demo.py)와 [phone.mjs](phone.mjs) | 독립된 두 로컬 출처에서 실행하는 모의 앱 |
| [iwid_watch.py](iwid_watch.py) | 선택형 Windows 키보드 연결·해제 알림 |

Windows 알림을 이용하려면 `.\.venv\Scripts\iwid-keyboards.exe --check`로 등록과 해제를 확인한 뒤 `.\.venv\Scripts\iwid-keyboards.exe --seconds 60`을 실행하세요. 어떤 키를 눌렀는지, 장치 일련번호가 무엇인지 읽지 않습니다. 장치 신뢰성을 판정하거나 연결을 차단하는 기능은 없습니다.

서버 연동을 시작할 때 [기기 등록과 신뢰 설정](PROTOCOL.md), [운영 전 확인 사항](SECURITY.md)을 먼저 읽어 주세요. 실행 가능한 통합 예제는 [Python](iwid_cli.py)과 [브라우저](phone.mjs)에서 확인할 수 있습니다. 새 구현은 [기여 지침](CONTRIBUTING.md)의 테스트로 호환성을 확인할 수 있습니다.

## English quick start

IWID KeyGuard is a developer preview for encrypted field input and single-use transaction approvals. It pairs a Python verifier with a Web Crypto client. Use synthetic data only. The local demo simulates two roles on one machine. Enrollment, trusted device isolation, login and payment execution belong to the integrating application.

With Python 3.12 in a fresh virtual environment, run `python -m pip install -r requirements.txt`, `python -m pip install --no-deps .` and `iwid-keyguard demo`. For the browser demo, run `npm ci --ignore-scripts`, `npm run build` and `python demo.py`. Open the printed loopback URL and enter `250000` in the simulated phone. See the [wire format](PROTOCOL.md#wire-format) and [security boundaries](SECURITY.md).

Copyright © 2026 IWID. [MIT License](LICENSE).
