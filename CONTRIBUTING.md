# 기여하기

코드, 기기 접근성, 문서와 테스트 기여를 환영합니다. 공개 이슈와 PR에는 모의 데이터만 사용하세요. 보안 문제는 [비공개 제보 안내](SECURITY.md#취약점-제보)를 따릅니다.

## 개발 환경

저장소 루트의 새 Python 3.12 가상 환경과 Node.js 24에서 실행합니다. Windows PowerShell에서는 아래 준비 명령으로 이 창의 경로만 지정할 수 있습니다.

```powershell
python -m venv .venv
$env:Path = "$PWD\.venv\Scripts;$env:Path"
$env:KG_REQUIRE_WEB = "1"
$env:PYTHONUTF8 = "1"
```

macOS 또는 Linux 환경은 `python3 -m venv .venv`, `. .venv/bin/activate`, `export KG_REQUIRE_WEB=1`로 준비합니다. Windows에서 스크립트 실행이 제한된 경우 `npm` 명령을 `npm.cmd`로 실행하세요.

```sh
python -m pip install -r requirements.txt
python -m pip install -r requirements-dev.txt
npm ci --ignore-scripts
npm run build
npm test
python verify_privacy.py
python -m coverage run --branch --source=iwid_keyguard,iwid_protocol,iwid_private,iwid_sealed,demo -m pytest -q
python -m coverage report -m
python verify_races.py
python -m ruff check .
python -m ruff format --check .
python -m mypy --strict iwid_keyguard.py iwid_protocol.py iwid_cli.py demo.py iwid_private.py iwid_sealed.py verify_races.py verify_privacy.py
node node_modules/playwright-core/cli.js install chromium --only-shell
npm run test:browser
python -m pip_audit --require-hashes -r requirements.txt
npm audit --audit-level=low
python -m build --outdir packages
```

`KG_REQUIRE_WEB=1`을 지정하면 Node.js 연동 시험의 필수 파일이 누락됐을 때 실패합니다. 브라우저 테스트는 자체 루프백 서버를 열고 창 없는 Chromium 테스트 엔진에서 모의 화면을 검사합니다. GitHub용 자동 검증 설정은 [verify.yml](.github/workflows/verify.yml)에 있습니다.

## Windows와 Android 빌드

Windows x64, .NET Framework 4.8, .NET SDK 8 이상, CPython 3.12 x64, JDK 21, Android SDK 플랫폼 36과 빌드 도구 36.0.0을 사용합니다. `JAVA_HOME`과 `ANDROID_HOME`은 각 설치 폴더를 가리켜야 합니다.

```powershell
.\windows\build.ps1 -Interop
python windows/package.py
python android/build.py --interop
```

- 첫 단계에서 [QRCoder](https://www.nuget.org/packages/QRCoder/1.9.0)를 해시로 확인한 뒤 Windows 프로그램과 별도 시험용 실행 파일을 빌드합니다. 설치 없이 `--self-test`를 실행합니다. 장치 등록 해제는 [Microsoft 장치 등록 지침](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_register_notification)과 [등록 해제 지침](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_unregister_notification)을 따릅니다.
- [msilib](https://docs.python.org/3.12/library/msilib.html)을 사용하는 패키징 단계는 Python 3.12로 실행하세요. 결과는 `packages`의 MSI와 ZIP입니다. 설치와 제거 시험은 별도의 일회성 Windows CI에서 실행합니다. 설치 파일에는 사용자 정의 실행 동작을 넣지 않습니다.
- Android 빌드는 [ZXing Core](https://github.com/zxing/zxing)의 고정된 JAR과 Apache 2.0 라이선스를 해시로 확인합니다. Java와 Python 간 임의 벡터 128건과 Windows에서 그린 QR 3종을 검증합니다. Windows 없이 빌드할 때는 `python android/build.py`로 QR 왕복 시험을 생략할 수 있습니다. 시험 코드는 배포 APK에 포함하지 않습니다.
- Android 결과는 미서명 APK입니다. 설치 전에 [apksigner](https://developer.android.com/tools/apksigner)로 자신의 키를 사용해 서명하고 검증하세요. 키, 암호, 실제 QR, 승인번호 또는 기기 식별자를 저장소와 로그에 기록하지 마세요. 변경판에는 독립된 애플리케이션 ID와 서명 키를 사용하세요.

## 변경을 제안할 때

- 해결하려는 사용 사례와 신뢰할 수 있는 데이터 출처를 짧게 설명하세요. 실제 고객 정보와 비밀키를 포함하지 마세요.
- 규격에 영향을 주는 변경에는 [연동 규격](KG2.md)과 두 구현을 함께 갱신하고 상호운용 및 거절 사례를 추가하세요. 기존 규격에서 검사 항목을 조용히 생략하면 안 됩니다.
- Windows 장치 모니터는 연결과 해제 신호만 취급합니다. 키 입력 내용, 장치 일련번호, 백그라운드 전송을 추가하지 마세요.
- 런타임 버전을 바꿀 때는 공개 릴리스 파일의 해시와 의존성 트리를 검토하고 설치·빌드·테스트를 다시 실행하세요. Node.js는 잠금 파일도 커밋합니다. Python 개발 도구의 직접 버전만 고정했으며 개발용 전이 의존성은 달라질 수 있습니다.
- 성능을 논할 때는 Python·SQLite 버전, 저장 방식, 표본 수와 지연시간 분포를 제시하세요. 저장 강도가 다른 결과는 구분합니다.

## 확장할 주제

| 주제 | 먼저 확인할 동작 |
| --- | --- |
| 분리된 모바일 기기 | 독립된 초기 신뢰 설정, 기기 변경과 폐기, 확인화면 접근성 |
| 패스키 기반 로그인 | 등록과 복구에 대한 재인증, 로그인과 한 건 승인 권한 분리 |
| 하드웨어 키 | 플랫폼 API로 키 보관과 사용자 확인을 강제하고 실패 시 중단 |
| 저장소 확장 | 중복·취소·장애 복구가 같은 원자성 조건을 만족하는지 시험 |
| 다국어·다통화 | 표시 규칙과 최소 단위를 먼저 정의한 독립 규격 및 공통 테스트 벡터 |

위 항목은 앞으로 검토할 제안입니다. 구현된 기능은 [README](README.md)와 테스트에서 확인할 수 있습니다.
