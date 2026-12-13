# IWID Input Security · KG1 연동 규격

> 이 문서는 기존 연동을 위한 KG1 규격입니다. KG1의 요청 본문은 서명되어 있지만 읽을 수 있습니다. 새 프로젝트는 [KG2](KG2.md)를 사용하세요.

원화 이체를 모의하는 고정된 예시 규격입니다. 요청 형식, 서명 범위 또는 의미가 달라지면 새 버전을 정의하고 다른 버전을 거부합니다. 사용자가 확인한 한 건을 특정하기 위해 계좌 끝자리와 표시 이름만으로는 승인할 수 없습니다.

## 기기 등록과 신뢰 설정

서버의 `issuer`는 발급 전용 P-256 개인키, `receiver`는 복호화 전용 X25519 개인키입니다. 기기 키는 별개의 P-256 서명키입니다. 기기는 서비스 ID와 서버 공개키 두 개를 신뢰 경로를 통해 미리 받아 고정합니다. 요청에 포함된 키나 QR 코드에서 신뢰를 새로 만들지 마세요.

호스트는 인증된 소유자와 새 기기 키의 소유 증명을 확인한 후 서버에서만 `enroll`을 호출합니다. 기기 키는 한 소유자에게 한 번만 등록할 수 있습니다. `revoke`는 해당 기기를 해제하면서 미확정 요청을 취소합니다. 로그인, 기기 등록을 허용하는 정책, 키 저장과 복구는 호스트의 책임입니다.

## 요청과 응답

1. 서버가 원장과 인증 상태에서 `Binding(user, session, operation, field)`와 `Intent(source, bank, account, name, amount, fee)`를 구성합니다. 모든 인자는 문자열입니다. `operation`은 모든 사용자에 걸쳐 유일하고 한 업무 동안 고정된 서버 ID입니다. `session`은 노출되어도 인증에 사용할 수 없는 참조값이어야 합니다.
2. `Guard.issue`가 등록 상태를 검사하고 32바이트 난수와 시각이 들어 있는 요청을 서명합니다. 수명은 기본 90초, 최대 120초입니다. 기기는 이전에 고정한 서버 키로 서명과 정책을 검증합니다.
3. 기기는 신뢰한 주소록과 사용자가 직접 입력한 금액에서 `expected`를 구성합니다. 수신한 요청을 복사해 `expected`로 돌려주면 대조의 의미가 사라집니다. 기기에 거래 전부를 표시하고 명시적인 동의를 받습니다.
4. 필드를 64바이트로 채워 HPKE로 암호화한 후 요청 해시와 암호문에 기기 서명을 붙입니다. 응답은 기기에서 서버로 직접 전달합니다.
5. 서버는 원장과 현재 인증 상태에서 `binding`, `expected`를 다시 구성합니다. `consume`은 두 서명과 암호문을 검증하고, 쓰기 트랜잭션 안에서 기기 소유자, 등록 상태, 미확정 요청 해시와 유효시간을 재확인합니다. `check_field`는 검증된 필드와 요청을 받아 정확히 `True`를 돌려줄 때만 성공합니다. 이 함수 안에서 송금하거나 외부 API를 호출하지 마세요.
6. 확정한 후 반환한 `Receipt`는 같은 프로세스 안의 확인 결과입니다. 클라이언트가 보낸 영수증이나 단순 상태 문자열에 권한을 부여하지 마세요. 응답이 소실되면 신뢰한 서버 원장과 `status`를 대조합니다. 거래 실행에는 별도의 멱등 처리와 장애 복구가 필요합니다.

## Python 호출 예시

설치 후 실행할 수 있는 단일 프로세스 예시입니다. 테스트 키와 모의 상수를 사용하며 기기 등록과 사람의 확인을 생략합니다. 실제 배포에서는 서버와 기기의 키·신뢰 상태·검증 경로를 분리합니다.

```python
from secrets import compare_digest
from iwid_input_security import Binding, BoxKey, Guard, Intent, approve, public, signing_key

device = signing_key()
key = public(device.public_key())
binding = Binding("example", "session-ref", "order-001", "example-field")
intent = Intent("SRC-100", "모의은행", "TEST-0417", "가람부품", "250000", "0")
known = Intent("SRC-100", "모의은행", "TEST-0417", "가람부품", "250000", "0")

with Guard(
    ":memory:", service="demo.invalid", issuer=signing_key(), receiver=BoxKey.generate()
) as server:
    server.enroll(binding.user, key)
    packet = server.issue(binding, intent, device=key)
    reply = approve(
        packet,
        trust=server.trust,
        device=device,
        binding=binding,
        expected=known,
        field=b"DEMO",
        confirm=lambda request: request.intent == known,
    )
    receipt = server.consume(
        reply,
        binding=binding,
        expected=intent,
        check_field=lambda value, request: compare_digest(value, b"DEMO"),
    )
    print(receipt.operation, server.status(binding.user, binding.operation))
```

## 브라우저 호출 예시

모듈을 앱과 함께 번들링하세요. 아래 함수의 인자는 앱이 독립적으로 관리하는 상태와 화면 콜백입니다. `generateDevice()`는 초기 등록 때 호출하고 서버로는 `device.device` 공개키만 전달합니다. `privateKey`는 추출할 수 없도록 생성합니다.

```js
import {approve, generateDevice} from './input-security.mjs';

export const newDevice = () => generateDevice();

export async function signRequest(packet, trust, device, binding, expected, ui) {
  return approve({
    packet, trust, device, binding, expected,
    confirm: view => ui.reviewAllFields(view),
    readField: () => ui.readTestBytesAfterConsent()
  });
}
```

`confirm`은 검증된 `{service, intent, binding, expires}`를 받아 정확히 `true`를 반환해야 합니다. 그러면 `readField`가 실행됩니다. 1~63바이트의 새 `Uint8Array`를 넘기세요. 이 배열은 복사 직후 0으로 덮어씁니다. 이미 준비된 테스트 데이터는 `readField` 대신 `field`에 직접 넣을 수 있으며 이때 원본 정리는 호출자 책임입니다. 오류, 취소 또는 만료 시 응답을 보내지 마세요.

## 상태 전이

| 현재 상태 | 동작 | 결과 |
| --- | --- | --- |
| 없음 | 신규 발급 | `pending` |
| 미확정 | 같은 소유자·세션·작업·필드·거래·기기로 `replaces=기존요청` 재발급 | 새 해시로 교체, 이전 응답 거부 |
| 미확정 | 유효시간 경과 | `status`에서 `expired`, 기존 승인 거절 |
| 미확정 | 취소 또는 기기 해제 | `cancelled` |
| 미확정 | 서명과 암호문이 유효하나 필드 값 불일치 | `denied` |
| 미확정 | 전체 검증 성공 | `accepted` |
| 종료 | 재사용, 재발급 | 거절 |

만료 상태는 현재 시각에서 계산합니다. 저장된 미확정 건은 동일한 조건으로 명시적 재발급이 가능합니다. 입력 파싱 실패, 변조된 서명, 검사 함수 예외, 저장 오류는 성공 영수증을 만들지 않습니다. 검사 함수 예외는 트랜잭션을 롤백하므로 같은 요청이 여전히 미확정일 수 있습니다. 재시도 횟수와 간격을 서비스에서 통제하세요.

## Wire format

Use unpadded canonical base64url (`B`). Concatenate byte sequences with `||`. The maximum ASCII message length is 3,072 bytes. Reject extra segments, fields, non-canonical encodings and unsupported policies.

```text
payload = compact UTF-8 JSON array of 19 strings
packet  = "KG1." + B(payload) + "." + B(issuer_signature)
ref     = SHA256(ASCII(packet))
reply   = packet + "." + B(box) + "." + B(device_signature)
```

| Positions (zero based) | Values |
| --- | --- |
| 0 through 3 | `paired-1`, service, `transfer`, `KRW` |
| 4 through 7 | user, session reference, operation, field ID |
| 8 through 13 | source, bank, full destination account, name, amount, fee |
| 14 through 16 | B(device public key), B(receiver public key), B(32 random bytes) |
| 17 and 18 | issued and expiry, ten decimal digits each, Unix seconds |

No whitespace or Unicode escapes in the canonical JSON. Service and binding IDs use `[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}`. Accounts use `[A-Z0-9][A-Z0-9-]{2,39}`. Bank and name each allow up to 40 precomposed Hangul syllables, ASCII letters or digits with single internal spaces. Amount and fee are canonical unsigned integer strings in won, up to 12 digits. Only the fee can be zero. Valid time satisfies `issued <= now < expires`.

Both signatures use P-256 ECDSA with SHA-256. Encode `r || s` as 32-byte unsigned big-endian scalars with low S. Encode P-256 public keys as 65-byte uncompressed SEC1 points. The issuer signs `ASCII("IWID/KG1/issue:") || payload`. The device signs `ASCII("IWID/KG1/approve:") || ref || box`.

Use [RFC 9180 HPKE](https://www.rfc-editor.org/rfc/rfc9180.html) Base mode with X25519, HKDF-SHA256 and AES-256-GCM, one fresh encapsulation per message. Set `info = ASCII("IWID/KG1/field:") || ref`, empty AAD. The 64-byte block is a single length byte, 1–63 input bytes and zero padding. The 112-byte box is the 32-byte encapsulated key followed by ciphertext and authentication tag. The device signature supplies sender authentication, which the [base encryption API](https://cryptography.io/en/latest/hazmat/primitives/hpke/) does not provide. The server enforces single use separately with [SQLite write transactions](https://www.sqlite.org/isolation.html).
