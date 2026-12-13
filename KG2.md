# KG2 연동 안내

Python `PrivateGuard`와 Web Crypto `approvePrivate`는 등록한 기기만 읽을 수 있는 요청을 주고받습니다. 원화 이체 모형을 사용합니다. 새 서비스는 독립된 KG2 저장소를 사용하세요. [KG1](PROTOCOL.md)은 기존 연동에만 사용합니다.

## 한 건을 두 키로 확인하기

아래 코드는 한 프로세스에서 양쪽 역할을 흉내 내는 실행 예시입니다. 실제로는 각 기기가 서버의 서비스 ID, 발급 서명 공개키, 필드 수신 공개키를 별도의 신뢰 경로로 미리 받아야 합니다. 기기별 수취인과 금액의 출처도 거래 요청과 분리하세요.

```python
from secrets import compare_digest, token_bytes
from iwid_input_security import BoxKey, signing_key
from iwid_private import Binding, Device, Intent, PrivateGuard, approve_private, review_private

first, second = Device(), Device()
scope = Binding("fixture", "session-ref", "order-001", "example")
draft = Intent("SRC-100", "모의은행", "TEST-0417", "가람부품", "250000", "0")
known = Intent("SRC-100", "모의은행", "TEST-0417", "가람부품", "250000", "0")
with PrivateGuard(
    ":memory:",
    service="demo.invalid",
    issuer=signing_key(),
    receiver=BoxKey.generate(),
    index_key=token_bytes(32),
    dual_from=250000,
) as guard:
    for dev in (first, second):
        guard.enroll(scope.user, dev.address)
    devices = {"device": first.address, "reviewer": second.address}
    job = guard.issue(scope, draft, **devices)
    policy = {
        "trust": guard.trust,
        "binding": scope,
        "expected": known,
        "confirm": lambda request: request.intent == known,
    }
    reply = approve_private(
        job.primary,
        device=first,
        paired=True,
        read_field=lambda: b"DEMO",
        **policy,
    )
    review = review_private(job.review, device=second, **policy)
    guard.consume(
        reply,
        binding=scope,
        expected=draft,
        review=review,
        check_field=lambda value: compare_digest(value, b"DEMO"),
        **devices,
    )
    print(guard.outcome(scope, draft, job.primary))
```

단독 승인에서는 `reviewer`와 `review`를 생략하고 `paired=False`를 사용합니다. `dual_from`의 기본값은 1,000,000원입니다. 금액에 수수료를 더한 값이 기준 이상이면 보조 기기가 필수입니다. 기준 미만이라도 보조 기기를 지정하면 두 서명을 함께 요구합니다. 한 건을 여러 건으로 나누는 행위는 호스트가 누적 한도와 별도 정책으로 다뤄야 합니다.

## 등록과 신뢰

- 기기마다 별도의 P-256 서명키와 X25519 수신키를 생성합니다. 공개 등록 주소는 `KD2.<서명 공개키>.<수신 공개키>`입니다. 같은 서명키 또는 수신키를 재등록할 수 없습니다. 두 주소는 같은 사용자에게 미리 등록돼 있어야 합니다. 두 기기의 물리적 독립성이나 두 명의 신원을 보증하지 않습니다.
- `enroll`은 권한이 있는 서버 코드만 호출합니다. 신규 기기의 본인 확인과 두 키 소유 증명, 주소 전달의 무결성은 호스트가 보장합니다. 기기에서 서버 공개키를 받은 경로와 거래 요청을 받은 경로를 독립적으로 관리합니다.
- 서버의 발급 서명 개인키, 필드 복호화 개인키, 32바이트 무작위 `index_key`는 서로 독립적으로 생성합니다. 영구 DB에서는 서비스 ID와 기준 금액까지 포함해 같은 설정을 안전하게 복원해야 합니다. 키, 인증 쿠키, 복구 자료는 저장소나 예제 설정에 기록하지 마세요.
- 브라우저 기기 키는 `generatePrivateDevice()`로 생성합니다. Web Crypto에서 두 개인키의 추출을 금지합니다. X25519를 지원하는 보안 컨텍스트가 필요합니다. 기능이 없으면 중단하고 이전 규격으로 자동 전환하지 마세요.

## 브라우저에서 입력받기

```js
import {approvePrivate, reviewPrivate} from './input-security.mjs';

export function firstApproval(packet, device, trust, binding, expected, ui) {
  return approvePrivate({
    packet, device, trust, binding, expected, paired: true,
    confirm: view => ui.confirmAll(view),
    readField: () => ui.collectTestBytes()
  });
}

export function secondApproval(packet, device, trust, binding, expected, ui) {
  return reviewPrivate({
    packet, device, trust, binding, expected,
    confirm: view => ui.confirmAll(view)
  });
}
```

`confirm`은 `service`, `intent`, `binding`, `role`, `expires`를 검토한 후 정확히 `true`를 반환해야 합니다. 그 뒤에만 `readField`가 호출됩니다. 매번 새 `Uint8Array`를 넘기세요. 모듈은 1~63바이트를 별도 버퍼에 복사하고 전달받은 배열을 0으로 덮습니다. 보조 기기는 거래 내용과 승인 역할을 확인하고 서명합니다. 첫 기기의 입력값은 받지 않습니다.

## 처리 실패와 복구

| 상황 | 서버 동작 |
| --- | --- |
| 같은 응답이 동시에 도착 | DB 쓰기 잠금을 얻은 뒤 현재 상태와 두 등록을 다시 검사합니다. 최초 성공만 영수증을 받습니다. |
| 다른 요청에 대한 보조 서명 | 현재 건의 보조 요청 해시와 일치하지 않아 필드 검사 전에 거절합니다. |
| 응답 유실 | 인증된 서버가 `outcome(binding, expected, job.primary)`로 기존 상태만 조회합니다. 결과가 불분명하면 실행을 멈추고 원장을 대조합니다. |
| 요청 재발급 | 아직 미확정인 같은 거래에만 `replaces=job.primary`를 씁니다. 두 기기의 이전 응답 모두 효력을 잃습니다. |
| 사용자 취소 | 서버에서 `cancel(binding, intent, job.primary)`을 호출합니다. 클라이언트 취소만으로 서버 기록이 바뀌지는 않습니다. |
| 등록 해제 | `revoke(user, address)` 뒤 미확정 건은 취소로 판정합니다. 이미 확정한 기록은 유지합니다. |
| 필드 불일치 | 검사 결과가 정확히 `True`가 아니면 해당 건은 `denied`로 종료합니다. 한 소유자가 직전 60초 동안 5건을 거절당하면 신규 발급과 추가 필드 검사를 일시 중단합니다. |
| 검사 중 예외나 DB 쓰기 실패 | 영수증을 반환하지 않습니다. 미확정 건이 남을 수 있으므로 상태 확인이 필요합니다. |

`check_field`는 부수 효과 없는 짧은 함수로 유지하세요. 응답이 불분명한 상태에서 송금이나 주문을 반복하지 마세요. 영수증은 업무 처리 결과가 아닙니다. 재시작·백업 복원·작업 ID 재사용을 다루는 외부 원장과 멱등 처리가 필요합니다.

## Wire format

All messages are ASCII with canonical unpadded base64url segments. Use the same field validation and ECDSA representation as the [KG1 wire format](PROTOCOL.md#wire-format). ECDSA P-256 uses SHA-256 and raw low-S signatures. Each HPKE operation uses a fresh [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html) Base context with X25519, HKDF-SHA256, AES-256-GCM and empty AAD. The strings below are exact ASCII domain separators.

1. Encode the 19-string canonical JSON array defined in KG1 with position 0 set to `single`, `primary` or `review` and position 14 set to the entire KD2 address. The issuer signs `IWID/KG2/issue:` followed by the UTF-8 payload.
2. Pack the two-byte big-endian payload length, payload, 64-byte signature and zero padding into 1,152 bytes. HPKE seal for the selected device with info `IWID/KG2/request:`. The envelope is `KG2.` followed by the encoded 1,200-byte encapsulation and ciphertext. Each device receives a different 1,604-byte envelope.
3. Compute `ref = SHA256(ASCII(envelope))` separately for each recipient. The primary device seals the length-prefixed 64-byte KG1 field block with the server receiver key and info `IWID/KG2/field:` followed by its raw ref. Its signature covers `IWID/KG2/approve:` followed by the raw ref and the 112-byte box. Send `KR2.<ref>.<box>.<signature>`, exactly 285 bytes.
4. The second device signs `IWID/KG2/review:` followed by its own raw ref. Send `KC2.<ref>.<signature>`, exactly 134 bytes. This approval covers the transaction. Only the first signature covers the protected field. Verify both against the same committed issuance record.
5. The dedicated SQLite store uses HMAC-SHA256 with distinct purposes for lookup indexes and record authentication. It stores pseudonymous identifiers, challenge hashes, time, state and authentication tags. Repeated use can still be correlated. A valid old backup, missing rows or compromise of server keys require separate controls.

See [security boundaries](SECURITY.md) before integration.
