// SPDX-License-Identifier: MIT
import Foundation

func check(_ value: Bool) {
    if !value { fatalError("Protocol assertion failed") }
}

var count = 0
while let input = readLine() {
    let fields = input.split(separator: " ").map(String.init)
    let now = Int64(fields[0])!
    let pair = try Request(fields[1], now: now, uptime: 5)
    let saved = try Pairing(identifier: pair.identifier, secret: pair.enrollment())
    check(try pair.answer(using: saved, now: now, uptime: 6) == fields[2])
    let request = try Request(fields[3], now: now, uptime: 5)
    check(try request.answer(using: saved, now: now, uptime: 6) == fields[4])
    check((try? request.answer(using: saved, now: now + 120, uptime: 6)) == nil)
    check((try? request.answer(using: saved, now: now, uptime: 125)) == nil)
    let alternate = request.action == .check ? ".U." : ".C."
    let altered = fields[3].replacingOccurrences(of: "." + request.action.rawValue + ".", with: alternate)
    let changed = try Request(altered, now: now, uptime: 5)
    check((try? changed.answer(using: saved, now: now, uptime: 6)) == nil)
    check((try? Request(fields[1], now: now - 1)) == nil)
    check((try? Request(fields[1] + "\n", now: now)) == nil)
    check((try? Request(fields[1].lowercased(), now: now)) == nil)
    check((try? Request("https://example.invalid/", now: now)) == nil)
    count += 1
}
check(count == 128)
print("Swift protocol passed 128 offline pairs including expiry and wrong purpose.")
