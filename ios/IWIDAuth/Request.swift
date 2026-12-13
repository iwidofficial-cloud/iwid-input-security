// SPDX-License-Identifier: MIT
import CryptoKit
import Foundation

enum AuthFailure: Error { case invalid, expired, storage, authentication, mismatch }

struct Pairing {
    let identifier: String
    let requestKey: SymmetricKey
    let responseKey: SymmetricKey

    init(identifier: String, secret: Data) throws {
        guard secret.count == 32, identifier.utf8.count == 16 else { throw AuthFailure.invalid }
        self.identifier = identifier
        let root = SymmetricKey(data: secret)
        func derive(_ domain: String) -> SymmetricKey {
            SymmetricKey(data: Data(HMAC<SHA256>.authenticationCode(for: Data(domain.utf8), using: root)))
        }
        requestKey = derive("IWID3/request")
        responseKey = derive("IWID3/response")
    }
}

struct Request {
    enum Action: String {
        case enroll = "P", check = "C", unlink = "U"
        var title: String {
            switch self {
            case .enroll: return "새 PC 연결"
            case .check: return "5분간 키보드 연결 확인"
            case .unlink: return "PC 연결 해제"
            }
        }
    }

    let action: Action
    let identifier: String
    let expires: Int64
    private let body: Data
    private let field: Data
    private let deadline: TimeInterval

    static var now: Int64 { Int64(Date().timeIntervalSince1970) }
    static var uptime: TimeInterval { ProcessInfo.processInfo.systemUptime }

    init(_ wire: String, now: Int64 = Request.now, uptime: TimeInterval = Request.uptime) throws {
        guard wire.utf8.count == 133,
              wire.range(of: #"^IWID3\.[PCU]\.[0-9A-F]{16}\.[0-9A-F]{32}\.[1-9][0-9]{9}\.[0-9A-F]{64}$"#,
                         options: .regularExpression) != nil else { throw AuthFailure.invalid }
        let parts = wire.split(separator: ".")
        guard parts.count == 6, let type = Action(rawValue: String(parts[1])),
              let end = Int64(parts[4]) else { throw AuthFailure.invalid }
        guard end > now, end <= now + 120 else { throw AuthFailure.expired }
        action = type
        identifier = String(parts[2])
        expires = end
        deadline = uptime + TimeInterval(end - now)
        body = Data(wire.utf8.dropLast(65))
        var suffix = parts[5]
        var bytes = Data()
        while !suffix.isEmpty {
            guard let value = UInt8(suffix.prefix(2), radix: 16) else { throw AuthFailure.invalid }
            bytes.append(value)
            suffix = suffix.dropFirst(2)
        }
        field = bytes
    }

    func remaining(now: Int64 = Request.now, uptime: TimeInterval = Request.uptime) -> Int {
        let wall = expires - now
        guard wall > 0, wall <= 120, deadline > uptime, deadline - uptime <= 120 else { return 0 }
        return min(Int(wall), Int(ceil(deadline - uptime)))
    }

    func enrollment() throws -> Data {
        guard action == .enroll else { throw AuthFailure.invalid }
        return field
    }

    func answer(using pair: Pairing, now: Int64 = Request.now,
                uptime: TimeInterval = Request.uptime) throws -> String {
        guard remaining(now: now, uptime: uptime) > 0 else { throw AuthFailure.expired }
        guard pair.identifier == identifier else { throw AuthFailure.mismatch }
        if action != .enroll {
            guard HMAC<SHA256>.isValidAuthenticationCode(field, authenticating: body,
                                                         using: pair.requestKey) else {
                throw AuthFailure.mismatch
            }
        }
        let bytes = Array(HMAC<SHA256>.authenticationCode(for: body, using: pair.responseKey))
        let pos = Int(bytes[31] & 15)
        var number = Int(bytes[pos] & 127)
        for i in 1...3 { number = (number << 8) | Int(bytes[pos + i]) }
        return String(format: "%08d", number % 100_000_000)
    }
}
