// SPDX-License-Identifier: MIT
import Foundation
import LocalAuthentication
import Security

enum Vault {
    private static var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "kr.iwid.keyguard.auth.pair.v1",
         kSecAttrAccount as String: "local-pc",
         kSecAttrSynchronizable as String: false]
    }

    // Only the random display ID is metadata. Never copy secret data to preferences.
    static func identifier() throws -> String? {
        var search = query
        search[kSecReturnAttributes as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(search as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let attributes = result as? [String: Any],
              let value = attributes[kSecAttrLabel as String] as? String,
              value.utf8.count == 16 else { throw AuthFailure.storage }
        return value
    }

    static func add(_ secret: Data, identifier: String) throws {
        guard secret.count == 32,
              let rule = SecAccessControlCreateWithFlags(nil,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .userPresence, nil)
        else { throw AuthFailure.storage }
        var item = query
        item[kSecAttrAccessControl as String] = rule
        item[kSecAttrLabel as String] = identifier
        item[kSecValueData as String] = secret
        guard SecItemAdd(item as CFDictionary, nil) == errSecSuccess else { throw AuthFailure.storage }
    }

    static func load(identifier: String, context: LAContext) throws -> Pairing {
        var search = query
        search[kSecAttrLabel as String] = identifier
        search[kSecUseAuthenticationContext as String] = context
        search[kSecReturnData as String] = true
        var result: CFTypeRef?
        guard SecItemCopyMatching(search as CFDictionary, &result) == errSecSuccess,
              var data = result as? Data else { throw AuthFailure.storage }
        defer { data.resetBytes(in: 0..<data.count) }
        return try Pairing(identifier: identifier, secret: data)
    }

    static func remove(identifier: String, context: LAContext) throws {
        var target = query
        target[kSecAttrLabel as String] = identifier
        target[kSecUseAuthenticationContext as String] = context
        guard SecItemDelete(target as CFDictionary) == errSecSuccess else { throw AuthFailure.storage }
    }
}
