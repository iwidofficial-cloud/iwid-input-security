// SPDX-License-Identifier: MIT
package kr.iwid.keyguard.auth;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyProperties;
import android.security.keystore.KeyProtection;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

final class Vault {
    private final KeyStore keys;
    private final SharedPreferences state;
    private static final String SIGN = "iwid.response";
    private static final String CHECK = "iwid.request";

    Vault(Context context) throws Exception {
        state = context.getSharedPreferences("pair", Context.MODE_PRIVATE);
        keys = KeyStore.getInstance("AndroidKeyStore");
        keys.load(null);
    }

    String id() { return state.getString("id", ""); }

    private void put(String alias, byte[] secret, boolean locked) throws Exception {
        try {
            KeyProtection.Builder policy = new KeyProtection.Builder(KeyProperties.PURPOSE_SIGN)
                .setDigests(KeyProperties.DIGEST_SHA256);
            if (locked) policy.setUserAuthenticationRequired(true).setUserAuthenticationParameters(
                0, KeyProperties.AUTH_BIOMETRIC_STRONG | KeyProperties.AUTH_DEVICE_CREDENTIAL);
            keys.setEntry(alias, new KeyStore.SecretKeyEntry(new SecretKeySpec(secret, "HmacSHA256")),
                          policy.build());
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    private Mac open(String alias) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(keys.getKey(alias, null));
        return mac;
    }

    void verify(Request request) throws Exception {
        if (!request.matches(id(), open(CHECK))) throw new IllegalArgumentException();
    }

    Mac prepare(Request request) throws Exception {
        if (request.pairing()) {
            if (!id().isEmpty()) throw new IllegalStateException();
            put(CHECK, request.derive(false), false);
            put(SIGN, request.derive(true), true);
        } else verify(request);
        return open(SIGN);
    }

    void commit(Request request) throws Exception {
        if (request.pairing() && (!id().isEmpty() ||
            !state.edit().putString("id", request.id).commit())) throw new IllegalStateException();
    }

    void clear() throws Exception {
        keys.deleteEntry(SIGN);
        keys.deleteEntry(CHECK);
        if (!state.edit().clear().commit()) throw new IllegalStateException();
    }
}
