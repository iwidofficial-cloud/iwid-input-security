// SPDX-License-Identifier: MIT
package kr.iwid.keyguard.auth;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Pattern;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

final class Request implements AutoCloseable {
    private static final Pattern WIRE = Pattern.compile(
        "IWID3\\.[PCU]\\.[0-9A-F]{16}\\.[0-9A-F]{32}\\.[1-9][0-9]{9}\\.[0-9A-F]{64}");
    final String id, purpose, body;
    final long expires;
    private final byte[] field;

    Request(String wire, long now) {
        if (wire == null || wire.length() != 133 || !WIRE.matcher(wire).matches())
            throw new IllegalArgumentException();
        String[] parts = wire.split("\\.");
        purpose = parts[1];
        id = parts[2];
        expires = Long.parseLong(parts[4]);
        body = wire.substring(0, wire.lastIndexOf('.'));
        if (!valid(now)) throw new IllegalArgumentException();
        field = new byte[32];
        for (int i = 0; i < 32; i++)
            field[i] = (byte) Integer.parseInt(parts[5].substring(i * 2, i * 2 + 2), 16);
    }

    boolean valid(long now) { return now < expires && expires - now <= 120; }
    boolean pairing() { return "P".equals(purpose); }
    String action() {
        return pairing() ? "새 PC 연결" : "U".equals(purpose) ? "PC 연결 해제" : "5분간 키보드 연결 확인";
    }

    static Mac mac(byte[] key) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac;
    }

    byte[] derive(boolean response) throws GeneralSecurityException {
        if (!pairing()) throw new IllegalArgumentException();
        String domain = response ? "IWID3/response" : "IWID3/request";
        return mac(field).doFinal(domain.getBytes(StandardCharsets.US_ASCII));
    }

    boolean matches(String registered, Mac verifier) {
        return !pairing() && id.equals(registered) &&
            MessageDigest.isEqual(field, verifier.doFinal(body.getBytes(StandardCharsets.US_ASCII)));
    }

    String respond(Mac signer) {
        byte[] hash = signer.doFinal(body.getBytes(StandardCharsets.US_ASCII));
        int i = hash[hash.length - 1] & 15;
        int n = (hash[i] & 127) << 24 | (hash[i+1] & 255) << 16 |
                (hash[i+2] & 255) << 8 | (hash[i+3] & 255);
        Arrays.fill(hash, (byte) 0);
        return String.format(Locale.ROOT, "%08d", n % 100000000);
    }

    @Override public void close() { Arrays.fill(field, (byte) 0); }
}
