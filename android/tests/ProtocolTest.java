// SPDX-License-Identifier: MIT
package kr.iwid.keyguard.auth;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.Arrays;

public final class ProtocolTest {
    private static void check(boolean value) {
        if (!value) throw new AssertionError("Protocol check failed");
    }

    private static void invalid(String wire, long now) {
        try (Request r = new Request(wire, now)) { check(false); }
        catch (IllegalArgumentException expected) {}
    }

    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        int count = 0;
        for (String line; (line = in.readLine()) != null; count++) {
            String[] v = line.split(" ");
            long now = Long.parseLong(v[0]);
            try (Request pair = new Request(v[1], now); Request action = new Request(v[3], now)) {
                byte[] key = pair.derive(true);
                byte[] verify = pair.derive(false);
                check(pair.respond(Request.mac(key)).equals(v[2]));
                check(action.matches(pair.id, Request.mac(verify)));
                check(!action.matches("other", Request.mac(verify)));
                check(action.respond(Request.mac(key)).equals(v[4]));
                check(!action.valid(now + 120));
                invalid(v[1], now - 1);
                invalid(v[3], now + 120);
                invalid(v[3] + "\n", now);
                invalid(v[3].replace("IWID3.", "IWID4."), now);
                invalid("https://example.invalid/", now);
                String altered = v[3].replace(".C.", ".T.").replace(".U.", ".C.").replace(".T.", ".U.");
                try (Request tamper = new Request(altered, now)) {
                    check(!tamper.matches(pair.id, Request.mac(verify)));
                }
                Arrays.fill(key, (byte) 0);
                Arrays.fill(verify, (byte) 0);
            }
        }
        check(count == 128);
        System.out.println("Android protocol checks passed for 128 ephemeral pairs.");
    }
}
