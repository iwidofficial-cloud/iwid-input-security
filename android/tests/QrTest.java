// SPDX-License-Identifier: MIT
package kr.iwid.keyguard.auth;

import java.awt.image.BufferedImage;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.InputStreamReader;
import java.util.Base64;
import javax.imageio.ImageIO;

public final class QrTest {
    public static void main(String[] args) throws Exception {
        BufferedReader input = new BufferedReader(new InputStreamReader(System.in));
        byte[] signing = null, verifying = null;
        String id = null;
        for (String kind : new String[]{"P", "C", "U"}) {
            BufferedImage image = ImageIO.read(new ByteArrayInputStream(Base64.getDecoder().decode(input.readLine())));
            int w = image.getWidth(), h = image.getHeight();
            byte[] plane = new byte[w * h];
            for (int y = 0; y < h; y++) {
                for (int x = 0; x < w; x++) plane[y * w + x] = (byte) image.getRGB(x, y);
            }
            String data = Decoder.read(plane, w, h);
            try (Request r = new Request(data, System.currentTimeMillis() / 1000)) {
                if (!r.purpose.equals(kind)) throw new AssertionError();
                if (r.pairing()) {
                    id = r.id;
                    signing = r.derive(true);
                    verifying = r.derive(false);
                } else if (!r.matches(id, Request.mac(verifying))) throw new AssertionError();
                System.out.println(r.respond(Request.mac(signing)));
            }
        }
    }
}
