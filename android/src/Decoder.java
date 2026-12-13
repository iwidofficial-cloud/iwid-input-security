// SPDX-License-Identifier: MIT
package kr.iwid.keyguard.auth;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

final class Decoder {
    static String read(byte[] frame, int width, int height) throws Exception {
        PlanarYUVLuminanceSource y = new PlanarYUVLuminanceSource(
            frame, width, height, 0, 0, width, height, false);
        return new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(y))).getText();
    }
}
