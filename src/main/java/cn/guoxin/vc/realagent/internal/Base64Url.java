package cn.guoxin.vc.realagent.internal;

import java.util.Base64;

/** Base64URL 编解码(无 padding 编码,解码兼容带/不带 padding)。 */
public final class Base64Url {

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private Base64Url() {
    }

    public static String encode(byte[] data) {
        return ENCODER.encodeToString(data);
    }

    public static byte[] decode(String encoded) {
        return DECODER.decode(encoded);
    }
}
