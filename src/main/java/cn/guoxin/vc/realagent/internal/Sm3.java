package cn.guoxin.vc.realagent.internal;

import org.bouncycastle.crypto.digests.SM3Digest;

import java.nio.charset.StandardCharsets;

/** SM3 摘要。 */
public final class Sm3 {

    private Sm3() {
    }

    public static byte[] digest(String value) {
        byte[] input = value.getBytes(StandardCharsets.UTF_8);
        SM3Digest sm3 = new SM3Digest();
        sm3.update(input, 0, input.length);
        byte[] result = new byte[sm3.getDigestSize()];
        sm3.doFinal(result, 0);
        return result;
    }
}
