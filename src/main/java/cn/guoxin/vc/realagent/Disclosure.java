package cn.guoxin.vc.realagent;

/**
 * 一个已解码的 SD-JWT selective disclosure。
 */
public final class Disclosure {

    private final String salt;
    private final String claimName;
    private final Object value;
    private final String digest;

    Disclosure(String salt, String claimName, Object value, String digest) {
        this.salt = salt;
        this.claimName = claimName;
        this.value = value;
        this.digest = digest;
    }

    public String getSalt() {
        return salt;
    }

    public String getClaimName() {
        return claimName;
    }

    public Object getValue() {
        return value;
    }

    /** Base64URL(SM3(disclosure 原文))。 */
    public String getDigest() {
        return digest;
    }
}
