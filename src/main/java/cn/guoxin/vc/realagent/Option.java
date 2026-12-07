package cn.guoxin.vc.realagent;

import java.time.Instant;

/**
 * 传给 {@link VpVerifier#verify} 的可选参数。
 * 每个实例只携带一个配置项;多个 Option 可同时传入。
 */
public final class Option {

    final String nonce;
    final String aud;
    final Instant validityAt;

    private Option(String nonce, String aud, Instant validityAt) {
        this.nonce = nonce;
        this.aud = aud;
        this.validityAt = validityAt;
    }

    /** 期望的 nonce;null 或空字符串表示跳过校验。 */
    public static Option nonce(String nonce) {
        return new Option(nonce, null, null);
    }

    /** 期望的 aud;null 或空字符串表示跳过校验。 */
    public static Option aud(String aud) {
        return new Option(null, aud, null);
    }

    /** 时间校验参考点;不传表示跳过所有时间校验。 */
    public static Option validityAt(Instant validityAt) {
        return new Option(null, null, validityAt);
    }
}
