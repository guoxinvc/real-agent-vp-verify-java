package cn.guoxin.vc.realagent;

import java.time.Instant;
import java.util.List;

/**
 * VP 验证成功后的结构化结果。
 */
public final class VPVerifyResult {

    private final String holder;
    private final String nonce;
    private final String aud;
    private final Instant issuedAt;
    private final Instant expiresAt;
    private final List<Disclosure> disclosures;
    private final VCVerifyResult innerVC;

    VPVerifyResult(String holder,
                   String nonce,
                   String aud,
                   Instant issuedAt,
                   Instant expiresAt,
                   List<Disclosure> disclosures,
                   VCVerifyResult innerVC) {
        this.holder = holder;
        this.nonce = nonce;
        this.aud = aud;
        this.issuedAt = issuedAt;
        this.expiresAt = expiresAt;
        this.disclosures = List.copyOf(disclosures);
        this.innerVC = innerVC;
    }

    public String getHolder() {
        return holder;
    }

    public String getNonce() {
        return nonce;
    }

    public String getAud() {
        return aud;
    }

    /** VP 的 iat;缺失时为 null。 */
    public Instant getIssuedAt() {
        return issuedAt;
    }

    /** VP 的 exp;缺失时为 null。 */
    public Instant getExpiresAt() {
        return expiresAt;
    }

    public List<Disclosure> getDisclosures() {
        return disclosures;
    }

    public VCVerifyResult getInnerVC() {
        return innerVC;
    }
}
