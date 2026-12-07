package cn.guoxin.vc.realagent;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 内层 VC 验证成功后的结构化结果。
 */
public final class VCVerifyResult {

    private final String issuer;
    private final Instant issuedAt;
    private final Instant validFrom;
    private final Instant validUntil;
    private final List<Disclosure> disclosures;
    private final Map<String, Object> credentialSubject;

    VCVerifyResult(String issuer,
                   Instant issuedAt,
                   Instant validFrom,
                   Instant validUntil,
                   List<Disclosure> disclosures,
                   Map<String, Object> credentialSubject) {
        this.issuer = issuer;
        this.issuedAt = issuedAt;
        this.validFrom = validFrom;
        this.validUntil = validUntil;
        this.disclosures = List.copyOf(disclosures);
        this.credentialSubject = Collections.unmodifiableMap(new LinkedHashMap<>(credentialSubject));
    }

    public String getIssuer() {
        return issuer;
    }

    /** VC 的 iat;缺失时为 null。 */
    public Instant getIssuedAt() {
        return issuedAt;
    }

    /** VC validFrom;缺失时为 null。 */
    public Instant getValidFrom() {
        return validFrom;
    }

    /** VC validUntil;缺失时为 null。 */
    public Instant getValidUntil() {
        return validUntil;
    }

    public List<Disclosure> getDisclosures() {
        return disclosures;
    }

    /** 合并 disclosures 后的 credentialSubject(disclosure 覆盖占位值)。 */
    public Map<String, Object> getCredentialSubject() {
        return credentialSubject;
    }
}
