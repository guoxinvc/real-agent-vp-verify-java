package cn.guoxin.vc.realagent;

import cn.guoxin.vc.realagent.internal.Base64Url;
import cn.guoxin.vc.realagent.internal.SdJwt;
import cn.guoxin.vc.realagent.internal.Sm3;
import com.fasterxml.jackson.databind.JsonNode;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 内层 VC 验证,issuer 公钥由 {@link VpVerifier} 传入(递归调用)。
 */
final class VcVerifier {

    private VcVerifier() {
    }

    static VCVerifyResult verifyWithIssuerKey(String vcSdJwt, String issuerPublicKey, Instant validityAt) {
        if (vcSdJwt == null || vcSdJwt.isEmpty()) {
            throw Support.err(VerifyReason.INVALID_ARGUMENT, "vc.verify", "", "empty vcSdJwt");
        }

        SdJwt.Split split;
        try {
            split = SdJwt.split(vcSdJwt);
        } catch (RuntimeException e) {
            throw Support.err(VerifyReason.MALFORMED_JWT, "vc.split", "", e.getMessage(), e);
        }

        String[] jwt;
        try {
            jwt = SdJwt.parseJwt(split.jwt());
        } catch (RuntimeException e) {
            throw Support.err(VerifyReason.MALFORMED_JWT, "vc.jwt", "", e.getMessage(), e);
        }

        JsonNode header;
        try {
            header = Support.decodeBase64UrlJson(jwt[0]);
        } catch (Exception e) {
            throw Support.err(VerifyReason.HEADER_INVALID, "vc.header", "", e.getMessage(), e);
        }
        if (!header.isObject()) {
            throw Support.err(VerifyReason.HEADER_INVALID, "vc.header", "", "header must be a JSON object");
        }
        Support.checkHeader(header, "vc+sd-jwt", "vc.header");

        JsonNode payload;
        try {
            payload = Support.decodeBase64UrlJson(jwt[1]);
        } catch (Exception e) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vc.payload", "", e.getMessage(), e);
        }
        if (!payload.isObject()) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vc.payload", "", "payload must be a JSON object");
        }

        String issuer = Support.stringField(payload, "issuer", "vc.payload", VerifyReason.PAYLOAD_INVALID);
        if (issuer.isEmpty()) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vc.payload", "issuer", "issuer missing");
        }
        String sdAlg = Support.stringField(payload, "_sd_alg", "vc.payload", VerifyReason.PAYLOAD_INVALID);
        if (!"SM3".equals(sdAlg)) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vc.payload", "_sd_alg", "expected SM3");
        }
        long issuedAt = Support.longField(payload, "iat", "vc.payload", VerifyReason.PAYLOAD_INVALID);
        String validFromStr = Support.stringField(payload, "validFrom", "vc.payload", VerifyReason.PAYLOAD_INVALID);
        String validUntilStr = Support.stringField(payload, "validUntil", "vc.payload", VerifyReason.PAYLOAD_INVALID);
        List<String> sdList = Support.stringArray(payload, "_sd", "vc.payload", VerifyReason.PAYLOAD_INVALID);

        JsonNode subjectNode = payload.get("credentialSubject");
        if (subjectNode != null && !subjectNode.isNull() && !subjectNode.isObject()) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vc.payload", "credentialSubject",
                    "credentialSubject must be a JSON object");
        }

        // VC 签发方公钥由调用方传入;header.kid 不参与派发,仅做存在性校验
        Support.verifySignature(issuerPublicKey, jwt[0] + "." + jwt[1], jwt[2], "vc.signature");

        // 校验 disclosure 摘要 + 解码合并
        Set<String> sdSet = new HashSet<>(sdList);
        Map<String, Object> subject = new LinkedHashMap<>();
        if (subjectNode != null && subjectNode.isObject()) {
            Iterator<String> names = subjectNode.fieldNames();
            while (names.hasNext()) {
                String name = names.next();
                subject.put(name, Support.toNative(subjectNode.get(name)));
            }
        }

        List<Disclosure> decoded = new ArrayList<>();
        for (String disclosure : split.disclosures()) {
            String digest = Base64Url.encode(Sm3.digest(disclosure));
            if (!sdSet.contains(digest)) {
                throw Support.err(VerifyReason.DIGEST_MISSING, "vc.disclosure", "",
                        "disclosure digest not in _sd[]");
            }
            byte[] raw;
            try {
                raw = Base64Url.decode(disclosure);
            } catch (RuntimeException e) {
                throw Support.err(VerifyReason.DISCLOSURE_INVALID, "vc.disclosure", "",
                        "bad disclosure base64url: " + e.getMessage(), e);
            }
            JsonNode arr;
            try {
                arr = Support.MAPPER.readTree(raw);
            } catch (Exception e) {
                throw Support.err(VerifyReason.DISCLOSURE_INVALID, "vc.disclosure", "",
                        "bad disclosure JSON: " + e.getMessage(), e);
            }
            if (!arr.isArray() || arr.size() < 3) {
                throw Support.err(VerifyReason.DISCLOSURE_INVALID, "vc.disclosure", "",
                        "disclosure must have >=3 elements");
            }
            String salt = arr.get(0).isTextual() ? arr.get(0).asText() : "";
            String name = arr.get(1).isTextual() ? arr.get(1).asText() : "";
            Object value = Support.toNative(arr.get(2));
            decoded.add(new Disclosure(salt, name, value, digest));
            // 合并到 subject(覆盖占位 {"...":digest})
            subject.put(name, value);
        }

        // 有效期(opt-in)
        if (validityAt != null) {
            checkValidity(validFromStr, validUntilStr, validityAt);
        }

        // 解析 validFrom/validUntil(空字符串 -> null;格式错误 -> 失败)
        Instant validFrom = Support.parseOptionalRfc3339(validFromStr, "validFrom");
        Instant validUntil = Support.parseOptionalRfc3339(validUntilStr, "validUntil");

        // 强制状态校验:0/2 通过,1 吊销,3 过期,其他/查询失败 fail-closed
        CredentialStatusVerifier.check(payload);

        return new VCVerifyResult(issuer, Support.optionalInstant(issuedAt),
                validFrom, validUntil, decoded, subject);
    }

    /** 校验 now 是否落在 [validFrom, validUntil] 闭区间。 */
    private static void checkValidity(String fromStr, String untilStr, Instant now) {
        Instant from = Support.parseOptionalRfc3339(fromStr, "validFrom");
        Instant until = Support.parseOptionalRfc3339(untilStr, "validUntil");
        if (from != null && now.isBefore(from)) {
            throw Support.err(VerifyReason.VALIDITY_OUT_OF_RANGE, "vc.validity", "validFrom",
                    "VC not yet valid");
        }
        if (until != null && now.isAfter(until)) {
            throw Support.err(VerifyReason.VALIDITY_OUT_OF_RANGE, "vc.validity", "validUntil",
                    "VC expired");
        }
    }
}
