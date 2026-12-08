package cn.guoxin.vc.realagent;

import cn.guoxin.vc.realagent.internal.Base64Url;
import cn.guoxin.vc.realagent.internal.SdJwt;
import cn.guoxin.vc.realagent.internal.Sm3;
import com.fasterxml.jackson.databind.JsonNode;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * VP (Verifiable Presentation) 端到端验证 SDK。
 *
 * <p>签名验证策略:
 * <ul>
 *   <li>VP 签名:JWT header.kid 就是 holder 的未压缩 SM2 公钥 hex</li>
 *   <li>内层 VC 签名:使用调用方传入的 issuer 公钥</li>
 * </ul>
 *
 * <p>本 SDK 只做验证,不提供出示。
 */
public final class VpVerifier {

    private static final String VC_DATA_URI_PREFIX = "data:application/vc+sd-jwt,";

    private VpVerifier() {
    }

    /**
     * 端到端验证 VP(包含递归验证内层 VC + 所有交叉校验)。
     *
     * @param vpSdJwt         待验证的 VP 原文({@code vpJwt~vpDisclosure...})
     * @param issuerPublicKey 签发方当前配置的 issuer 公钥,必填
     *                        (未压缩 SM2 公钥 hex,130 字符 {@code 04} 前缀;也接受 128 字符裸 X||Y)
     * @param options         可选参数:{@link Option#nonce} / {@link Option#aud} / {@link Option#validityAt}
     * @return 验证成功后的结构化结果
     * @throws VerifyException 验证失败,携带 reason / stage / field
     */
    public static VPVerifyResult verify(String vpSdJwt, String issuerPublicKey, Option... options) {
        if (issuerPublicKey == null || issuerPublicKey.isBlank()) {
            throw Support.err(VerifyReason.INVALID_ARGUMENT, "vp.verify", "issuerPublicKey",
                    "empty issuerPublicKey");
        }
        return verifyWithIssuerKey(vpSdJwt, issuerPublicKey, options);
    }

    /** 内部验证入口:issuer 公钥由 {@link #verify} 校验后传入。 */
    private static VPVerifyResult verifyWithIssuerKey(String vpSdJwt, String issuerPublicKey,
                                                     Option... options) {
        String expectedNonce = null;
        String expectedAud = null;
        Instant validityAt = null;
        if (options != null) {
            for (Option option : options) {
                if (option == null) {
                    continue;
                }
                if (option.nonce != null) {
                    expectedNonce = option.nonce;
                }
                if (option.aud != null) {
                    expectedAud = option.aud;
                }
                if (option.validityAt != null) {
                    validityAt = option.validityAt;
                }
            }
        }

        if (vpSdJwt == null || vpSdJwt.isEmpty()) {
            throw Support.err(VerifyReason.INVALID_ARGUMENT, "vp.verify", "", "empty vpSdJwt");
        }

        SdJwt.Split split;
        try {
            split = SdJwt.split(vpSdJwt);
        } catch (RuntimeException e) {
            throw Support.err(VerifyReason.MALFORMED_JWT, "vp.split", "", e.getMessage(), e);
        }

        String[] jwt;
        try {
            jwt = SdJwt.parseJwt(split.jwt());
        } catch (RuntimeException e) {
            throw Support.err(VerifyReason.MALFORMED_JWT, "vp.jwt", "", e.getMessage(), e);
        }

        JsonNode header;
        try {
            header = Support.decodeBase64UrlJson(jwt[0]);
        } catch (Exception e) {
            throw Support.err(VerifyReason.HEADER_INVALID, "vp.header", "", e.getMessage(), e);
        }
        if (!header.isObject()) {
            throw Support.err(VerifyReason.HEADER_INVALID, "vp.header", "", "header must be a JSON object");
        }
        Support.checkHeader(header, "vp+sd-jwt", "vp.header");

        JsonNode payload;
        try {
            payload = Support.decodeBase64UrlJson(jwt[1]);
        } catch (Exception e) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vp.payload", "", e.getMessage(), e);
        }
        if (!payload.isObject()) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vp.payload", "", "payload must be a JSON object");
        }

        // 先完成所有字段的类型校验(对齐 Go 的 json.Unmarshal 行为)
        String sdAlg = Support.stringField(payload, "_sd_alg", "vp.payload", VerifyReason.PAYLOAD_INVALID);
        String type = Support.stringField(payload, "type", "vp.payload", VerifyReason.PAYLOAD_INVALID);
        String holder = Support.stringField(payload, "holder", "vp.payload", VerifyReason.PAYLOAD_INVALID);
        String nonce = Support.stringField(payload, "nonce", "vp.payload", VerifyReason.PAYLOAD_INVALID);
        String aud = Support.stringField(payload, "aud", "vp.payload", VerifyReason.PAYLOAD_INVALID);
        long issuedAt = Support.longField(payload, "iat", "vp.payload", VerifyReason.PAYLOAD_INVALID);
        long expiresAt = Support.longField(payload, "exp", "vp.payload", VerifyReason.PAYLOAD_INVALID);
        List<String> topLevelSd = Support.stringArray(payload, "_sd", "vp.payload", VerifyReason.PAYLOAD_INVALID);
        List<List<String>> credentialSd = parseVerifiableCredential(payload);

        if (!"SM3".equals(sdAlg)) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vp.payload", "_sd_alg", "expected SM3");
        }
        if (!"VerifiablePresentation".equals(type)) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vp.payload", "type", "expected VerifiablePresentation");
        }
        if (holder.isEmpty()) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vp.payload", "holder", "missing holder");
        }

        // VP 签名验证:holder 公钥直接取自 header.kid(本身就是未压缩 SM2 公钥 hex)
        String holderPubHex = Support.text(header, "kid");
        Support.verifySignature(holderPubHex, jwt[0] + "." + jwt[1], jwt[2], "vp.signature");

        // opt-in: nonce / aud / iat / exp
        if (expectedNonce != null && !expectedNonce.isEmpty() && !nonce.equals(expectedNonce)) {
            throw Support.err(VerifyReason.NONCE_MISMATCH, "vp.payload", "nonce", "mismatch");
        }
        if (expectedAud != null && !expectedAud.isEmpty() && !aud.equals(expectedAud)) {
            throw Support.err(VerifyReason.AUD_MISMATCH, "vp.payload", "aud", "mismatch");
        }
        if (validityAt != null) {
            if (issuedAt > 0 && validityAt.isBefore(Instant.ofEpochSecond(issuedAt))) {
                throw Support.err(VerifyReason.VALIDITY_OUT_OF_RANGE, "vp.payload", "iat",
                        "VP not yet valid (iat)");
            }
            if (expiresAt > 0 && validityAt.isAfter(Instant.ofEpochSecond(expiresAt))) {
                throw Support.err(VerifyReason.VALIDITY_OUT_OF_RANGE, "vp.payload", "exp", "VP expired");
            }
        }

        // disclosure 摘要 + 解码
        // 合法 digest 集合 = 顶层 _sd ∪ 每个 verifiableCredential[i]._sd
        Set<String> sdSet = new HashSet<>(topLevelSd);
        for (List<String> sds : credentialSd) {
            sdSet.addAll(sds);
        }

        String innerVcSdJwt = null;
        List<Disclosure> decoded = new ArrayList<>();
        for (String disclosure : split.disclosures()) {
            String digest = Base64Url.encode(Sm3.digest(disclosure));
            if (!sdSet.contains(digest)) {
                throw Support.err(VerifyReason.DIGEST_MISSING, "vp.disclosure", "", "digest not in _sd[]");
            }
            byte[] raw;
            try {
                raw = Base64Url.decode(disclosure);
            } catch (RuntimeException e) {
                throw Support.err(VerifyReason.DISCLOSURE_INVALID, "vp.disclosure", "",
                        "bad disclosure base64url", e);
            }
            JsonNode arr;
            try {
                arr = Support.MAPPER.readTree(raw);
            } catch (Exception e) {
                throw Support.err(VerifyReason.DISCLOSURE_INVALID, "vp.disclosure", "", "bad disclosure JSON", e);
            }
            if (!arr.isArray() || arr.size() != 3) {
                throw Support.err(VerifyReason.DISCLOSURE_INVALID, "vp.disclosure", "",
                        "VP disclosure must be 3-element array");
            }
            String salt = arr.get(0).isTextual() ? arr.get(0).asText() : "";
            String name = arr.get(1).isTextual() ? arr.get(1).asText() : "";
            String valueStr = arr.get(2).isTextual() ? arr.get(2).asText() : "";
            decoded.add(new Disclosure(salt, name, valueStr, digest));

            // VP disclosure 第 3 元素必须是 "data:application/vc+sd-jwt,<VC>"
            if (!"id".equals(name)
                    || valueStr.length() <= VC_DATA_URI_PREFIX.length()
                    || !valueStr.startsWith(VC_DATA_URI_PREFIX)) {
                throw Support.err(VerifyReason.DISCLOSURE_INVALID, "vp.disclosure", "",
                        "VP disclosure must wrap VC with data:application/vc+sd-jwt, prefix");
            }
            innerVcSdJwt = valueStr.substring(VC_DATA_URI_PREFIX.length());
        }
        if (innerVcSdJwt == null || innerVcSdJwt.isEmpty()) {
            throw Support.err(VerifyReason.DISCLOSURE_INVALID, "vp.disclosure", "",
                    "no inner VC disclosure found");
        }

        // 递归验证内层 VC(沿用相同时间点校验有效期)
        VCVerifyResult innerVc = VcVerifier.verifyWithIssuerKey(innerVcSdJwt, issuerPublicKey, validityAt);

        // 交叉校验:VP.iat/exp ∈ [VC.validFrom, VC.validUntil] 闭区间
        if (validityAt != null) {
            crossCheckTimeWindow(issuedAt, expiresAt, innerVc);
        }

        // holder 绑定
        Object subjectId = innerVc.getCredentialSubject().get("id");
        String credentialSubjectId = subjectId instanceof String ? (String) subjectId : "";
        if (!credentialSubjectId.equals(holder)) {
            throw Support.err(VerifyReason.HOLDER_MISMATCH, "vp.cross-check", "holder",
                    "VP.holder=\"" + holder + "\" but inner VC subject.id=\"" + credentialSubjectId + "\"");
        }

        return new VPVerifyResult(holder, nonce, aud,
                Support.optionalInstant(issuedAt), Support.optionalInstant(expiresAt),
                decoded, innerVc);
    }

    /** 解析 verifiableCredential 数组,只提取每个元素的 _sd(其余字段忽略)。 */
    private static List<List<String>> parseVerifiableCredential(JsonNode payload) {
        JsonNode vcs = payload.get("verifiableCredential");
        List<List<String>> out = new ArrayList<>();
        if (vcs == null || vcs.isNull()) {
            return out;
        }
        if (!vcs.isArray()) {
            throw Support.err(VerifyReason.PAYLOAD_INVALID, "vp.payload", "verifiableCredential",
                    "verifiableCredential must be an array");
        }
        for (JsonNode vc : vcs) {
            if (!vc.isObject()) {
                throw Support.err(VerifyReason.PAYLOAD_INVALID, "vp.payload", "verifiableCredential",
                        "verifiableCredential entries must be objects");
            }
            out.add(Support.stringArray(vc, "_sd", "vp.payload", VerifyReason.PAYLOAD_INVALID));
        }
        return out;
    }

    /** VP.iat/exp 必须落在 [VC.validFrom, VC.validUntil] 闭区间内。 */
    private static void crossCheckTimeWindow(long issuedAt, long expiresAt, VCVerifyResult innerVc) {
        if (innerVc.getValidFrom() != null && issuedAt > 0
                && Instant.ofEpochSecond(issuedAt).isBefore(innerVc.getValidFrom())) {
            throw Support.err(VerifyReason.VALIDITY_WINDOW_CONFLICT, "vp.cross-check", "iat",
                    "VP.iat < VC.validFrom");
        }
        if (innerVc.getValidUntil() != null && expiresAt > 0
                && Instant.ofEpochSecond(expiresAt).isAfter(innerVc.getValidUntil())) {
            throw Support.err(VerifyReason.VALIDITY_WINDOW_CONFLICT, "vp.cross-check", "exp",
                    "VP.exp > VC.validUntil");
        }
    }
}
