package cn.guoxin.vc.realagent;

import cn.guoxin.vc.realagent.internal.Base64Url;
import cn.guoxin.vc.realagent.internal.Sm2;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;

/** 包内共用工具:错误构造、字段读取、header 校验、签名校验、时间解析。 */
final class Support {

    static final ObjectMapper MAPPER = new ObjectMapper();

    private Support() {
    }

    static VerifyException err(VerifyReason reason, String stage, String field, String message) {
        return new VerifyException(reason, stage, field, message, null);
    }

    static VerifyException err(VerifyReason reason, String stage, String field, String message, Throwable cause) {
        return new VerifyException(reason, stage, field, message, cause);
    }

    static JsonNode decodeBase64UrlJson(String b64) throws Exception {
        return MAPPER.readTree(Base64Url.decode(b64));
    }

    static String text(JsonNode node, String field) {
        if (node == null) {
            return "";
        }
        JsonNode value = node.get(field);
        return value != null && value.isTextual() ? value.asText() : "";
    }

    static String stringField(JsonNode payload, String field, String stage, VerifyReason reason) {
        JsonNode value = payload.get(field);
        if (value == null || value.isNull()) {
            return "";
        }
        if (!value.isTextual()) {
            throw err(reason, stage, field, "expected string");
        }
        return value.asText();
    }

    static long longField(JsonNode payload, String field, String stage, VerifyReason reason) {
        JsonNode value = payload.get(field);
        if (value == null || value.isNull()) {
            return 0;
        }
        if (!value.isIntegralNumber()) {
            throw err(reason, stage, field, "expected integer");
        }
        return value.asLong();
    }

    static List<String> stringArray(JsonNode node, String field, String stage, VerifyReason reason) {
        JsonNode value = node == null ? null : node.get(field);
        List<String> out = new ArrayList<>();
        if (value == null || value.isNull()) {
            return out;
        }
        if (!value.isArray()) {
            throw err(reason, stage, field, "expected array");
        }
        for (JsonNode element : value) {
            if (!element.isTextual()) {
                throw err(reason, stage, field, "expected string array");
            }
            out.add(element.asText());
        }
        return out;
    }

    /** 校验 SD-JWT header:alg=SM2、typ 匹配、kid 非空。 */
    static void checkHeader(JsonNode header, String expectedTyp, String stage) {
        String alg = text(header, "alg");
        if (!"SM2".equals(alg)) {
            throw err(VerifyReason.HEADER_INVALID, stage, "", "alg must be SM2, got \"" + alg + "\"");
        }
        String typ = text(header, "typ");
        if (!expectedTyp.equals(typ)) {
            throw err(VerifyReason.HEADER_INVALID, stage, "", "typ must be " + expectedTyp + ", got \"" + typ + "\"");
        }
        if (text(header, "kid").isEmpty()) {
            throw err(VerifyReason.HEADER_INVALID, stage, "", "kid must be non-empty");
        }
    }

    /** 用未压缩 SM2 公钥 hex 校验 JWT 签名;失败统一映射为 SigInvalid。 */
    static void verifySignature(String publicKeyHex, String signingInput, String signatureB64, String stage) {
        byte[] signature;
        try {
            signature = Base64Url.decode(signatureB64);
        } catch (RuntimeException e) {
            throw err(VerifyReason.MALFORMED_JWT, stage, "", "bad sig base64url", e);
        }
        boolean ok;
        try {
            ok = Sm2.verify(publicKeyHex, signingInput, signature);
        } catch (RuntimeException e) {
            throw err(VerifyReason.SIG_INVALID, stage, "", "SM2 verify failed", e);
        }
        if (!ok) {
            throw err(VerifyReason.SIG_INVALID, stage, "", "SM2 verify failed");
        }
    }

    /** JsonNode -> Java 原生类型(String/Number/Boolean/List/Map)。 */
    static Object toNative(JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        return MAPPER.convertValue(node, Object.class);
    }

    /** UNIX 秒 -> Instant;0 视为缺失返回 null。 */
    static Instant optionalInstant(long unixSeconds) {
        return unixSeconds == 0 ? null : Instant.ofEpochSecond(unixSeconds);
    }

    /** 解析 RFC 3339;空字符串返回 null,格式非法抛 PayloadInvalid。 */
    static Instant parseOptionalRfc3339(String value, String field) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException e) {
            throw err(VerifyReason.PAYLOAD_INVALID, "vc.validity", field, "bad RFC3339: " + e.getMessage(), e);
        }
    }
}
