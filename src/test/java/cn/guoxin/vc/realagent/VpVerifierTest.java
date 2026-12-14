package cn.guoxin.vc.realagent;

import cn.guoxin.vc.realagent.internal.Base64Url;
import cn.guoxin.vc.realagent.internal.Sm2;
import cn.guoxin.vc.realagent.internal.Sm3;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class VpVerifierTest {

    private static final ObjectMapper M = new ObjectMapper();
    private static final String VC_DATA_PREFIX = "data:application/vc+sd-jwt,";
    private static final String VALID_FROM = "2026-01-01T00:00:00Z";
    private static final String VALID_UNTIL = "2027-01-01T00:00:00Z";
    private static final long VP_IAT = Instant.parse("2026-06-01T00:00:00Z").getEpochSecond();
    private static final long VP_EXP = Instant.parse("2026-12-01T00:00:00Z").getEpochSecond();
    private static final Instant NOW = Instant.parse("2026-07-01T00:00:00Z");

    private final KeyPair issuerKeyPair = Sm2.generateKeyPair();
    private final KeyPair holderKeyPair = Sm2.generateKeyPair();
    private final String issuerPrivateKey = Sm2.privateKeyToHex(issuerKeyPair.getPrivate());
    private final String issuerPublicKey = Sm2.publicKeyToHex(issuerKeyPair.getPublic());
    private final String holderPrivateKey = Sm2.privateKeyToHex(holderKeyPair.getPrivate());
    private final String holderPublicKey = Sm2.publicKeyToHex(holderKeyPair.getPublic());

    private static StatusServer statusServer;

    @BeforeAll
    static void startStatusServer() throws Exception {
        statusServer = StatusServer.start();
    }

    @AfterAll
    static void stopStatusServer() {
        statusServer.close();
    }

    @Test
    void verifySucceedsWithAllChecks() throws Exception {
        String vp = makeVp(makeVc(holderPublicKey), holderPublicKey, holderPrivateKey,
                holderPublicKey, "n1", "verifier", VP_IAT, VP_EXP);

        VPVerifyResult res = VpVerifier.verify(vp, issuerPublicKey,
                Option.nonce("n1"), Option.aud("verifier"), Option.validityAt(NOW));

        assertAll(
                () -> assertEquals(holderPublicKey, res.getHolder()),
                () -> assertEquals("n1", res.getNonce()),
                () -> assertEquals("verifier", res.getAud()),
                () -> assertEquals(Instant.ofEpochSecond(VP_IAT), res.getIssuedAt()),
                () -> assertEquals(Instant.ofEpochSecond(VP_EXP), res.getExpiresAt()),
                () -> assertEquals(1, res.getDisclosures().size()),
                () -> assertEquals("id", res.getDisclosures().get(0).getClaimName()),
                () -> assertEquals("did:gxdid:test-issuer", res.getInnerVC().getIssuer()),
                () -> assertEquals(holderPublicKey, res.getInnerVC().getCredentialSubject().get("id")),
                () -> assertEquals("test001", res.getInnerVC().getCredentialSubject().get("agentName")),
                () -> assertEquals("11111111", res.getInnerVC().getCredentialSubject().get("linkedPerson")),
                () -> assertEquals(1, res.getInnerVC().getDisclosures().size()),
                () -> assertEquals(Instant.parse(VALID_FROM), res.getInnerVC().getValidFrom()),
                () -> assertEquals(Instant.parse(VALID_UNTIL), res.getInnerVC().getValidUntil())
        );
    }

    @Test
    void nonceMismatchFails() throws Exception {
        String vp = makeVp(makeVc(holderPublicKey), holderPublicKey, holderPrivateKey,
                holderPublicKey, "n1", "verifier", VP_IAT, VP_EXP);

        VerifyException ex = assertThrows(VerifyException.class, () -> VpVerifier.verify(
                vp, issuerPublicKey, Option.nonce("wrong")));
        assertEquals(VerifyReason.NONCE_MISMATCH, ex.getReason());
        assertEquals("vp.payload", ex.getStage());
        assertEquals("nonce", ex.getField());
    }

    @Test
    void audMismatchFails() throws Exception {
        String vp = makeVp(makeVc(holderPublicKey), holderPublicKey, holderPrivateKey,
                holderPublicKey, "n1", "verifier", VP_IAT, VP_EXP);

        VerifyException ex = assertThrows(VerifyException.class, () -> VpVerifier.verify(
                vp, issuerPublicKey, Option.aud("someone-else")));
        assertEquals(VerifyReason.AUD_MISMATCH, ex.getReason());
    }

    @Test
    void wrongHolderSignatureFails() throws Exception {
        KeyPair attacker = Sm2.generateKeyPair();
        String attackerPrivateKey = Sm2.privateKeyToHex(attacker.getPrivate());
        // header.kid 指向真实 holder 公钥,但用攻击者私钥签名
        String vp = makeVp(makeVc(holderPublicKey), holderPublicKey, attackerPrivateKey,
                holderPublicKey, "n1", "verifier", VP_IAT, VP_EXP);

        VerifyException ex = assertThrows(VerifyException.class,
                () -> VpVerifier.verify(vp, issuerPublicKey));
        assertEquals(VerifyReason.SIG_INVALID, ex.getReason());
        assertEquals("vp.signature", ex.getStage());
    }

    @Test
    void holderMismatchFails() throws Exception {
        // VC.subject.id 与 VP.holder 不一致
        String vp = makeVp(makeVc("did:gxdid:someone-else"), holderPublicKey, holderPrivateKey,
                holderPublicKey, "n1", "verifier", VP_IAT, VP_EXP);

        VerifyException ex = assertThrows(VerifyException.class,
                () -> VpVerifier.verify(vp, issuerPublicKey));
        assertEquals(VerifyReason.HOLDER_MISMATCH, ex.getReason());
        assertEquals("vp.cross-check", ex.getStage());
    }

    @Test
    void expiredVcFails() throws Exception {
        // VC 提前到期(2026-09-01),VP 本身仍在有效期内(exp=2026-12-01)
        String vp = makeVp(makeVc(holderPublicKey, VALID_FROM, "2026-09-01T00:00:00Z"),
                holderPublicKey, holderPrivateKey, holderPublicKey,
                "n1", "verifier", VP_IAT, VP_EXP);

        VerifyException ex = assertThrows(VerifyException.class, () -> VpVerifier.verify(
                vp, issuerPublicKey, Option.validityAt(Instant.parse("2026-10-01T00:00:00Z"))));
        assertEquals(VerifyReason.VALIDITY_OUT_OF_RANGE, ex.getReason());
        assertEquals("vc.validity", ex.getStage());
    }

    @Test
    void revokedInnerVcFailsEndToEnd() throws Exception {
        String vp = makeVp(makeVc(holderPublicKey, VALID_FROM, VALID_UNTIL, statusUrl("/status/1")),
                holderPublicKey, holderPrivateKey, holderPublicKey,
                "n1", "verifier", VP_IAT, VP_EXP);

        VerifyException ex = assertThrows(VerifyException.class,
                () -> VpVerifier.verify(vp, issuerPublicKey));
        assertEquals(VerifyReason.CREDENTIAL_REVOKED, ex.getReason());
        assertEquals("vc.status", ex.getStage());
        assertEquals("credentialStatus", ex.getField());
    }

    @Test
    void expiredByStatusPassesEndToEnd() throws Exception {
        String vp = makeVp(makeVc(holderPublicKey, VALID_FROM, VALID_UNTIL, statusUrl("/status/3")),
                holderPublicKey, holderPrivateKey, holderPublicKey,
                "n1", "verifier", VP_IAT, VP_EXP);

        VPVerifyResult res = VpVerifier.verify(vp, issuerPublicKey);
        assertEquals(holderPublicKey, res.getInnerVC().getCredentialSubject().get("id"));
    }

    @Test
    void expiringSoonStatusPassesEndToEnd() throws Exception {
        String vp = makeVp(makeVc(holderPublicKey, VALID_FROM, VALID_UNTIL, statusUrl("/status/2")),
                holderPublicKey, holderPrivateKey, holderPublicKey,
                "n1", "verifier", VP_IAT, VP_EXP);

        VPVerifyResult res = VpVerifier.verify(vp, issuerPublicKey);
        assertEquals(holderPublicKey, res.getInnerVC().getCredentialSubject().get("id"));
    }

    @Test
    void missingCredentialStatusFailsEndToEnd() throws Exception {
        String vp = makeVp(makeVc(holderPublicKey, VALID_FROM, VALID_UNTIL, null),
                holderPublicKey, holderPrivateKey, holderPublicKey,
                "n1", "verifier", VP_IAT, VP_EXP);

        VerifyException ex = assertThrows(VerifyException.class,
                () -> VpVerifier.verify(vp, issuerPublicKey));
        assertEquals(VerifyReason.CREDENTIAL_STATUS_INVALID, ex.getReason());
        assertEquals("vc.status", ex.getStage());
    }

    @Test
    void statusServiceFailureFailsEndToEnd() throws Exception {
        String vp = makeVp(makeVc(holderPublicKey, VALID_FROM, VALID_UNTIL,
                        statusUrl("/status/http500")),
                holderPublicKey, holderPrivateKey, holderPublicKey,
                "n1", "verifier", VP_IAT, VP_EXP);

        VerifyException ex = assertThrows(VerifyException.class,
                () -> VpVerifier.verify(vp, issuerPublicKey));
        assertEquals(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, ex.getReason());
    }

    @Test
    void vpExpOutsideVcWindowFails() throws Exception {
        long lateExp = Instant.parse("2027-06-01T00:00:00Z").getEpochSecond();
        String vp = makeVp(makeVc(holderPublicKey), holderPublicKey, holderPrivateKey,
                holderPublicKey, "n1", "verifier", VP_IAT, lateExp);

        VerifyException ex = assertThrows(VerifyException.class, () -> VpVerifier.verify(
                vp, issuerPublicKey, Option.validityAt(NOW)));
        assertEquals(VerifyReason.VALIDITY_WINDOW_CONFLICT, ex.getReason());
        assertEquals("vp.cross-check", ex.getStage());
        assertEquals("exp", ex.getField());
    }

    @Test
    void malformedVpFails() {
        VerifyException ex = assertThrows(VerifyException.class,
                () -> VpVerifier.verify("not-a-jwt", issuerPublicKey));
        assertEquals(VerifyReason.MALFORMED_JWT, ex.getReason());
    }

    @Test
    void missingIssuerKeyFails() {
        VerifyException ex = assertThrows(VerifyException.class,
                () -> VpVerifier.verify("not-a-jwt", (String) null));
        assertEquals(VerifyReason.INVALID_ARGUMENT, ex.getReason());
        assertEquals("vp.verify", ex.getStage());
        assertEquals("issuerPublicKey", ex.getField());
    }

    @Test
    void blankIssuerKeyFails() {
        VerifyException ex = assertThrows(VerifyException.class,
                () -> VpVerifier.verify("not-a-jwt", "   "));
        assertEquals(VerifyReason.INVALID_ARGUMENT, ex.getReason());
        assertEquals("issuerPublicKey", ex.getField());
    }

    // ===== 测试数据构造(仅测试用,不属于 SDK 的出示能力) =====

    private String makeVc(String subjectId) throws Exception {
        return makeVc(subjectId, VALID_FROM, VALID_UNTIL, statusUrl("/status/0"));
    }

    private String makeVc(String subjectId, String validFrom, String validUntil) throws Exception {
        return makeVc(subjectId, validFrom, validUntil, statusUrl("/status/0"));
    }

    private String makeVc(String subjectId, String validFrom, String validUntil,
                          JsonNode credentialStatus) throws Exception {
        String linkedDisclosure = disclosure("salt-linked", "linkedPerson", "11111111");
        String digest = Base64Url.encode(Sm3.digest(linkedDisclosure));

        ObjectNode payload = M.createObjectNode();
        payload.put("issuer", "did:gxdid:test-issuer");
        payload.put("iat", 1700000000L);
        payload.put("validFrom", validFrom);
        payload.put("validUntil", validUntil);
        if (credentialStatus != null) {
            payload.set("credentialStatus", credentialStatus);
        }
        ObjectNode subject = M.createObjectNode();
        subject.put("id", subjectId);
        subject.put("agentName", "test001");
        payload.set("credentialSubject", subject);
        // VC 的 disclosure digest 放在 payload 顶层 _sd
        payload.putArray("_sd").add(digest);
        payload.put("_sd_alg", "SM3");

        String jwt = signJwt(header("vc+sd-jwt", "did:gxdid:test-issuer"), payload, issuerPrivateKey);
        return jwt + "~" + linkedDisclosure;
    }

    private static TextNode statusUrl(String path) {
        return TextNode.valueOf(statusServer.url(path));
    }

    private String makeVp(String vcSdJwt,
                          String holderClaimId,
                          String signingPrivateKey,
                          String signingKid,
                          String nonce,
                          String aud,
                          long iat,
                          long exp) throws Exception {
        String vpDisclosure = disclosure("salt-vp", "id", VC_DATA_PREFIX + vcSdJwt);
        String digest = Base64Url.encode(Sm3.digest(vpDisclosure));

        ObjectNode payload = M.createObjectNode();
        payload.put("type", "VerifiablePresentation");
        payload.put("holder", holderClaimId);
        ObjectNode envelopedVc = M.createObjectNode();
        envelopedVc.putArray("_sd").add(digest);
        payload.putArray("verifiableCredential").add(envelopedVc);
        payload.put("_sd_alg", "SM3");
        payload.put("nonce", nonce);
        payload.put("aud", aud);
        payload.put("iat", iat);
        payload.put("exp", exp);

        String jwt = signJwt(header("vp+sd-jwt", signingKid), payload, signingPrivateKey);
        return jwt + "~" + vpDisclosure;
    }

    private static String signJwt(ObjectNode header, ObjectNode payload, String privateKeyHex) throws Exception {
        String headerB64 = b64Json(header);
        String payloadB64 = b64Json(payload);
        String signingInput = headerB64 + "." + payloadB64;
        byte[] signature = Sm2.sign(Sm2.privateKeyFromHex(privateKeyHex), signingInput);
        return signingInput + "." + Base64Url.encode(signature);
    }

    private static String disclosure(String salt, String claimName, String value) throws Exception {
        ArrayNode arr = M.createArrayNode();
        arr.add(salt);
        arr.add(claimName);
        arr.add(value);
        return Base64Url.encode(M.writeValueAsBytes(arr));
    }

    private static ObjectNode header(String typ, String kid) {
        ObjectNode header = M.createObjectNode();
        header.put("alg", "SM2");
        header.put("typ", typ);
        header.put("kid", kid);
        return header;
    }

    private static String b64Json(JsonNode node) throws Exception {
        return Base64Url.encode(M.writeValueAsBytes(node));
    }
}
