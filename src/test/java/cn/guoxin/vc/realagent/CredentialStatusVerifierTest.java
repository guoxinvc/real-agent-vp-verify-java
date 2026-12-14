package cn.guoxin.vc.realagent;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.BooleanNode;
import com.fasterxml.jackson.databind.node.IntNode;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CredentialStatusVerifierTest {

    private static final ObjectMapper M = new ObjectMapper();
    private static StatusServer server;

    @BeforeAll
    static void startServer() throws IOException {
        server = StatusServer.start();
    }

    @AfterAll
    static void stopServer() {
        server.close();
    }

    @Test
    void normalStatusPasses() {
        checkSucceeds(url(server.url("/status/0")));
    }

    @Test
    void expiringSoonTreatsAsNormal() {
        checkSucceeds(url(server.url("/status/2")));
    }

    @Test
    void revokedStatusFails() {
        assertReason(VerifyReason.CREDENTIAL_REVOKED, url(server.url("/status/1")));
    }

    @Test
    void expiredStatusPasses() {
        checkSucceeds(url(server.url("/status/3")));
    }

    @Test
    void endpointCodeNonZeroFails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, url(server.url("/status/code1")));
    }

    @Test
    void endpointHttp500Fails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, url(server.url("/status/http500")));
    }

    @Test
    void endpointMalformedJsonFails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, url(server.url("/status/badjson")));
    }

    @Test
    void endpointDataNullFails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, url(server.url("/status/data-null")));
    }

    @Test
    void endpointStatusMissingFails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, url(server.url("/status/no-status")));
    }

    @Test
    void endpointStatusStringFails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, url(server.url("/status/status-string")));
    }

    @Test
    void endpointUnknownStatusFails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, url(server.url("/status/unknown")));
    }

    @Test
    void redirectNotFollowedFails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, url(server.url("/status/redirect")));
    }

    @Test
    void bodyTooLargeFails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, url(server.url("/status/large")));
    }

    @Test
    void missingCredentialStatusFails() {
        VerifyException ex = checkFails(null);
        assertEquals(VerifyReason.CREDENTIAL_STATUS_INVALID, ex.getReason());
        assertTrue(ex.getMessage().contains("credentialStatus missing"));
    }

    @Test
    void nullCredentialStatusFails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_INVALID, NullNode.getInstance());
    }

    @Test
    void wrongJsonTypeFails() {
        assertReason(VerifyReason.CREDENTIAL_STATUS_INVALID, IntNode.valueOf(123));
        assertReason(VerifyReason.CREDENTIAL_STATUS_INVALID, BooleanNode.TRUE);
        assertReason(VerifyReason.CREDENTIAL_STATUS_INVALID, M.createArrayNode());
    }

    @Test
    void objectFormWithIdAccepted() {
        ObjectNode status = M.createObjectNode();
        status.put("id", server.url("/status/0"));
        status.put("type", "SomeStatusType");
        checkSucceeds(status);
    }

    @Test
    void objectFormMissingIdFails() {
        ObjectNode status = M.createObjectNode();
        status.put("type", "SomeStatusType");
        assertReason(VerifyReason.CREDENTIAL_STATUS_INVALID, status);
    }

    @Test
    void relativeUrlRejected() {
        assertInvalidUrl("/status/0");
    }

    @Test
    void httpNonLoopbackRejected() {
        assertInvalidUrl("http://example.com/status/0");
    }

    @Test
    void userinfoRejected() {
        assertInvalidUrl("https://user:pass@relay.guoxinvc.cn/api/relay/vc/status/x");
    }

    @Test
    void fragmentRejected() {
        assertInvalidUrl("https://relay.guoxinvc.cn/api/relay/vc/status/x#frag");
    }

    @Test
    void nonHttpsSchemeRejected() {
        assertInvalidUrl("ftp://relay.guoxinvc.cn/api/relay/vc/status/x");
    }

    @Test
    void tooLongUrlRejected() {
        assertInvalidUrl("https://relay.guoxinvc.cn/" + "a".repeat(2048));
    }

    @Test
    void validHttpsUrlAccepted() {
        CredentialStatusVerifier.parseUrl(
                TextNode.valueOf("https://relay.guoxinvc.cn/api/relay/vc/status/x"));
    }

    @Test
    void loopbackHttpAccepted() {
        CredentialStatusVerifier.parseUrl(TextNode.valueOf(server.url("/status/0")));
    }

    private static void checkSucceeds(JsonNode credentialStatus) {
        CredentialStatusVerifier.check(payload(credentialStatus));
    }

    private static VerifyException checkFails(JsonNode credentialStatus) {
        return assertThrows(VerifyException.class,
                () -> CredentialStatusVerifier.check(payload(credentialStatus)));
    }

    private static void assertReason(VerifyReason reason, JsonNode credentialStatus) {
        VerifyException ex = checkFails(credentialStatus);
        assertEquals(reason, ex.getReason());
        assertEquals("vc.status", ex.getStage());
        assertEquals("credentialStatus", ex.getField());
    }

    private static void assertInvalidUrl(String raw) {
        VerifyException ex = assertThrows(VerifyException.class,
                () -> CredentialStatusVerifier.parseUrl(TextNode.valueOf(raw)));
        assertEquals(VerifyReason.CREDENTIAL_STATUS_INVALID, ex.getReason());
    }

    private static ObjectNode payload(JsonNode credentialStatus) {
        ObjectNode payload = M.createObjectNode();
        if (credentialStatus != null) {
            payload.set("credentialStatus", credentialStatus);
        }
        return payload;
    }

    private static TextNode url(String value) {
        return TextNode.valueOf(value);
    }
}
