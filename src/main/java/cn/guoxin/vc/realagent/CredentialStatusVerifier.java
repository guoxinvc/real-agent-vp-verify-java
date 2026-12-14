package cn.guoxin.vc.realagent;

import com.fasterxml.jackson.databind.JsonNode;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.Flow;

/**
 * 强制校验内层 VC payload 的 {@code credentialStatus} 状态接口。
 *
 * <p>状态语义: 0=正常, 1=已吊销, 3=已过期, 2=即将过期。状态接口只负责吊销:
 * 0/2/3 均视为通过(过期由本地 validFrom/validUntil 校验负责); 1 以及任何查询失败均 fail-closed。</p>
 */
final class CredentialStatusVerifier {

    static final int STATUS_NORMAL = 0;
    static final int STATUS_REVOKED = 1;
    static final int STATUS_EXPIRING_SOON = 2;
    static final int STATUS_EXPIRED = 3;

    private static final String STAGE = "vc.status";
    private static final String FIELD = "credentialStatus";
    private static final int MAX_URL_LENGTH = 2048;
    private static final int MAX_BODY_BYTES = 64 * 1024;
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(2);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(5);

    private static final HttpClient CLIENT = HttpClient.newBuilder()
            .connectTimeout(CONNECT_TIMEOUT)
            .followRedirects(HttpClient.Redirect.NEVER)
            .version(HttpClient.Version.HTTP_1_1)
            .build();

    private CredentialStatusVerifier() {
    }

    /**
     * 校验 VC payload 顶层 {@code credentialStatus}。
     * 正常(0/2)静默返回,其余情况抛 {@link VerifyException}。
     */
    static void check(JsonNode vcPayload) {
        JsonNode statusNode = vcPayload == null ? null : vcPayload.get("credentialStatus");
        URI uri = parseUrl(statusNode);
        int status = fetchStatus(uri);
        switch (status) {
            case STATUS_NORMAL:
            case STATUS_EXPIRING_SOON:
            case STATUS_EXPIRED: // 过期由本地 validFrom/validUntil 校验负责,状态接口只拦截吊销
                return;
            case STATUS_REVOKED:
                throw Support.err(VerifyReason.CREDENTIAL_REVOKED, STAGE, FIELD,
                        "credential revoked (status=1): " + uri);
            default:
                throw unavailable("unknown credential status code " + status + ": " + uri, null);
        }
    }

    /**
     * 解析 credentialStatus:支持字符串 URL,或 W3C 对象形式的 {@code id}。
     * 仅允许 https;http 仅允许字面量回环地址(本地测试用)。
     */
    static URI parseUrl(JsonNode credentialStatus) {
        if (credentialStatus == null || credentialStatus.isNull()) {
            throw invalid("credentialStatus missing", null);
        }

        String raw;
        if (credentialStatus.isTextual()) {
            raw = credentialStatus.asText();
        } else if (credentialStatus.isObject()) {
            JsonNode id = credentialStatus.get("id");
            if (id == null || !id.isTextual()) {
                throw invalid("credentialStatus.id must be a string", null);
            }
            raw = id.asText();
        } else {
            throw invalid("credentialStatus must be a string URL or object with id", null);
        }

        raw = raw == null ? "" : raw.trim();
        if (raw.isEmpty()) {
            throw invalid("credentialStatus URL is empty", null);
        }
        if (raw.length() > MAX_URL_LENGTH) {
            throw invalid("credentialStatus URL too long", null);
        }

        URI uri;
        try {
            uri = new URI(raw);
        } catch (URISyntaxException e) {
            throw invalid("invalid credentialStatus URL: " + e.getMessage(), e);
        }
        if (!uri.isAbsolute() || uri.getHost() == null) {
            throw invalid("credentialStatus URL must be absolute with host", null);
        }
        if (uri.getRawUserInfo() != null) {
            throw invalid("credentialStatus URL must not contain userinfo", null);
        }
        if (uri.getRawFragment() != null) {
            throw invalid("credentialStatus URL must not contain fragment", null);
        }

        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        if ("http".equals(scheme)) {
            if (!isLiteralLoopback(uri.getHost())) {
                throw invalid("http credentialStatus URL only allowed for loopback", null);
            }
        } else if (!"https".equals(scheme)) {
            throw invalid("credentialStatus URL must use https", null);
        }
        return uri;
    }

    private static int fetchStatus(URI uri) {
        HttpRequest request = HttpRequest.newBuilder(uri)
                .GET()
                .timeout(REQUEST_TIMEOUT)
                .header("Accept", "application/json")
                .build();

        HttpResponse<byte[]> response;
        try {
            response = CLIENT.send(request, info -> new LimitedBodySubscriber(MAX_BODY_BYTES));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw unavailable("credential status request interrupted", e);
        } catch (HttpTimeoutException e) {
            throw unavailable("credential status request timed out", e);
        } catch (IOException e) {
            throw unavailable("credential status request failed: " + e.getMessage(), e);
        }

        int httpStatus = response.statusCode();
        if (httpStatus < 200 || httpStatus >= 300) {
            throw unavailable("credential status endpoint returned HTTP " + httpStatus, null);
        }

        JsonNode root;
        try {
            root = Support.MAPPER.readTree(response.body());
        } catch (Exception e) {
            throw unavailable("invalid credential status response JSON", e);
        }
        if (root == null || !root.isObject()) {
            throw unavailable("credential status response must be a JSON object", null);
        }

        JsonNode codeNode = root.get("code");
        if (codeNode == null || !codeNode.isIntegralNumber()
                || !codeNode.canConvertToInt() || codeNode.asInt() != 0) {
            throw unavailable("credential status endpoint code="
                    + (codeNode == null ? "missing" : codeNode.toString()), null);
        }

        JsonNode data = root.get("data");
        if (data == null || !data.isObject()) {
            throw unavailable("credential status data missing", null);
        }
        JsonNode statusNode = data.get("status");
        if (statusNode == null || !statusNode.isIntegralNumber()
                || !statusNode.canConvertToInt()) {
            throw unavailable("credential status data.status missing or not integer", null);
        }
        return statusNode.asInt();
    }

    private static boolean isLiteralLoopback(String host) {
        String h = host;
        if (h != null && h.startsWith("[") && h.endsWith("]")) {
            h = h.substring(1, h.length() - 1);
        }
        return "127.0.0.1".equals(h) || "::1".equals(h);
    }

    private static VerifyException invalid(String message, Throwable cause) {
        return Support.err(VerifyReason.CREDENTIAL_STATUS_INVALID, STAGE, FIELD, message, cause);
    }

    private static VerifyException unavailable(String message, Throwable cause) {
        return Support.err(VerifyReason.CREDENTIAL_STATUS_UNAVAILABLE, STAGE, FIELD, message, cause);
    }

    /** 在读取过程中限制响应体大小,避免异常服务撑爆内存。 */
    private static final class LimitedBodySubscriber implements HttpResponse.BodySubscriber<byte[]> {

        private final int maxBytes;
        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private Flow.Subscription subscription;

        private LimitedBodySubscriber(int maxBytes) {
            this.maxBytes = maxBytes;
        }

        @Override
        public CompletionStage<byte[]> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer item : items) {
                int n = item.remaining();
                if (buffer.size() + n > maxBytes) {
                    subscription.cancel();
                    result.completeExceptionally(
                            new IOException("response body exceeds " + maxBytes + " bytes"));
                    return;
                }
                byte[] chunk = new byte[n];
                item.get(chunk);
                buffer.write(chunk, 0, n);
            }
        }

        @Override
        public void onError(Throwable throwable) {
            result.completeExceptionally(throwable);
        }

        @Override
        public void onComplete() {
            result.complete(buffer.toByteArray());
        }
    }
}
