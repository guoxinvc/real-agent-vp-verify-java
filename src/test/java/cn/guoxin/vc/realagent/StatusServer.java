package cn.guoxin.vc.realagent;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;

/** 测试用本地 VC 状态服务,监听 127.0.0.1 随机端口。 */
final class StatusServer implements AutoCloseable {

    private final HttpServer server;

    private StatusServer(HttpServer server) {
        this.server = server;
    }

    static StatusServer start() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        StatusServer statusServer = new StatusServer(server);
        server.createContext("/status/", statusServer::handle);
        server.start();
        return statusServer;
    }

    String url(String path) {
        return "http://127.0.0.1:" + server.getAddress().getPort() + path;
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            String path = exchange.getRequestURI().getPath();
            switch (path) {
                case "/status/0" -> send(exchange, 200, json(0, 0));
                case "/status/1" -> send(exchange, 200, json(0, 1));
                case "/status/2" -> send(exchange, 200, json(0, 2));
                case "/status/3" -> send(exchange, 200, json(0, 3));
                case "/status/unknown" -> send(exchange, 200, json(0, 4));
                case "/status/code1" ->
                        send(exchange, 200, "{\"code\":1,\"message\":\"vc not found\",\"data\":null}");
                case "/status/http500" -> send(exchange, 500, json(0, 0));
                case "/status/badjson" -> send(exchange, 200, "not json");
                case "/status/data-null" -> send(exchange, 200, "{\"code\":0,\"data\":null}");
                case "/status/no-status" -> send(exchange, 200, "{\"code\":0,\"data\":{}}");
                case "/status/status-string" ->
                        send(exchange, 200, "{\"code\":0,\"data\":{\"status\":\"0\"}}");
                case "/status/redirect" -> {
                    exchange.getResponseHeaders().set("Location", "/status/0");
                    exchange.sendResponseHeaders(302, -1);
                }
                case "/status/large" -> send(exchange, 200, largeJson());
                default -> send(exchange, 404,
                        "{\"code\":1,\"message\":\"not found\",\"data\":null}");
            }
        }
    }

    private static String json(int code, int status) {
        return "{\"code\":" + code + ",\"message\":\"success\",\"data\":{\"status\":" + status + "}}";
    }

    private static String largeJson() {
        return "{\"code\":0,\"message\":\"success\",\"data\":{\"status\":0},\"pad\":\""
                + "a".repeat(70_000) + "\"}";
    }

    private static void send(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
