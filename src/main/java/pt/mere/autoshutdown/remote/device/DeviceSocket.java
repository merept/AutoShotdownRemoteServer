package pt.mere.autoshutdown.remote.device;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.*;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.*;
import org.springframework.web.socket.handler.ConcurrentWebSocketSessionDecorator;
import org.springframework.web.socket.handler.TextWebSocketHandler;
import pt.mere.autoshutdown.remote.auth.*;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@Component
public class DeviceSocket extends TextWebSocketHandler {
    private record Pending(String device, CompletableFuture<JsonNode> result) {}
    private final ConcurrentMap<String, WebSocketSession> devices = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, JsonNode> snapshots = new ConcurrentHashMap<>();
    private final ConcurrentMap<String, Pending> pending = new ConcurrentHashMap<>();
    private final AccessStore access;
    private final Pairings pairings;
    private final ApplicationEventPublisher events;
    private final JsonMapper json = JsonMapper.builder().build();

    public DeviceSocket(AccessStore access, Pairings pairings, ApplicationEventPublisher events) {
        this.access = access;
        this.pairings = pairings;
        this.events = events;
    }

    public JsonNode snapshot(String device) {
        return snapshots.get(device);
    }

    public boolean online(String device) {
        var connection = devices.get(device);
        return connection != null && connection.isOpen();
    }

    public JsonNode command(String device, String browser, JsonNode request) throws Exception {
        return exchange(device, browser, "command", request);
    }

    public void refresh(String device, String browser) throws Exception {
        exchange(device, browser, "snapshot.request", json.createObjectNode());
    }

    private JsonNode exchange(String device, String browser, String type, JsonNode request) throws Exception {
        var id = UUID.randomUUID().toString();
        var result = new CompletableFuture<JsonNode>();
        pending.put(id, new Pending(device, result));
        try {
            if (!access.allowed(browser, device)) {
                throw new SecurityException("Device access revoked");
            }
            send(device, Map.of("type", type, "id", id, "expiresAt", System.currentTimeMillis() + 5000, "request", request));
            return result.get(5, TimeUnit.SECONDS);
        } finally {
            pending.remove(id);
        }
    }

    public void send(String device, Map<String, ?> message) throws IOException {
        var connection = devices.get(device);
        if (connection == null || !connection.isOpen()) {
            throw new IOException("Device offline");
        }
        send(connection, message);
    }

    private void send(WebSocketSession connection, Map<String, ?> message) throws IOException {
        connection.sendMessage(new TextMessage(json.writeValueAsString(message)));
    }

    @Override
    protected void handleTextMessage(WebSocketSession connection, TextMessage message) throws Exception {
        var data = json.readTree(message.getPayload());
        var type = data.path("type").asString("");
        var device = (String) connection.getAttributes().get("device");
        if (device == null) {
            if (type.equals("probe") && data.path("version").asInt() == 1) {
                send(connection, Map.of("type", "probe.ready", "version", 1));
                connection.close(CloseStatus.NORMAL);
                return;
            }
            var id = data.path("deviceId").asString("");
            var token = data.path("token").asString("");
            var name = data.path("name").asString("");
            if (!type.equals("hello") || !id.matches("[a-f0-9-]{36}") || !token.matches("[a-f0-9-]{73}")
                    || name.isBlank() || name.length() > 80 || data.path("version").asInt() != 1) {
                connection.close(CloseStatus.POLICY_VIOLATION);
                return;
            }
            var hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
            if (!access.register(id, hash, name)) {
                connection.close(CloseStatus.POLICY_VIOLATION);
                return;
            }
            var wrapped = new ConcurrentWebSocketSessionDecorator(connection, 5000, 128 * 1024);
            if (devices.putIfAbsent(id, wrapped) != null) {
                connection.close(CloseStatus.POLICY_VIOLATION);
                return;
            }
            connection.getAttributes().put("device", id);
            send(id, Map.of("type", "ready", "pairCli", true, "pairSessions", true));
            events.publishEvent(new DeviceChanged(id));
            return;
        }
        switch (type) {
            case "snapshot" -> {
                if (data.path("snapshot").isObject()) {
                    var snapshot = data.path("snapshot");
                    var previous = snapshots.put(device, snapshot);
                    if (!snapshot.equals(previous)) {
                        events.publishEvent(new DeviceChanged(device));
                    }
                    complete(device, data, snapshot);
                }
            }
            case "pair.open" -> {
                var owner = data.path("scoped").asBoolean() ? Pairings.Owner.DESKTOP : Pairings.Owner.LEGACY;
                synchronized (pairings) {
                    var session = pairings.open(device, owner);
                    send(device, Map.of("type", "pair.code", "pin", session.pin(), "sessionId", session.sessionId(),
                            "openId", data.path("openId").asString("")));
                }
            }
            case "pair.decide" -> {
                var id = data.path("id").asString("");
                var sessionId = data.path("sessionId").asString("");
                var owner = sessionId.isEmpty() ? Pairings.Owner.LEGACY : Pairings.Owner.DESKTOP;
                var accepted = data.path("accepted").asBoolean();
                var decided = pairings.decide(device, sessionId, owner, id, accepted);
                send(device, Map.of("type", "pair.resolved", "id", id, "sessionId", sessionId, "ok", decided, "accepted", accepted));
                if (decided) {
                    events.publishEvent(new DeviceChanged(device));
                    sendControllers(device);
                }
            }
            case "pair.revoke" -> {
                var controller = data.path("browser").asString("");
                access.controllers(device).stream()
                    .filter(id -> controllerId(id).equals(controller))
                    .findFirst()
                    .ifPresent(id -> access.revoke(id, device));
                events.publishEvent(new DeviceChanged(device));
                sendControllers(device);
            }
            case "pair.list" -> sendControllers(device);
            case "pair.cli" -> handlePairCommand(device, data);
            case "pair.rename" -> {
                var controller = data.path("browser").asString("");
                var alias = data.path("alias").asString("").strip();
                if (data.path("alias").isString() && alias.length() <= 40) {
                    access.controllers(device).stream()
                        .filter(id -> controllerId(id).equals(controller))
                        .findFirst()
                        .ifPresent(id -> access.renameBrowser(id, device, alias));
                }
                sendControllers(device);
            }
            case "result" -> complete(device, data, data.path("result"));
            default -> connection.close(CloseStatus.POLICY_VIOLATION);
        }
    }

    private void handlePairCommand(String device, JsonNode data) throws IOException {
        var requestId = data.path("requestId").asString("");
        if (!requestId.matches("[a-f0-9-]{36}")) {
            return;
        }
        var action = data.path("action");
        var operation = action.path("operation").asString("");
        var id = action.path("id").asString("");
        Map<String, ?> result;
        var sessionId = action.path("sessionId").asString("");
        var owner = operation.startsWith("session_") ? Pairings.Owner.INTERACTIVE : Pairings.Owner.LEGACY;
        switch (operation) {
            case "open", "session_open" -> {
                synchronized (pairings) {
                    var session = pairings.open(device, owner);
                    send(device, Map.of("type", "pair.pin-cleared"));
                    result = owner == Pairings.Owner.INTERACTIVE
                            ? Map.of("pin", session.pin(), "sessionId", session.sessionId(), "expiresInSeconds", Pairings.PIN_SECONDS)
                            : Map.of("pin", session.pin(), "expiresInSeconds", Pairings.PIN_SECONDS);
                }
            }
            case "pending", "session_pending" -> {
                synchronized (pairings) {
                    if (owner == Pairings.Owner.INTERACTIVE && !pairings.active(device, sessionId, owner)) {
                        pairError(device, requestId, "PAIR_SESSION_ENDED", "配对会话已过期、已处理或被新的 PIN 替换。");
                        return;
                    }
                    result = Map.of("requests", pairings.pending(device, sessionId, owner));
                }
            }
            case "list" -> result = Map.of("controllers", controllers(device));
            case "approve", "reject", "session_approve", "session_reject" -> {
                var approved = operation.equals("approve") || operation.equals("session_approve");
                var decided = pairings.decide(device, sessionId, owner, id, approved);
                if (!decided) {
                    pairError(device, requestId, "PAIR_REQUEST_NOT_FOUND", "配对请求不存在或已过期。");
                    return;
                }
                if (owner == Pairings.Owner.LEGACY) {
                    send(device, Map.of("type", "pair.resolved", "id", id));
                }
                events.publishEvent(new DeviceChanged(device));
                sendControllers(device);
                result = Map.of("id", id, "approved", approved);
            }
            case "rename", "revoke" -> {
                var alias = action.path("alias").asString("").strip();
                var rename = operation.equals("rename");
                if (rename && (!action.path("alias").isString() || alias.length() > 40)) {
                    pairError(device, requestId, "INVALID_ARGUMENT", "浏览器别名不能超过 40 个字符。");
                    return;
                }
                var session = access.controllers(device).stream()
                    .filter(value -> controllerId(value).equals(id)).findFirst();
                var changed = session.filter(value -> rename
                    ? access.renameBrowser(value, device, alias) : access.revoke(value, device)).isPresent();
                if (!changed) {
                    pairError(device, requestId, "CONTROLLER_NOT_FOUND", "找不到指定的已授权浏览器。");
                    return;
                }
                if (!rename) {
                    events.publishEvent(new DeviceChanged(device));
                }
                sendControllers(device);
                result = rename ? Map.of("id", id, "alias", alias) : Map.of("id", id);
            }
            default -> {
                pairError(device, requestId, "INVALID_ARGUMENT", "未知的配对管理命令。");
                return;
            }
        }
        send(device, Map.of("type", "pair.result", "requestId", requestId, "ok", true, "data", result));
    }

    private void pairError(String device, String requestId, String code, String message) throws IOException {
        send(device, Map.of("type", "pair.result", "requestId", requestId, "ok", false, "code", code, "message", message));
    }

    private void complete(String device, JsonNode data, JsonNode result) {
        var item = pending.get(data.path("id").asString(""));
        if (item != null && item.device().equals(device)) {
            item.result().complete(result);
        }
    }

    public void sendControllers(String device) throws IOException {
        send(device, Map.of("type", "pair.controllers", "controllers", controllers(device)));
    }

    private List<Map<String, String>> controllers(String device) {
        return access.controllers(device).stream()
            .map(id -> Map.of("id", controllerId(id), "label", id.substring(0, 8), "alias", access.browserAlias(id, device)))
            .toList();
    }

    private String controllerId(String session) {
        return UUID.nameUUIDFromBytes(session.getBytes(StandardCharsets.UTF_8)).toString();
    }

    @Override
    public void afterConnectionClosed(WebSocketSession connection, CloseStatus status) {
        var device = (String) connection.getAttributes().get("device");
        if (device != null) {
            snapshots.remove(device);
            pairings.disconnect(device);
            devices.remove(device);
            events.publishEvent(new DeviceChanged(device));
        }
    }
}
