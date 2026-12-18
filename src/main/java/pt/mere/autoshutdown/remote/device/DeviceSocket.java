package pt.mere.autoshutdown.remote.device;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.*;
import java.util.function.BooleanSupplier;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.stereotype.Component;
import org.springframework.web.socket.*;
import org.springframework.web.socket.handler.ConcurrentWebSocketSessionDecorator;
import org.springframework.web.socket.handler.TextWebSocketHandler;
import pt.mere.autoshutdown.remote.auth.*;
import pt.mere.autoshutdown.remote.auth.account.AccountIdentity;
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
    private final AccountIdentity accounts;
    private final ApplicationEventPublisher events;
    private final JsonMapper json = JsonMapper.builder().build();

    public DeviceSocket(AccessStore access, Pairings pairings, AccountIdentity accounts, ApplicationEventPublisher events) {
        this.access = access;
        this.pairings = pairings;
        this.accounts = accounts;
        this.events = events;
    }

    public JsonNode snapshot(String device) {
        return snapshots.get(device);
    }

    public boolean online(String device) {
        var connection = devices.get(device);
        return connection != null && connection.isOpen();
    }

    public JsonNode command(String device, String account, BooleanSupplier active, JsonNode request) throws Exception {
        return exchange(device, account, active, "command", request);
    }

    public void refresh(String device, String account, BooleanSupplier active) throws Exception {
        exchange(device, account, active, "snapshot.request", json.createObjectNode());
    }

    private JsonNode exchange(String device, String account, BooleanSupplier active, String type, JsonNode request) throws Exception {
        var id = UUID.randomUUID().toString();
        var result = new CompletableFuture<JsonNode>();
        pending.put(id, new Pending(device, result));
        try {
            synchronized (access) {
                if (!active.getAsBoolean() || !access.allowed(account, device)) {
                    throw new SecurityException("Device access revoked");
                }
                send(device, Map.of("type", type, "id", id, "expiresAt", System.currentTimeMillis() + 5000, "request", request));
            }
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
            send(id, Map.of("type", "ready"));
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
            case "pair.open" -> send(device, Map.of("type", "pair.code", "pin", pairings.open(device)));
            case "pair.decide" -> {
                pairings.decide(device, data.path("id").asString(""), data.path("accepted").asBoolean());
                events.publishEvent(new DeviceChanged(device));
                sendControllers(device);
            }
            case "pair.revoke" -> {
                var controller = data.path("accountId").asString("");
                pairings.revoke(controller, device);
                events.publishEvent(new DeviceChanged(device));
                sendControllers(device);
            }
            case "pair.list" -> sendControllers(device);
            case "result" -> complete(device, data, data.path("result"));
            default -> connection.close(CloseStatus.POLICY_VIOLATION);
        }
    }

    private void complete(String device, JsonNode data, JsonNode result) {
        var item = pending.get(data.path("id").asString(""));
        if (item != null && item.device().equals(device)) {
            item.result().complete(result);
        }
    }

    public void sendControllers(String device) throws IOException {
        var owner = accounts.owner(access.owner(device));
        var controllers = owner == null ? java.util.List.of() : java.util.List.of(Map.of("id", owner.id(), "label", owner.label()));
        send(device, Map.of("type", "pair.controllers", "controllers", controllers));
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
