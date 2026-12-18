package pt.mere.autoshutdown.remote.auth;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.HashMap;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class Pairings {
    public record Challenge(String device, String id) {}
    private record Code(String device, Instant expires) {}
    private record Request(String device, String account, Instant expires, BooleanSupplier active, String status) {
        Request withStatus(String value) {
            return new Request(device, account, expires, active, value);
        }
    }
    private final HashMap<String, Code> codes = new HashMap<>();
    private final HashMap<String, Request> requests = new HashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final AccessStore access;
    private Instant window = Instant.EPOCH;
    private int attempts;

    public Pairings(AccessStore access) {
        this.access = access;
    }

    public synchronized String open(String device) {
        var now = Instant.now();
        codes.values().removeIf(code -> code.device().equals(device) || !code.expires().isAfter(now));
        String pin;
        do {
            pin = "%08d".formatted(random.nextInt(100_000_000));
        } while (codes.containsKey(pin));
        codes.put(pin, new Code(device, now.plusSeconds(120)));
        return pin;
    }

    public synchronized Challenge request(String pin, String account, BooleanSupplier active) {
        var now = Instant.now();
        if (!window.plusSeconds(60).isAfter(now)) {
            attempts = 0;
            window = now;
        }
        if (attempts >= 20) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "配对尝试过多，请稍后再试");
        }
        attempts++;
        var code = codes.get(pin);
        if (code == null || !code.expires().isAfter(now)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "PIN 无效或已过期");
        }
        var owner = access.owner(code.device());
        if (owner != null) {
            throw new ResponseStatusException(HttpStatus.CONFLICT,
                owner.equals(account) ? "设备已绑定到当前账号" : "设备已绑定，请先在桌面端解绑");
        }
        codes.remove(pin);
        requests.values().removeIf(request -> !request.expires().plusSeconds(60).isAfter(now));
        var id = UUID.randomUUID().toString();
        requests.put(id, new Request(code.device(), account, now.plusSeconds(60), active, "pending"));
        return new Challenge(code.device(), id);
    }

    public synchronized String status(String id, String account) {
        var request = requests.get(id);
        if (request == null || !request.account().equals(account)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        if (request.status().equals("pending") && !request.expires().isAfter(Instant.now())) return "expired";
        return request.status();
    }

    public synchronized void decide(String device, String id, boolean accepted) {
        var request = requests.get(id);
        if (request == null || !request.device().equals(device) || !request.status().equals("pending")) {
            return;
        }
        String status = "expired";
        if (request.expires().isAfter(Instant.now()) && request.active().getAsBoolean()) {
            status = accepted ? (access.grant(request.account(), device) ? "accepted" : "conflict") : "rejected";
        }
        requests.put(id, request.withStatus(status));
    }

    public synchronized boolean revoke(String account, String device) {
        if (!access.revoke(account, device)) return false;
        disconnect(device);
        return true;
    }

    public synchronized void disconnect(String device) {
        codes.values().removeIf(code -> code.device().equals(device));
        requests.replaceAll((id, request) -> request.device().equals(device) && request.status().equals("pending")
            ? request.withStatus("offline") : request);
    }
}
