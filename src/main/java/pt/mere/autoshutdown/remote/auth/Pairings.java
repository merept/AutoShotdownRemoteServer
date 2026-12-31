package pt.mere.autoshutdown.remote.auth;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.HashMap;
import java.util.Comparator;
import java.util.List;
import java.time.Duration;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class Pairings {
    public static final int PIN_SECONDS = 120;
    public static final int REQUEST_SECONDS = 60;
    public enum Owner { LEGACY, DESKTOP, INTERACTIVE }
    public record Session(String pin, String sessionId) {}
    public record Challenge(String device, String id, String sessionId, Owner owner) {}
    public record PendingRequest(String id, String browser, long remainingSeconds) {}
    private record Code(String device, String sessionId, Owner owner, Instant expires) {}
    private record Request(String device, String sessionId, Owner owner, String browser, Instant expires) {}
    private final HashMap<String, Code> codes = new HashMap<>();
    private final HashMap<String, Request> requests = new HashMap<>();
    private final SecureRandom random = new SecureRandom();
    private final AccessStore access;
    private Instant window = Instant.EPOCH;
    private int attempts;

    public Pairings(AccessStore access) {
        this.access = access;
    }

    public synchronized Session open(String device, Owner owner) {
        var now = Instant.now();
        codes.values().removeIf(code -> code.device().equals(device) || !code.expires().isAfter(now));
        requests.values().removeIf(request -> request.device().equals(device) || !request.expires().isAfter(now));
        String pin;
        do {
            pin = "%08d".formatted(random.nextInt(100_000_000));
        } while (codes.containsKey(pin));
        var sessionId = UUID.randomUUID().toString();
        codes.put(pin, new Code(device, sessionId, owner, now.plusSeconds(PIN_SECONDS)));
        return new Session(pin, sessionId);
    }

    public synchronized Challenge request(String pin, String browser) {
        var now = Instant.now();
        if (!window.plusSeconds(60).isAfter(now)) {
            attempts = 0;
            window = now;
        }
        if (attempts >= 20) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS, "配对尝试过多，请稍后再试");
        }
        attempts++;
        var code = codes.remove(pin);
        if (code == null || !code.expires().isAfter(now)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "PIN 无效或已过期");
        }
        requests.values().removeIf(request -> !request.expires().isAfter(now));
        var id = UUID.randomUUID().toString();
        requests.put(id, new Request(code.device(), code.sessionId(), code.owner(), browser, now.plusSeconds(REQUEST_SECONDS)));
        return new Challenge(code.device(), id, code.sessionId(), code.owner());
    }

    public synchronized boolean active(String device, String sessionId, Owner owner) {
        var now = Instant.now();
        return codes.values().stream().anyMatch(code -> code.device().equals(device)
                && code.owner() == owner && code.sessionId().equals(sessionId) && code.expires().isAfter(now))
                || requests.values().stream().anyMatch(request -> matches(request, device, sessionId, owner)
                && request.expires().isAfter(now));
    }

    public synchronized List<PendingRequest> pending(String device, String sessionId, Owner owner) {
        var now = Instant.now();
        return requests.entrySet().stream()
            .filter(entry -> matches(entry.getValue(), device, sessionId, owner) && entry.getValue().expires().isAfter(now))
            .sorted(Comparator.comparing(entry -> entry.getValue().expires()))
            .map(entry -> new PendingRequest(entry.getKey(), entry.getValue().browser().substring(0, 8),
                Duration.between(now, entry.getValue().expires()).toSeconds() + 1))
            .toList();
    }

    private boolean matches(Request request, String device, String sessionId, Owner owner) {
        return request.device().equals(device) && request.owner() == owner
                && (owner == Owner.LEGACY || request.sessionId().equals(sessionId));
    }

    public synchronized boolean decide(String device, String sessionId, Owner owner, String id, boolean accepted) {
        var request = requests.get(id);
        if (request == null || !matches(request, device, sessionId, owner)) {
            return false;
        }
        requests.remove(id);
        if (!request.expires().isAfter(Instant.now())) {
            return false;
        }
        if (accepted) {
            access.grant(request.browser(), device);
        }
        return true;
    }

    public synchronized void disconnect(String device) {
        codes.values().removeIf(code -> code.device().equals(device));
        requests.values().removeIf(request -> request.device().equals(device));
    }
}
