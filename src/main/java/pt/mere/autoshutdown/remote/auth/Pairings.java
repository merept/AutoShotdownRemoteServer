package pt.mere.autoshutdown.remote.auth;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.HashMap;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class Pairings {
    public record Challenge(String device, String id) {}
    private record Code(String device, Instant expires) {}
    private record Request(String device, String browser, Instant expires) {}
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
        return new Challenge(code.device(), remember(code.device(), browser, now));
    }

    private String remember(String device, String browser, Instant now) {
        var id = UUID.randomUUID().toString();
        requests.put(id, new Request(device, browser, now.plusSeconds(60)));
        return id;
    }

    public synchronized void decide(String device, String id, boolean accepted) {
        var request = requests.get(id);
        if (request == null || !request.device().equals(device)) {
            return;
        }
        requests.remove(id);
        if (accepted && request.expires().isAfter(Instant.now())) {
            access.grant(request.browser(), device);
        }
    }

    public synchronized void disconnect(String device) {
        codes.values().removeIf(code -> code.device().equals(device));
        requests.values().removeIf(request -> request.device().equals(device));
    }
}
