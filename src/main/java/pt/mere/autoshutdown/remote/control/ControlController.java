package pt.mere.autoshutdown.remote.control;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeoutException;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import pt.mere.autoshutdown.remote.auth.*;
import pt.mere.autoshutdown.remote.device.DeviceChanged;
import pt.mere.autoshutdown.remote.device.DeviceSocket;
import tools.jackson.databind.JsonNode;

@RestController
@RequestMapping("/api")
public class ControlController {
    private static final String COOKIE = "remote_session";
    private static final Duration COOKIE_LIFETIME = Duration.ofDays(400);
    private final AccessStore access;
    private final Pairings pairings;
    private final DeviceSocket devices;
    private final DeviceEvents events;
    private final ApplicationEventPublisher publisher;

    public ControlController(AccessStore access, Pairings pairings, DeviceSocket devices, DeviceEvents events,
            ApplicationEventPublisher publisher) {
        this.access = access;
        this.pairings = pairings;
        this.devices = devices;
        this.events = events;
        this.publisher = publisher;
    }

    @GetMapping("/devices")
    public List<Map<String, Object>> list(@CookieValue(name = COOKIE, required = false) String cookie,
            HttpServletRequest request, HttpServletResponse response) {
        var browser = access.session(cookie);
        response.addHeader(HttpHeaders.SET_COOKIE, ResponseCookie.from(COOKIE, browser).httpOnly(true)
            .secure(request.isSecure()).sameSite("Strict").path("/").maxAge(COOKIE_LIFETIME).build().toString());
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        return events.list(browser);
    }

    @GetMapping("/events")
    public Object events(@CookieValue(COOKIE) String browser) {
        return events.subscribe(browser);
    }

    @PostMapping(value = "/pairings", headers = "X-Remote-Control=1")
    public void pair(@CookieValue(COOKIE) String browser, @RequestBody JsonNode request) {
        if (!access.session(browser).equals(browser)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        synchronized (pairings) {
            var challenge = pairings.request(request.path("pin").asString(""), browser);
            if (challenge.owner() != Pairings.Owner.INTERACTIVE) {
                try {
                    devices.send(challenge.device(), Map.of("type", "pair.request", "id", challenge.id(),
                            "sessionId", challenge.sessionId(), "browser", browser.substring(0, 8),
                            "remainingSeconds", Pairings.REQUEST_SECONDS));
                } catch (IOException error) {
                    throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "设备离线");
                }
            }
        }
    }

    @PostMapping(value = "/devices/{device}/revoke", headers = "X-Remote-Control=1")
    public void revoke(@CookieValue(COOKIE) String browser, @PathVariable String device) {
        authorize(browser, device);
        access.revoke(browser, device);
        publisher.publishEvent(new DeviceChanged(device));
        if (devices.online(device)) {
            try {
                devices.sendControllers(device);
            } catch (IOException ignored) {
                // The desktop reloads browser grants when it reconnects.
            }
        }
    }

    @PostMapping(value = "/devices/{device}/alias", headers = "X-Remote-Control=1")
    public void alias(@CookieValue(COOKIE) String browser, @PathVariable String device, @RequestBody JsonNode request) {
        var alias = request.path("alias").asString("").strip();
        if (!request.path("alias").isString() || alias.length() > 40) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        if (!access.renameDevice(browser, device, alias)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        publisher.publishEvent(new DeviceChanged(device));
    }

    @GetMapping("/devices/{device}")
    public Map<String, Object> snapshot(@CookieValue(COOKIE) String browser, @PathVariable String device) throws Exception {
        authorize(browser, device);
        if (devices.online(device)) {
            try {
                devices.refresh(device, browser);
            } catch (TimeoutException | IOException error) {
                throw new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT, "设备状态同步超时");
            }
        }
        authorize(browser, device);
        return events.device(browser, device);
    }

    @PostMapping(value = "/devices/{device}/commands", headers = "X-Remote-Control=1")
    public JsonNode command(@CookieValue(COOKIE) String browser, @PathVariable String device, @RequestBody JsonNode request) throws Exception {
        authorize(browser, device);
        if (!devices.online(device)) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "设备离线");
        }
        if (!validCommand(request)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "无效的关机命令");
        }
        try {
            return devices.command(device, browser, request);
        } catch (TimeoutException | IOException error) {
            throw new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT, "连接中断或回执超时，执行结果未知");
        } catch (SecurityException error) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
    }

    private boolean validCommand(JsonNode request) {
        if (request.path("kind").asString("").equals("cancel")) {
            return !request.path("taskId").asString("").isBlank();
        }
        if (!validPowerOptions(request)) {
            return false;
        }
        return switch (request.path("kind").asString("")) {
            case "immediate" -> true;
            case "countdown" -> request.path("seconds").isIntegralNumber()
                && request.path("seconds").asLong() > 0 && request.path("seconds").asLong() <= 604800;
            case "datetime" -> request.path("localTime").asString("").matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(:[0-9]{2})?");
            default -> false;
        };
    }

    private boolean validPowerOptions(JsonNode request) {
        var action = request.has("action") ? request.path("action").asString("") : "shutdown";
        var force = request.path("force");
        var skipWhenBusy = request.path("skipWhenBusy");
        if ((!force.isMissingNode() && !force.isBoolean()) ||
                (!skipWhenBusy.isMissingNode() && !skipWhenBusy.isBoolean())) {
            return false;
        }
        return switch (action) {
            case "shutdown", "restart" -> true;
            case "sleep", "hibernate" -> !force.asBoolean();
            default -> false;
        };
    }

    private void authorize(String browser, String device) {
        if (!access.allowed(browser, device)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
    }
}
