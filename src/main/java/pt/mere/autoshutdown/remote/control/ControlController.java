package pt.mere.autoshutdown.remote.control;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeoutException;
import org.springframework.http.*;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;
import pt.mere.autoshutdown.remote.auth.*;
import pt.mere.autoshutdown.remote.device.DeviceSocket;
import pt.mere.autoshutdown.remote.device.DeviceChanged;
import pt.mere.autoshutdown.remote.auth.account.AccountIdentity;
import tools.jackson.databind.JsonNode;

@RestController
@RequestMapping("/api")
public class ControlController {
    private final AccessStore access;
    private final Pairings pairings;
    private final DeviceSocket devices;
    private final DeviceEvents events;
    private final AccountIdentity accounts;
    private final ApplicationEventPublisher publisher;

    public ControlController(AccessStore access, Pairings pairings, DeviceSocket devices, DeviceEvents events,
                             AccountIdentity accounts, ApplicationEventPublisher publisher) {
        this.access = access;
        this.pairings = pairings;
        this.devices = devices;
        this.events = events;
        this.accounts = accounts;
        this.publisher = publisher;
    }

    @GetMapping("/devices")
    public List<Map<String, Object>> list(HttpServletRequest request) {
        return events.list(accounts.require(request.getSession(false)).id());
    }

    @GetMapping("/events")
    public Object events(HttpServletRequest request) {
        var session = request.getSession(false);
        var account = accounts.require(session).id();
        return events.subscribe(account, () -> active(session, account));
    }

    @PostMapping("/pairings")
    public Map<String, String> pair(HttpServletRequest http, @RequestBody JsonNode request) {
        var session = http.getSession(false);
        var account = accounts.require(session);
        var challenge = pairings.request(request.path("pin").asString(""), account.id(), () -> active(session, account.id()));
        try {
            devices.send(challenge.device(), Map.of("type", "pair.request", "id", challenge.id(), "accountLabel", account.label()));
        } catch (IOException error) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "设备离线");
        }
        return Map.of("id", challenge.id());
    }

    @GetMapping("/pairings/{id}")
    public Map<String, String> pairing(HttpServletRequest request, @PathVariable String id) {
        return Map.of("status", pairings.status(id, accounts.require(request.getSession(false)).id()));
    }

    @DeleteMapping("/devices/{device}/binding")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void unbind(HttpServletRequest request, @PathVariable String device) {
        var account = accounts.require(request.getSession(false)).id();
        if (!pairings.revoke(account, device)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
        publisher.publishEvent(new DeviceChanged(device));
        if (devices.online(device)) {
            try {
                devices.sendControllers(device);
            } catch (IOException disconnected) {
                // The live device will read its current binding when it reconnects.
            }
        }
    }

    @GetMapping("/devices/{device}")
    public Map<String, Object> snapshot(HttpServletRequest request, @PathVariable String device) throws Exception {
        var session = request.getSession(false);
        var account = accounts.require(session).id();
        authorize(account, device);
        if (devices.online(device)) {
            try {
                devices.refresh(device, account, () -> active(session, account));
            } catch (TimeoutException | IOException error) {
                throw new ResponseStatusException(HttpStatus.GATEWAY_TIMEOUT, "设备状态同步超时");
            } catch (SecurityException error) {
                throw new ResponseStatusException(HttpStatus.FORBIDDEN);
            }
        }
        accounts.require(session);
        authorize(account, device);
        return events.device(device);
    }

    @PostMapping("/devices/{device}/commands")
    public JsonNode command(HttpServletRequest http, @PathVariable String device, @RequestBody JsonNode request) throws Exception {
        var session = http.getSession(false);
        var account = accounts.require(session).id();
        authorize(account, device);
        if (!devices.online(device)) {
            throw new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE, "设备离线");
        }
        if (!validCommand(request)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "无效的关机命令");
        }
        try {
            var result = devices.command(device, account, () -> active(session, account), request);
            accounts.require(session);
            authorize(account, device);
            return result;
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

    private boolean active(HttpSession session, String account) {
        var current = accounts.current(session);
        return current != null && current.id().equals(account);
    }

    private void authorize(String account, String device) {
        if (!access.allowed(account, device)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN);
        }
    }
}
