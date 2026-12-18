package pt.mere.autoshutdown.remote.control;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.context.event.EventListener;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import pt.mere.autoshutdown.remote.auth.AccessStore;
import pt.mere.autoshutdown.remote.device.DeviceSocket;
import pt.mere.autoshutdown.remote.device.DeviceChanged;

@Component
public class DeviceEvents {
    private record Subscription(String account, BooleanSupplier active, List<Map<String, Object>> last) {}
    private final ConcurrentHashMap<SseEmitter, Subscription> subscribers = new ConcurrentHashMap<>();
    private final AccessStore access;
    private final DeviceSocket devices;

    public DeviceEvents(AccessStore access, DeviceSocket devices) {
        this.access = access;
        this.devices = devices;
    }

    public List<Map<String, Object>> list(String account) {
        return access.devices(account).stream().map(this::device).toList();
    }

    public Map<String, Object> device(String id) {
        var view = new LinkedHashMap<String, Object>();
        view.put("id", id);
        view.put("name", access.name(id));
        view.put("online", devices.online(id));
        view.put("snapshot", devices.snapshot(id));
        return view;
    }

    public SseEmitter subscribe(String account, BooleanSupplier active) {
        var emitter = new SseEmitter(120_000L);
        emitter.onCompletion(() -> subscribers.remove(emitter));
        emitter.onError(error -> subscribers.remove(emitter));
        emitter.onTimeout(() -> subscribers.remove(emitter));
        var subscription = new Subscription(account, active, null);
        subscribers.put(emitter, subscription);
        update(emitter, false);
        return emitter;
    }

    @EventListener
    public void changed(DeviceChanged event) {
        subscribers.forEach((emitter, subscription) -> {
            if (access.allowed(subscription.account(), event.id()) ||
                    (subscription.last() != null && subscription.last().stream().anyMatch(view -> event.id().equals(view.get("id"))))) {
                update(emitter, false);
            }
        });
    }

    @Scheduled(fixedDelay = 20_000)
    public void heartbeat() {
        subscribers.keySet().forEach(emitter -> update(emitter, true));
    }

    private void update(SseEmitter emitter, boolean heartbeat) {
        synchronized (emitter) {
            var subscription = subscribers.get(emitter);
            if (subscription == null) return;
            try {
                if (!subscription.active().getAsBoolean()) {
                    subscribers.remove(emitter);
                    emitter.send(SseEmitter.event().name("session-ended").data("expired"));
                    emitter.complete();
                    return;
                }
                var state = list(subscription.account());
                if (!state.equals(subscription.last())) {
                    emitter.send(SseEmitter.event().name("devices").data(state));
                    subscribers.replace(emitter, subscription, new Subscription(subscription.account(), subscription.active(), state));
                } else if (heartbeat) {
                    emitter.send(SseEmitter.event().comment("heartbeat"));
                }
            } catch (IOException | IllegalStateException error) {
                subscribers.remove(emitter);
                emitter.complete();
            }
        }
    }
}
