package pt.mere.autoshutdown.remote.control;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.context.event.EventListener;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;
import pt.mere.autoshutdown.remote.auth.AccessStore;
import pt.mere.autoshutdown.remote.device.DeviceSocket;
import pt.mere.autoshutdown.remote.device.DeviceChanged;

@Component
public class DeviceEvents {
    private record Subscription(String browser, List<Map<String, Object>> last) {}
    private final ConcurrentHashMap<SseEmitter, Subscription> subscribers = new ConcurrentHashMap<>();
    private final AccessStore access;
    private final DeviceSocket devices;

    public DeviceEvents(AccessStore access, DeviceSocket devices) {
        this.access = access;
        this.devices = devices;
    }

    public List<Map<String, Object>> list(String browser) {
        return access.devices(browser).stream().map(id -> device(browser, id)).toList();
    }

    public Map<String, Object> device(String browser, String id) {
        var view = new LinkedHashMap<String, Object>();
        view.put("id", id);
        view.put("name", access.name(browser, id));
        view.put("online", devices.online(id));
        view.put("snapshot", devices.snapshot(id));
        return view;
    }

    public SseEmitter subscribe(String browser) {
        var emitter = new SseEmitter(120_000L);
        emitter.onCompletion(() -> subscribers.remove(emitter));
        emitter.onError(error -> subscribers.remove(emitter));
        emitter.onTimeout(() -> subscribers.remove(emitter));
        var subscription = new Subscription(browser, null);
        subscribers.put(emitter, subscription);
        update(emitter, false);
        return emitter;
    }

    @EventListener
    public void changed(DeviceChanged event) {
        subscribers.forEach((emitter, subscription) -> {
            if (access.allowed(subscription.browser(), event.id()) ||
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
            var state = list(subscription.browser());
            try {
                if (!state.equals(subscription.last())) {
                    emitter.send(SseEmitter.event().name("devices").data(state));
                    subscribers.replace(emitter, subscription, new Subscription(subscription.browser(), state));
                } else if (heartbeat) {
                    emitter.send(SseEmitter.event().comment("heartbeat"));
                }
            } catch (IOException | IllegalStateException error) {
                subscribers.remove(emitter);
                // Container cleanup is already underway when sending fails.
            }
        }
    }
}
