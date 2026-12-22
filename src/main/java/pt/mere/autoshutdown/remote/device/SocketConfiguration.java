package pt.mere.autoshutdown.remote.device;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.socket.config.annotation.*;

@Configuration
@EnableWebSocket
public class SocketConfiguration implements WebSocketConfigurer {
    private final DeviceSocket socket;

    public SocketConfiguration(DeviceSocket socket) {
        this.socket = socket;
    }

    @Override
    public void registerWebSocketHandlers(WebSocketHandlerRegistry registry) {
        registry.addHandler(socket, "/device")
            .setAllowedOriginPatterns("http://127.0.0.1:[*]", "http://tauri.localhost", "https://tauri.localhost");
    }
}
