# AutoShotdownRemoteServer

AutoShutdown 远程控制的服务端项目。目前提供 Java 21、Spring Boot 和 Maven 项目入口，供后续实现设备连接和授权。

## 本机启动

安装 JDK 21 和 Maven，执行：

```sh
mvn spring-boot:run
```

服务默认监听 8080 端口。当前骨架尚未注册 HTTP API 或 WebSocket 路由。

作为 AutoShutdown 子模块开发时，可在父仓库执行 `docker compose -f remote-control/compose.yaml up server`。

业务代码按 `auth`（认证）、`device`（设备）和 `control`（远控）组织。

## 许可证

[MIT](LICENSE)
