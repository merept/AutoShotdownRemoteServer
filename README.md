# AutoShotdownRemoteServer

AutoShutdown 远程控制的服务端，提供 PIN 配对、设备授权、命令转发和状态同步。

## 本机启动

安装 JDK 21 和 Maven，执行：

```sh
mvn spring-boot:run
```

服务默认监听 `127.0.0.1:8080`。浏览器经 Web 代理访问 `/api`，桌面开发预览连接 `ws://127.0.0.1:8080/device`。SQLite 数据默认保存在 `data/`，Compose 使用持久卷。

作为 AutoShutdown 子模块开发时，可在父仓库执行 `docker compose -f remote-control/compose.yaml up server`。

业务代码按 `auth`（认证）、`device`（设备）和 `control`（远控）组织。

## 许可证

[MIT](LICENSE)
