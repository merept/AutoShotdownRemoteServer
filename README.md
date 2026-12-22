# AutoShotdownRemoteServer

AutoShutdown 远程控制的服务端，提供 PIN 配对、设备授权、命令转发和状态同步。

## 自部署

部署时选择与正式安装版对应的 AutoShutdown 父仓库版本，按它锁定的提交克隆 Server 和 Web 子模块，再生成部署文件。无需查找发布包。具体命令见 [DEPLOY.md](https://github.com/merept/AutoShutdown/blob/master/DEPLOY.md)，可交给 agent 执行。

将服务端和 [控制网页](https://github.com/merept/AutoShotdownRemoteWeb) 部署在同一个公网 HTTPS 域名下，例如 `https://remote.example.com`。主页提供控制网页，`/api/*` 和 `/device` 交给服务端。部署平台需支持 WebSocket 与 SSE，并为 SQLite 提供持久存储。

在正式安装版的「设置 → 远程控制」填写实际部署的公网 HTTPS 地址，失焦验证通过后开启远控并生成 PIN。在浏览器打开同一地址，输入 PIN 后在桌面批准。

## 接口

HTTP API 由同源网页调用。初次请求 `GET /api/devices` 会发放 `remote_session` Cookie，有效期 30 天。后续请求携带该 Cookie。POST 统一使用 JSON 和 `X-Remote-Control: 1` 请求头。

| 请求 | 输入 | 返回 |
| --- | --- | --- |
| `GET /api/devices` | 可携带已有 Cookie | 已授权设备数组，每项含 `id`、`name`、`online`、`snapshot` |
| `GET /api/events` | 会话 Cookie | SSE，`devices` 事件携带更新后的设备数组 |
| `POST /api/pairings` | `{"pin":"12345678"}` | 成功提交时为 200 空响应，仍需桌面批准。PIN 一次有效，2 分钟过期 |
| `GET /api/devices/{device}` | 已授权会话 | 设备对象，在线设备会先同步快照 |
| `POST /api/devices/{device}/revoke` | 当前浏览器的已授权会话 | 200 空响应，移除该浏览器对设备的授权，设备离线时也可操作 |
| `POST /api/devices/{device}/commands` | 已授权会话及命令对象 | 桌面执行回执，如 `{"ok":true}` 或 `{"ok":false,"message":"…"}` |

命令的 `kind` 支持 `immediate`、`countdown`（整数 `seconds`，1 至 604800）、`datetime`（设备本地 `localTime`，如 `2030-04-16T22:30:00`）及 `cancel`（`taskId`）。创建任务时可带 `action`（`shutdown`、`restart`、`sleep` 或 `hibernate`）、`force` 和 `skipWhenBusy`。睡眠和休眠不支持强制模式。常见错误包括 400 参数或 PIN 无效、403 授权失效、429 配对限流、503 设备离线，以及 504 回执超时。超时后应先查询设备状态再决定是否重发。

### 桌面 WebSocket

连接 `/device` 后交换 JSON 消息，通过 `type` 区分类型。连通性检查发送 `{"type":"probe","version":1}`，期望收到 `{"type":"probe.ready","version":1}`，此请求不注册设备。

| 方向 | 消息 |
| --- | --- |
| 桌面 → 服务端 | `hello`（`version: 1`、`deviceId`、`token`、`name`）、`snapshot`、`result`、`pair.open`、`pair.list`、`pair.decide`、`pair.revoke` |
| 服务端 → 桌面 | `ready`、`snapshot.request`、`command`、`pair.code`、`pair.request`、`pair.controllers` |

快照请求和命令带关联 `id`，桌面用同一 `id` 返回对应的 `snapshot` 或 `result`。命令同时带 `expiresAt`（Unix 毫秒）和 `request`。设备凭据由桌面按服务地址保存，浏览器只使用自己的会话和设备授权。

## 许可证

[MIT](LICENSE)
