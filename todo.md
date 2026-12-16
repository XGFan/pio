# TODO

## API 迁移

- **已完成**：
  - 已下线 Web 端口（`:9090`）上的 `X-Api-Token` / `PIO_API_TOKEN` 无头调用通道；程序面统一使用独立端口（`API_PORT`，默认 `9091`）的 `/v1/*` 接口（`Authorization: Bearer <key>` / `CLIENT_API_KEYS`）。
- **保留的旧路径**：
  - Web 端口（`:9090`）与本机 loopback 端口上的 `/api/v1/*`（仅剩管理面）。
- **已知调用方**：
  - Web 管理后台（`internal/web` 前端，通过 cookie session 或 tinyauth forward-auth 调用 `/api/v1/*`）。
  - macOS SwiftUI 菜单栏应用（`ui/PIO`，通过 loopback `api.port` 调用 `/api/v1/*`）。
- **后续步骤**：
  - Web 后台与 macOS 客户端使用的管理面接口后续下线 `/api/v1` 旧前缀时，一并按 `joy-api` 规范统一到 `/api/*`。
