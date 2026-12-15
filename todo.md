# TODO

## API 迁移

- **保留的旧路径**：
  - Web 端口（`:9090`）与本机 loopback 端口上的 `/api/v1/*`（含 `X-Api-Token` / `PIO_API_TOKEN` 无头调用通道）。
- **已知调用方**：
  - Web 管理后台（`internal/web` 前端，通过 cookie session 或 tinyauth forward-auth 调用 `/api/v1/*`）。
  - macOS SwiftUI 菜单栏应用（`ui/PIO`，通过 loopback `api.port` 调用 `/api/v1/*`）。
  - 集群内使用 `X-Api-Token`（`PIO_API_TOKEN`）的无头脚本/服务（如按用户域名规则同步调用方）。
- **迁移步骤**：
  1. 先将所有集群内使用 `X-Api-Token` 的程序调用方迁移到程序面端口（`API_PORT`，默认 `9091`）的 `/v1/*` 接口，鉴权改为 `Authorization: Bearer <key>`（`CLIENT_API_KEYS`）。
  2. 确认无外部/集群内程序调用方再使用 `PIO_API_TOKEN` 后，下线 Web 端口的 `X-Api-Token` / `PIO_API_TOKEN` 认证路径；Web 后台与 macOS 客户端使用的管理面接口后续下线 `/api/v1` 旧前缀时，一并按 `joy-api` 规范统一到 `/api/*`。
