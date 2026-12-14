# PeerGate

自托管、零信任、直连优先、原生连接审计的全平台私有组网套件（纯 Go + WireGuard 数据面 + 现代 Web 控制台 + 原生跨平台桌面端 + CLI + 原生 Android APK）。

## 核心特性

- **零 Clash / 代理 TUN 冲突 & 托管 `*.pg` 主机名**：所有客户端（macOS / Windows / Linux / Android）仅注入自定义覆盖网段与已审批子网路由，**绝不接管系统 DNS、绝不注入 `0.0.0.0/0`**；客户端自动维护系统 hosts 文件的 `# PeerGate` 托管区块（支持直接 `ssh gpu-01.pg`），零 DNS 冲突。
- **完整多用户账号与成员自助门户**：支持 `Owner / Admin / Member` 三级角色、密码登录与可选 **OIDC / GitHub SSO**；普通成员登录自助门户仅见自己名下设备与被授权节点，可自助接入/解绑设备；支持**新设备入网审批**、**登录防爆破限流**与**完整管理操作审计日志**。
- **Subnet Router 子网转发**：支持节点广播背后私网段（`--advertise-routes 192.168.1.0/24`），经管理员审批后可配合 `dst_type=cidr` ACL 细粒度放行内网设备（路由器 / NAS / IPMI），严禁 `0.0.0.0/0`。
- **一键系统服务**：内置 `peergate service install / uninstall`（自动注册 macOS `launchd`、Linux `systemd`、Windows Service），开机自启且桌面端自动附着，免手动 `sudo`。
- **自定义私网 CIDR**：支持任意 RFC 1918（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）与 CGNAT（`100.64.0.0/10`）私有地址段（`/16–/29`），内置常见家用路由器网段冲突提醒与在线 CIDR 迁移（自动重映射节点 IP）。
- **端到端 WireGuard + 无状态零 SNAT 中继**：中继节点仅做无状态 L4 密文帧转发，目标主机始终看到访问者的真实虚拟源 IP；边缘 WSS 中继（`31443/tcp`）支持自签 ECDSA 证书 SHA-256 指纹固定，无需独立域名与额外证书配置。
- **进程内有状态 ACL 与实时连接审计**：无需修改宿主机 `iptables` / `nftables` / `ufw` 或路由器防火墙；控制台修改规则或禁用设备 `<1s` 热生效并立即掐断违规连接；实时与历史审计完整展示「谁连了谁的哪个端口、实际路径、命中规则与流量」。
- **四级自动选路（内网直连优先）**：`P0 局域网直连 UDP` → `P1 内网中继 (LAN)` → `P2 边缘主中继 UDP (31820)` → `P3 边缘主中继 WSS (31443)` → `P4 控制面内置备用 WSS (复用 443)`，同时支持 `auto | direct | relay | fallback` 手动锁定与控制面离线缓存容灾。
- **全平台客户端覆盖**：
  - 自托管控制面与 Web 控制台（`peergate-server`，内置 SQLite 与备用 WSS 中继）
  - 独立无状态边缘中继（`peergate-relay`，UDP + TLS 1.3 WSS 互通桥接）
  - 统一命令行与本地 Web UI（`peergate`，macOS / Linux / Windows）
  - 跨平台原生桌面客户端（`peergate-desktop`，Wails v3 + 系统托盘 + 提权分离代理模式）
  - 原生 Android 客户端 APK（Kotlin Jetpack Compose + `VpnService` + `gomobile` + 扫码入网）

## 默认端口规划（均位于 30000–32767）

| 组件 | 端口 | 说明 |
|---|---|---|
| 控制面 (`peergate-server`) | `127.0.0.1:31080` | 默认仅监听回环，通过反向代理暴露至 `https://pg.example.com`（需开启 WebSocket，同时承载 `/ws/node` 与备用 `/ws/relay`） |
| 边缘中继 (`peergate-relay`) | `31820/udp`, `31443/tcp` | 无状态纯中转（防火墙放行即可，零数据库依赖） |
| 可选内网中继 | `31821/udp`, `31821/tcp` | 可选部署在双层 NAT 内部网关/工作站，避免内网流量绕行公网 |
| 客户端直连端口 | `31820/udp` | 局域网直连探测与 WireGuard 数据面 |
| 客户端本地 API & Web UI | `127.0.0.1:31090` | CLI 与桌面端共用回环控制接口 |

## 快速开始

### 1. 本地测试与构建
```bash
make test
make build
```

### 2. Docker 一键部署（推荐，GHCR 多架构镜像 `linux/amd64` + `linux/arm64`）

单一镜像 `ghcr.io/star5o/peergate:latest` 内置控制面、边缘中继与 Linux 客户端三套组件：

- **控制面 (`peergate-server`)**：
  ```bash
  PEERGATE_PUBLIC_URL=https://pg.example.com docker compose pull && docker compose up -d
  ```
  在反向代理（Nginx / Caddy 等）中将 `https://pg.example.com` 反代至 `http://127.0.0.1:31080` 并开启 WebSocket。首次启动会自动在 `./data/admin.password` 生成管理员初始密码（`0600`）。

- **边缘中继 (`peergate-relay`)**：
  从控制台「中继」页复制 `relay_secret` 后运行：
  ```bash
  PEERGATE_RELAY_HOSTS=<RELAY_PUBLIC_IP> \
  PEERGATE_RELAY_SECRET=<relay-secret> \
  docker compose -f deploy/docker-compose.relay.yml up -d
  docker logs peergate-relay   # 复制输出中的 TLS SHA-256 指纹填入控制台
  ```

- **Linux 宿主机客户端 (`peergate`)**（需 `--network=host` + `NET_ADMIN` + `/dev/net/tun`）：
  ```bash
  PEERGATE_SERVER_URL=https://pg.example.com \
  PEERGATE_INVITE_CODE=PG-XXXX-XXXX \
  PEERGATE_NODE_NAME=gpu-01 \
  docker compose -f deploy/docker-compose.client.yml up -d
  # 随时查看状态：
  docker exec peergate-client peergate status
  ```

### 3. 脚本 / 二进制部署（可选）
```bash
chmod +x deploy/deploy-server.sh deploy/deploy-relay.sh
./deploy/deploy-server.sh <control-ssh-host> https://pg.example.com
PEERGATE_RELAY_SECRET="<relay-secret>" ./deploy/deploy-relay.sh <relay-ssh-host> <RELAY_PUBLIC_IP>
```

### 4. 客户端接入（CLI / 桌面端 / Android）
在控制台「成员与邀请」生成邀请码（`PG-XXXX-XXXX`）与二维码：
```bash
# CLI 入网、一键安装开机自启系统服务（launchd / systemd / Windows Service）
peergate join --server https://pg.example.com --code PG-XXXX-XXXX --name my-laptop
sudo peergate service install
peergate service status

# 可选：作为 Subnet Router 广播背后内网段（需在控制台批准后生效）
peergate routes set 192.168.1.0/24

# 常用 CLI 控制命令
peergate status
peergate peers
peergate flows
peergate mode auto|direct|relay|fallback
peergate down
```
各平台预编译二进制、桌面端及 Android APK 均通过 GitHub Actions 自动构建并发布于 [Releases](../../releases)。
