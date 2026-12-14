# PeerGate

零信任、直连优先、原生连接审计的全平台私有组网套件（Go + WireGuard 数据面 + WorkBuddy 风格控制台 + Magpie 风格桌面端 + 原生 Android APK）。

## 核心特性

- **零 Clash TUN 冲突**：所有客户端（macOS / Windows / Linux / Android）仅注入自定义覆盖网段路由，**绝不接管系统 DNS、绝不注入 `0.0.0.0/0`**。
- **自定义私网 CIDR**：支持任意 RFC 1918（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）与 CGNAT（`100.64.0.0/10`）私有地址段（`/16–/29`），内置常见家用路由器段冲突提醒与节点 IP 自动重映射。
- **端到端 WireGuard + 零 SNAT**：北京与香港中继均为无状态 L4 密文帧转发，目标机永远看到访问者真实源 IP；北京 WSS 中继（`31443/tcp`）采用自签证书 SHA-256 指纹固定，无需域名备案。
- **进程内有状态 ACL 与实时审计**：无需修改宿主机 `iptables`/`nftables`/`ufw`/软路由防火墙；控制台修改规则或禁用设备 `<1s` 热生效并立即掐断违规连接；实时与历史审计完整展示「谁连了谁的哪个端口、实际路径、规则与流量」。
- **四级自动选路（校内严禁走 VPS）**：`P0 校园/局域网直连 UDP` → `P1 校园中转` → `P2 北京 UDP (31820)` → `P3 北京 WSS (31443)` → `P4 香港内置 WSS (复用 443)`，同时支持 `auto | direct | bj | hk` 手动锁定与离线配置缓存。
- **全平台覆盖**：香港控制面（WorkBuddy / LDC 风格 Web UI）+ 北京无状态中继 + 统一 `peergate` CLI（含本地 Magpie Web UI）+ Wails v3 原生桌面端（Magpie 风格 + 系统托盘）+ 原生 Android APK（Kotlin Compose + `VpnService` + `gomobile` + 扫码入网）。

## 端口规划（全部位于 30000–32767）

| 组件 | 端口 | 说明 |
|---|---|---|
| 香港控制面 (`peergate-server`) | `127.0.0.1:31080` | 仅监听回环，由反向代理暴露至 `https://pg.example.com`（需开启 WebSocket，同时承载 `/ws/node` 与香港备用 `/ws/relay`） |
| 北京中继 (`peergate-relay`) | `31820/udp`, `31443/tcp` | 无状态纯中转，安全组放行即可 |
| 校园可选中继 | `31821/udp`, `31821/tcp` | 可选部署在校内网关/工作站，供隔着双层 NAT 的校内机直连中转 |
| 客户端直连端口 | `31820/udp` | 局域网/校园网直连探测与数据面 |
| 客户端本地 API & Magpie UI | `127.0.0.1:31090` | CLI 与桌面端共用控制端口 |

## 快速开始

### 1. 本地测试与构建
```bash
make test
make build
```

### 2. 部署香港控制面
```bash
chmod +x deploy/deploy-server.sh deploy/deploy-relay.sh
./deploy/deploy-server.sh <hk-ssh-host> https://pg.example.com
```
在反向代理（1Panel / Nginx / Caddy）中新增站点 `pg.example.com` → `http://127.0.0.1:31080`（开启 HTTPS 与 WebSocket）。

### 3. 部署北京纯中转
从控制台「中继」页复制 `relay_secret` 后执行：
```bash
PEERGATE_RELAY_SECRET="<密钥>" ./deploy/deploy-relay.sh <bj-ssh-host> <RELAY_PUBLIC_IP>
```
将输出日志中的 `TLS SHA-256 fingerprint` 填入控制台「中继」页新增中转节点即可。

### 4. 客户端接入（CLI / 桌面端 / Android）
在控制台「成员与邀请」一键生成邀请码（`PG-XXXX-XXXX`）与二维码：
```bash
# CLI 入网并启动
peergate join --server https://pg.example.com --code PG-XXXX-XXXX --name macbook
sudo peergate daemon --open

# 常用 CLI 控制命令
peergate status
peergate peers
peergate flows
peergate mode auto|direct|bj|hk
peergate down
```
桌面端和 Android APK 可通过 GitHub Actions（打 tag `git tag v0.1.0 && git push --tags` 或在 Actions 页手动触发 `Multi-Platform Release`）自动编译发布。
