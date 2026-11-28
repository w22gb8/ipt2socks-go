# ipt2socks

一个轻量级、零外部依赖的 Go 程序，用于将 Linux `iptables` / `nftables` 通过 `REDIRECT` 或 `TPROXY` 重定向过来的 TCP 流量，透明转发到上游 SOCKS5 代理。

> **注意**：仅支持 Linux 64 位系统。

## 特性

- **双模式支持**：默认支持 `REDIRECT`（`SO_ORIGINAL_DST`），也支持 `TPROXY`（`IP_TRANSPARENT` / `IPV6_TRANSPARENT`）。
- **IPv4 / IPv6 双栈**：默认同时监听 IPv4 和 IPv6，支持通过参数单独启用其一。
- **SOCKS5 认证**：支持无认证及用户名/密码认证。
- **高性能转发**：基于原生 `*net.TCPConn`，自动利用 Linux `splice` 零拷贝转发。
- **连接健壮性**：内置 `TCP_USER_TIMEOUT` 与 KeepAlive 机制清理僵死连接，支持配置 TCP 单向半关闭超时，以及内置防自环检测。
- **优雅退出**：响应 `SIGINT` / `SIGTERM` 信号，平滑关闭监听。

## 编译

需要 **Go 1.23+**（使用了 `net.KeepAliveConfig`）：

```bash
GOOS=linux GOARCH=amd64 go build -o ipt2socks ipt2socks.go
```

## 使用方法

```bash
# 默认配置：监听 7071 端口（REDIRECT 模式），转发到 127.0.0.1:7072
./ipt2socks

# 指定上游 SOCKS5 地址、端口和认证信息
./ipt2socks -server-addr 127.0.0.1 -server-port 1080 -auth-username user -auth-password pass

# 使用 TPROXY 模式（需要 root 或 CAP_NET_ADMIN 权限）
./ipt2socks -redirect=false -listen-port 7071 -server-addr 127.0.0.1 -server-port 1080
```

## 参数说明

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `-server-addr` | `127.0.0.1` | 上游 SOCKS5 服务器地址 |
| `-server-port` | `7072` | 上游 SOCKS5 服务器端口 |
| `-auth-username` | `""` | SOCKS5 用户名（留空表示无认证） |
| `-auth-password` | `""` | SOCKS5 密码（需配合 `-auth-username` 使用） |
| `-listen-addr4` | `0.0.0.0` | IPv4 监听地址 |
| `-listen-addr6` | `::` | IPv6 监听地址 |
| `-listen-port` | `7071` | TCP 监听端口 |
| `-redirect` | `true` | 使用 `REDIRECT` 模式；设为 `false` 则使用 `TPROXY` 模式 |
| `-ipv4-only` | `false` | 仅监听 IPv4 |
| `-ipv6-only` | `false` | 仅监听 IPv6 |
| `-connect-timeout` | `5s` | 建立 SOCKS5 代理连接的总超时（如 `500ms`、`10s`） |
| `-half-close-timeout` | `120s` | TCP 单向半关闭后的反向读写兜底超时，`0` 表示不限制 |
| `-verbose` | `false` | 输出调试日志 |
| `-log-file` | `""` | 日志文件路径（留空则输出到 `stderr`） |

## 注意事项

- **TPROXY 权限**：使用 `-redirect=false` 启用 TPROXY 模式时，程序需要 `CAP_NET_ADMIN` 权限（例如通过 `sudo` 运行，或执行 `sudo setcap cap_net_admin+ep ./ipt2socks`）。
- **防自环**：程序会自动拦截目的地址指向自身监听端口的直连流量，但仍需在 `iptables` / `nftables` 规则中正确放行上游 SOCKS5 服务器的流量以避免路由环路。