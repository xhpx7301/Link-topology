# Link-Topology

轻量级、零外部依赖的多链条网络拓扑监控与云端下发探针系统。专为个人多跳中转、IX 专线、均衡入口及 NAT 落地节点的可视化监控而设计。

## 核心特性

- **零依赖极致轻量**
  - 服务端纯 Python 3 标准库 + SQLite WAL 模式，常驻内存仅 ~14 MB。
  - 前端单文件自包含（零外部 CDN），内置 10 种 SVG 矢量国旗（CN / HK / TW / MO / JP / SG / US / DE / GB / KR）与深浅色主题切换。
  - 探针采用 `systemd timer`（30s）或 `crond`（60s）单次触发模式，**空闲常驻内存 0 MB**；自动适配 Debian / Ubuntu（Python 3）及无 Python 的 Alpine / LXC 容器（纯 `sh + curl + ping`）。
- **云端集中下发配置 + 一键安装命令**
  - 在网页「**后台管理**」中新增节点后，点击「**一键部署**」生成 **10 分钟有效期的签名安装命令**（不在 URL 暴露永久 Token），粘贴到目标 VPS 回车即上线。
  - 探针每次运行自动从主控拉取属于本节点的最新探测目标清单（内置本地缓存兜底）。后台修改目标、端口或阈值后，探针在下次同步时应用配置。
- **真实专线穿透测速（1B Echo）**
  - 支持普通 `TCPing`（IPv4/IPv6）、附带 ICMP 丢包率探测，以及针对深港 IX 等四层转发专线的 **1 字节 TCP Echo 穿透测速**（避免仅测到入口机本地握手的“假延迟”）。
- **交互式拓扑画布与流动动效**
  - 单击节点或连线自动沿分组追踪全链路上下游并汇总**端到端总延迟**，再次点击展开右侧详情抽屉（含 30m / 1h / 6h / 24h 曲线、**可用率 SLA** 与 **抖动 Jitter**）。
  - 链路支持按实时延迟自适应速度的**流光数据粒子动效**（支持一键开关）、自适应画布缩放、「编辑拓扑」拖拽排版与 Komari 风格卡片/列表双视图。
- **内置 6 标签页后台管理与备份灾备**
  - 在线管理节点（含修改 ID 自动级联更新）、探测目标、分组、告警策略与通道凭据、管理员用户名/密码及可选**公开只读状态页**开关。
  - 内置 **SQLite 在线热备（手动 + 定时自动轮转 + 可选 Telegram 推送配置包 + 一键恢复）** 与 **30 天告警/恢复事件日志**。
- **防抖与根因收敛告警**
  - 原生支持 **Telegram Bot** 与 **企业微信自建应用**并行推送。
  - 按近 5 分钟滑动窗口判定异常，支持连续失败防抖、恢复通知、单链路静音开关，以及多条上游指向同一目标同时故障时的**根因收敛告警**。

## 目录结构

```text
Link-topology/
├── server.py               # 主控服务端（HTTP API、SQLite WAL、告警引擎、签名安装脚本生成）
├── index.html              # 拓扑看板与内置 4 标签页后台管理界面
├── probe/
│   ├── link-probe.py       # 云同步探针（Python 3，支持 TCPing / 1B Echo / ICMP）
│   ├── link-probe.sh       # 云同步探针（纯 POSIX sh + curl，适配无 Python Alpine/NAT）
│   └── link-echo.py        # 双栈 1 字节 TCP Echo 应答服务端（用于专线穿透测速）
├── scripts/
│   ├── install-server.sh   # 服务端一键安装脚本
│   └── link-monitor-passwd # 交互式命令行修改登录密码
├── config.example.json     # 服务端配置示例
└── topology.example.json   # 拓扑结构示例
```

## 快速部署服务端

在主控 VPS 上执行（需 Python 3.10+）：

```bash
DOMAIN="link.example.com" bash <(curl -fsSL https://raw.githubusercontent.com/xhpx7301/Link-topology/main/scripts/install-server.sh)
```

1. 使用 Nginx / Caddy / Nginx Proxy Manager 将你的 HTTPS 域名反代至 `http://127.0.0.1:18860`。
2. 查看初始随机密码并登录网页后台：
   ```bash
   cat /etc/link-monitor/initial-password.txt
   ```
3. 在顶部点击「**后台管理 → 告警与系统**」即可在线修改登录密码、管理告警策略及导入/导出配置。

探针经反向代理连接时，代理需通过 `X-Forwarded-For` 转发客户端地址。主控默认信任本机回环代理。代理运行在容器或其他主机时，在主控 `config.json` 的 `trusted_proxy_cidrs` 中填写实际可信代理的地址或网段。

## 添加新节点与探针（全程网页操作）

1. 打开「**后台管理 → 节点与一键部署**」，点击「**+ 新增节点**」。
2. 在「**链路与探测目标**」中为该源节点添加探测目标（真实 IP/域名、端口、模式与延迟阈值）。
3. 回到「**节点与一键部署**」，点击源节点右侧的「**一键部署**」，复制命令粘贴到对应 VPS 执行。探针首次同步时，主控自动识别 VPS 的公网出口，只保存脱敏后的 IP。出口变化时会在后续同步中更新。
4. 若需对 IX / 中转专线做 **1B Echo 穿透测速**，点击「**生成 Echo 服务端命令**」，在中转目标机执行即可启动 `:18707` 应答服务。

添加国内或公共测速点时，在新增节点抽屉将「**节点类型**」切换为「**国内 / 公共测速点**」，在「**真实测速点 IP / 域名**」填写 IPv4、IPv6 或域名。填写域名时可打开「使用 IPv6」选择 AAAA 记录。勾选执行反向探测的 VPS 后，创建节点会为所选 VPS 各新增一条链路。之后在测速点的编辑抽屉更新地址或模式，关联 VPS 会在下次同步时应用配置（systemd 通常每 30 秒，cron 每分钟）。

## 告警通道配置

编辑主控 `/etc/link-monitor/config.json` 中的 `alert` 字段并重启 `link-monitor.service`：

- **Telegram**：填写 `telegram_bot_token` 与 `telegram_chat_ids`（或通过 `telegram_config_file` / `telegram_token_file` 复用宿主机现有密钥文件）。
- **企业微信**：填写 `wecom_corp_id`、`wecom_agent_id`、`wecom_secret`（可选 `wecom_proxy_base` 反向代理，或通过 `wecom_config_file` 复用现有配置）。
- 配置完成后，可直接在网页「**后台管理 → 告警与系统 → 发送测试告警**」一键自检。

## License

MIT
