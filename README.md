# Link-Topology

轻量级、零外部依赖的多链条网络拓扑监控与云端下发探针系统。专为个人多跳中转、IX 专线、均衡入口及 NAT 落地节点的可视化监控而设计。

## 核心特性

- **零依赖极致轻量**
  - 服务端纯 Python 3 标准库 + SQLite WAL 模式，常驻内存仅 ~14 MB。
  - 前端单文件自包含（零外部 CDN），内置 10 种 SVG 矢量国旗（CN / HK / TW / MO / JP / SG / US / DE / GB / KR）与深浅色主题切换。
  - 探针采用 `systemd timer` 或 `crond` 单次触发模式，空闲时无需常驻探针进程。默认每 30 秒探测一轮，`cron` 按整分钟向上取整。支持 Debian / Ubuntu（Python 3）及无 Python 的 Alpine / LXC 容器（纯 `sh + curl + ping`）。
- **云端集中下发配置 + 一键安装命令**
  - 在网页「**后台管理**」中新增节点后，点击「**一键部署**」生成 **10 分钟有效期的签名安装命令**（不在 URL 暴露永久 Token），粘贴到目标 VPS 回车即上线。
  - 探针每次运行自动从主控拉取属于本节点的最新探测目标清单（内置本地缓存兜底）。后台修改目标、端口或阈值后，探针在下次同步时应用配置。
- **真实专线穿透测速（1B Echo）**
  - 支持普通 `TCPing`（IPv4/IPv6）、附带 ICMP 丢包率探测，以及针对深港 IX 等四层转发专线的 **1 字节 TCP Echo 穿透测速**（避免仅测到入口机本地握手的“假延迟”）。
- **交互式拓扑画布与流动动效**
  - 单击节点或连线自动沿分组追踪全链路上下游并汇总**端到端总延迟**，再次点击展开右侧详情抽屉（含 30m / 1h / 6h / 24h 曲线、**可用率 SLA** 与 **抖动 Jitter**）。
  - 链路支持按实时延迟自适应速度的**流光数据粒子动效**（支持一键开关）、自适应画布缩放、「编辑拓扑」拖拽排版与 Komari 风格卡片/列表双视图。
- **内置 7 标签页后台管理与备份灾备**
  - 在线管理节点（含修改 ID 自动级联更新、节点级静音开关）、探测目标（含链路 ID 二次修改与「复制新建」）、分组拖拽排序、通知通道与可自定义防抖/滑动窗口判定参数、30 天告警事件日志、SQLite 在线热备与系统账号管理。
  - 表单类编辑/新增/复制采用居中二级弹窗，节点与链路详情保留右侧联动抽屉（`30m / 1h / 6h / 24h` 走势曲线、**可用率 SLA** 与 **抖动 Jitter**）。
- **防抖、抗毛刺与根因收敛告警**
  - 原生支持 **Telegram Bot** 与 **企业微信自建应用**并行推送（可直接在网页后台配置）。
  - 近 5 分钟滑动窗口默认采用**延迟中位数抗毛刺**、连续失败防抖（按链路自身新样本独立计数）、节点失联告警、恢复通知、单链路/单节点静音开关，以及多条上游指向同一目标同时故障时的**根因收敛告警**。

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

添加国内或公共测速点时，在新增节点抽屉将「**节点类型**」切换为「**国内 / 公共测速点**」，在「**真实测速点 IP / 域名**」填写 IPv4、IPv6 或域名。填写域名时可打开「使用 IPv6」选择 AAAA 记录。勾选执行反向探测的 VPS 后，创建节点会为所选 VPS 各新增一条链路。之后在测速点的编辑抽屉更新地址或模式，关联 VPS 会在下一轮探测时同步配置。

## 告警通道配置

登录网页后进入「**后台管理 → 通知设置**」，可在线配置 Telegram Bot 与企业微信应用参数、自定义触发策略与近 5 分钟滑动窗口判定参数，并直接点击测试按钮一键自检。

「**探测与通知策略**」可将探测间隔设为 15～120 秒，每 15 秒一档。`systemd` 节点按设定间隔探测，`cron` 节点向上取整到 60 或 120 秒。已有旧版探针需通过「节点与一键部署」重新部署一次，之后会在每次同步配置时更新后续探测间隔。

## IX 主备切换

支持使用 Realm 的 Linux 前置。把 `scripts/link-ix-failover.py` 放到 `/usr/local/sbin/`，将同名的 `.service` 和 `.timer` 放到 `/etc/systemd/system/`。按 `scripts/link-ix-failover.example.json` 在 `/etc/link-ix-failover.json` 配置实际对端、探测链路 ID 和端口。状态使用本机 `/etc/link-probe.json` 内的探针凭据上报。启用 `link-ix-failover.timer` 后，已登录的看板会显示实际线路与两条支路状态，切换和双线故障会记入事件日志。

`observe` 只记录判定，`auto` 执行切换。每 5 秒从前置分别检查两条支路的 1B Echo 和业务 TCP 端口。主线连续失败 3 次、备线连续成功 3 次才切换。规则仅匹配指定 Realm 服务向原主线业务端口发起的 TCP 和 UDP 流量。双线都异常时保留当前线路。主线连续成功 12 次后，可在前置运行 `sudo python3 /usr/local/sbin/link-ix-failover.py --return-primary` 回切。部署前可使用 `--check` 验证内核接受切换规则。

启用 Web 手动切换时，在前置的 `/etc/link-ix-failover.json` 中保存独立的 `control_token`，在主控配置的 `ix_control_hashes` 中按探针节点 ID 保存令牌的 SHA-256 十六进制摘要。管理员可在「后台管理 → IX 主备切换」提交请求。前置再次确认目标线路健康后切换新连接并回报结果。待处理请求有效 30 秒。

## 自动化测试

仓库内提供零外部依赖的 Python 标准库测试套件：

```bash
python3 -m unittest discover -s tests
```

## License

MIT
