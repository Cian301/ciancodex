---
name: ciancodex
description: 在 Windows x64 部署、迁移或排查走 Clash Verge Rev 专用固定出口的 Brave 配置，实测公网出口、WebRTC 与 DNS 泄露。适用于独立 Brave profile、手动中转跟随、禁止直连回退及出口只监测模式。
---

## 部署

1. 用目标机的 Python 3.12+ 运行 `scripts/deploy.py scan`。只读检查用户级 Brave 签名和版本、Mihomo、专用端口及当前可用的 Clash 手动组。已有部署先查 `status`，保护其 profile、绑定和本机配置。扫描报缺项时读 [部署参考](references/windows.md)。
2. 从用户取得该机应使用的**精确公网 IPv4**。使用已确认的手动组。候选不明确时只列名称让用户选。要求该组实际选中固定 SOCKS5，且其 dialer 指向具体中转。脚本在本机读取并绑定当前路由，Clash 的节点选择由用户操作。
3. 执行 `setup --exit-ip <公网IPv4> --group <已确认组>`，然后执行 `verify`。用户指定地区时，在 `setup` 加 `--exit-country <两字母代码>`，验收同时核对 Cloudflare 返回的地区。只用无账号请求，核对网关与浏览器的精确出口、完整 ICE 测试和 DNS 查询证据。外部检测站不可用时把对应项目记为未验证。
4. 只有 `verify` 通过才执行 `publish` 创建桌面入口。报告实际入口、测试出口、WebRTC 和 DNS 结果。让用户平时从该入口打开专用 Brave。

## 部署边界

- 独立配置目录，专用 HTTP 网关默认 `127.0.0.1:17894`，内部 Mihomo 和控制端口只监听回环。浏览器和出口探测走同一专用核心。主 Clash 只读跟随，独立核心唯一转发规则指向绑定的固定 SOCKS5。
- 出口探测只监测。3.5 秒探测预算到期或 IP 不符会出告警，转发继续使用绑定链路。手动停止、独立核心退出、入口跟随失效会关闭转发和旧连接。更换中转按 [部署参考](references/windows.md) 保持原固定 SOCKS5。
- 只操作专用 Brave 和本技能运行目录。保留普通浏览器、系统代理、时区、语言、时钟与防火墙。使用 Brave 原生隐私设置和启动参数；没有网站注入、调试附着或账户导入。范围为该专用窗口及实测场景。
