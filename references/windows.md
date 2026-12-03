# Windows 部署与排查

## 首次部署

用同一个 Windows x64 Python 3.12+ 运行所有命令。已有 Python 时可在独立虚拟环境里用 `python -m pip install -r scripts/requirements.txt` 安装 PyYAML。Brave 缺失时从 [Brave 官方下载](https://brave.com/download/)，经授权选择当前用户安装。不从第三方下载工具，也不自动提升权限。Clash 使用 [Clash Verge Rev 官方版本](https://github.com/clash-verge-rev/clash-verge-rev)，Mihomo 优先取正在运行的 Clash 安装目录。若有多个候选，可在子命令前传 `--core <本机官方 Mihomo 路径>`。Clash 使用非默认配置位置时传 `--clash-dir <实际配置目录>`。

在技能目录下运行以下命令，把示例占位符替换为目标机输入。

```powershell
python -B scripts/deploy.py scan
python -B scripts/deploy.py setup --exit-ip '<预期公网IPv4>' --group '<Clash 手动组>'
python -B scripts/deploy.py verify
python -B scripts/deploy.py publish
```

用户指定地区时，在 `setup` 中加入 `--exit-country JP`（按实际地区代码填写）。首次验收和中转切换会核对精确 IPv4 与 Cloudflare 的 `loc` 字段。配置了地区时，检测结果缺少地区或报告其他地区都会使这两步校验失败。日常出口探测仍采用只监测模式。

默认运行目录为 `%LOCALAPPDATA%\Ciancodex`。三个专用端口为 17894、17895、17896。有占用时先核对进程归属。若同机已有使用这组端口的可用部署，维护已有部署。脚本不会关停其他代理或重配普通浏览器。扫描仅列出当前实际选中固定 SOCKS5 且能解析到具体中转的 `select` 组。Clash 自动组、DIRECT、共享出口和嵌套自动路径均不适用。如果没有合格组，先由用户在 Clash 选好现有固定 SOCKS5 与中转，再扫描；不代用户改订阅、拨号或节点。

配置由两个连续的本机只读快照建立。支持经进程身份校验的 Clash 本地控制管道，含已知的 sidecar-release/production 真实实例差异。最终节点的连接参数只留在本机的 `core/config.yaml`。新 profile 与专用下载目录都在运行目录下。安装目录、配置、浏览器数据以及验收记录均随主机生成；迁移时在新电脑重跑，GitHub 只放技能源码。

## 验收与维护

- `verify` 应在专用 profile 完全退出后运行，保留普通窗口。它启动专用无账号测试窗口，对照真实网关和浏览器公网 IP、多个 STUN 的 ICE 事件/SDP/stats、IPv4 和 IPv6 本地 UDP，以及随机域名的代理 CONNECT、浏览器 DNS 事件、Windows DNS 缓存与公开解析器回执。网络日志短暂存于本机临时目录。零地址占位符不作为可用 ICE 候选。验收成功才允许创建和使用桌面入口。
- 在检测站点选 **My IP** 或重新打开当前公网 IP 页面。搜索框里的手工查询 IP 是被查询对象。检测结果须来自专用窗口。若看到普通网络 IP 或 WebRTC 外露，核对进程的独立 profile、17894 显式代理、禁用回环绕过、QUIC 和本地目标解析的参数，然后核对 `Default/Preferences` 的 WebRTC 字段、`Local State` 的 Secure DNS 设置与实际 UDP/DNS 结果。
- `ERR_PROXY_CONNECTION_FAILED` 先查看网关监听和进程身份，`ERR_TUNNEL_CONNECTION_FAILED` 先核对核心转发、中转和目标站可达性。单次测 IP 超时属于监测告警。实际线路失效仍可能使网页打不开。出口 IP 不符也只告警，先检查实际 SOCKS5 和出口；需要停用可执行 `stop`。
- 切中转时只在 Clash 手工选择已经确认的具体节点，并保留最终 SOCKS5。跟随器会短暂停流、清掉旧转发，重新加载专用核心，核对选中链路及切换后的公网出口。恢复后定期探测仍按只监测处理。
- Brave 更新后，先正常退出专用 profile，执行 `rebind` 重新核验签名与 SHA-256，再执行 `verify` 和 `publish`。Mihomo 或本技能代码更新时保留旧运行目录并按实机路径重新审核绑定、测试和切换；安装脚本拒绝覆盖现有运行目录。
- 回滚运行行为用 `stop`。确认网关端口释放后，可移走本技能创建的快捷方式，保留运行目录供恢复。执行 `resume` 只会移除本技能的手动停止标记。用户已有的锁不应删除。
