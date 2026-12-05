# Rout v0.9.0 稳定性修复验收
基线：`main@7a7e2344fda82a49ac89efef29f1c48ed8aa58a5`。本分支不改变版本号、用户节点配置格式或第三方订阅 API。

| 项目 | 改动与对应代码 | 验证边界 |
| --- | --- | --- |
| P1 节点删除、流量清理 | `App.commit`、`profile_cleanup.go`、`removeTraffic`：将已提交与清理待办分开报告；持久化清理记录，`rout doctor --fix` 可重试并修复中断，校验计量表归属；缺账本时保留能验证的计量记录。 | 真 nftables 的 TCP/UDP、IPv4/IPv6、限额、月度重置及重启仍需独立 Linux 测试机。每个被计量的节点可有一张 Rout 所有的 inet 表，11 张表不是独立故障证据。 |
| P1 聚合备份 | `BackupBundle`、`EncodeBackup`：候选计数、单文件/总字节、JSON 结构均在解码或读大文件前约束；超限省略快照并保留可还原的源定义；还原前复制失败直接终止。 | 历史的完整还原仍非跨节点与订阅源的单一事务；在节点提交后遇到磁盘故障可能需人工恢复。 |
| P1 DNS | `serverConfig`、`ClientConfig`：生成 sing-box 1.14 的 typed local resolver 和默认路由解析器；地址族策略仍应用；`rout apply` 可从未改变的旧状态重建配置。 | 固定 1.14.3 的配置检查不等同于 SOCKS5H 真流量、DNS 故障切换或 resolved/resolvconf 的实机验收。 |
| P1 日志与依赖 | `App.Logs`、`serviceLog`、`rotateLog`：CLI/Web 共用有界日志读取及凭据脱敏；OpenRC 后台轮转限制档案、覆盖面增加；Web 的 ws 锁定版本修复审计问题。 | 明文 SOCKS5/HTTP 的底层 sing-box 可能记录客户端提交的认证字符串，仍保留 fatal，不盲目打开原始日志；完整调试开关有待安全日志出口。 |
| P2 交互 | Telegram 复制 Enter 确认，覆盖、接管、移除操作 Enter 拒绝；统一多选输入、取消和退回。 | OSC 52 实体终端剪贴板行为未验证。 |
| P2 订阅与 TUIC | `RefreshRemoteSource` 拒绝旧订阅配置的在途请求覆盖缓存；TUIC 导入保留显式 UDP 模式，IPv6/转义值有回归。 | Shadowrocket 实体客户端和具体旧版 Mihomo 未复现；Clash 格式仍是 Mihomo 的别名，未新增 Quantumult X 原生格式。 |

发布前应在干净的 Debian/Ubuntu 测试 VPS 和 arm64 主机执行安装、升级、失败回滚、卸载，另在真实 NAT VPS 跑双栈及限额验收。不得在生产机做故障注入。本阶段不标记正式发布。
