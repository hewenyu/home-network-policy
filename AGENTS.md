# 家庭网络策略维护约定

默认中文。这里是家庭网络自定义规则和 DNS 订阅构建的维护入口。

- 先读 README.md、docs/DECISIONS.md、docs/OPERATIONS.md；涉及在线网关时还要读仓库外共用记忆 `/Users/yueban/.codex/memories/lan-gateway.md`。
- DNS 放行不等于 DIRECT。域名走 DIRECT 仍可能被 AdGuard 返回 0.0.0.0。
- 手写规则只改 policy；build 输出和 dist 分支是生成物。修改时记录原因、范围、证据和验证结果。
- 保留用户明确屏蔽项、放行项和已确认选路。不能为了消除日志把全部微信/腾讯域名放行。
- policy/mihomo 是现行自定义策略源；旧 AI pinned/managed 文件保留历史原文，Grok/Cursor/X/Microsoft 的有效例外由自定义源和网关现有更新器处理，不能直接拼接恢复旧选路。
- 不提交任何代理订阅、节点凭据、私密 DoH 路径、登录信息或完整流量日志。运行环境及部署记录在仓库外维护。
- 必要检查：`python3 -m unittest discover -s tests -v`、`python3 scripts/check_policy.py`；DNS 构建改动还须真实构建，并与已发布 report.json 比较。
- 定期任务仅生成 DNS 订阅；不自动下发 Mihomo 选路、不改变网关节点、不调整 ASN 公司范围。
- 更新失败、源异常缩减、复杂规则解析异常时保留上一版发布物，不静默发布部分来源。
