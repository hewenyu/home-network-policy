# 维护与回退

## DNS 更新

1. 修改 `policy/dns-allow.txt` 或 `policy/dns-block.txt`，记录范围、原因和故障证据。使用标准纯域名格式；本地文件出现不支持语法会直接失败。
2. 运行单元测试、策略校验和真实构建。检查 `build/report.json`、`passthrough.json` 和规则差异。不要为了通过检查而降低门槛。
3. 提交 master；Actions 校验后发布 dist。日常仅上游变化无需修改 master，定时任务会自动同步。
4. AdGuard 订阅使用 `dist/adguard.txt`，更新间隔沿用 24 小时。需要即时生效时在 AdGuard 刷新过滤列表并清 DNS 缓存。
5. 验证 DNS 返回、AdGuard 命中规则和客户端业务；连接不再 refused 不代表登录或登记流程已成功。

GitHub 定时任务可能延迟，公开仓库长期不活动可能停用 schedule；检查 Actions 最近成功记录和 dist 提交时间，必要时手动运行。失败必须修复后再发布，不使用不完整上游集合。

## DNS 回退

可以临时把订阅指向 `https://raw.githubusercontent.com/hewenyu/home-network-policy/<已验证dist提交>/adguard.txt`，冻结到已知版本。修复 master 后恢复 dist 地址。服务器切换前的配置和过滤缓存备份位置记录在仓库外共用运维记忆；恢复时保留此后用户其他配置变更。

## Mihomo 维护入口

`policy/mihomo` 是今后人工修改策略的源。线上 `/etc/mihomo` 是已部署副本，不能改完服务器却忘记回写仓库。

部署前先读共用网关记忆和当前 RUNBOOK，检查线上与仓库差异；原样保留节点、订阅、runtime、下载组及公司 ASN 模块。只将批准变化同步到相应源文件，使用当前 `/usr/local/sbin/mihomo-update-subscription` 的既有合并流程生成 config、校验后热加载。禁止将历史 AI pins 直接覆盖成生效选路。

本仓库的定时任务只发布 DNS，不自动执行 SSH 或修改 Mihomo。运行状态、备份、验证时间和凭据都在仓库外维护。
