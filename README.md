# home-network-policy

家庭 DNS 过滤和局域网分流策略的维护入口。`master` 保存自定义规则与生成脚本，`dist` 发布 AdGuard 可订阅的列表。

## DNS 订阅

```
https://gh-proxy.com/https://raw.githubusercontent.com/hewenyu/home-network-policy/dist/adguard.txt
```

以上为按用户要求配置的 GitHub Proxy 地址；原始地址为 `https://raw.githubusercontent.com/hewenyu/home-network-policy/dist/adguard.txt`。首次切换前核对代理返回文件与发布 SHA256 一致；代理缓存可能使更新延后。

独立 DNS 白名单订阅（在 AdGuard Home 的 **DNS 白名单** 中添加）：

```
https://gh-proxy.com/https://raw.githubusercontent.com/hewenyu/home-network-policy/dist/allowlist.txt
```

它与合并列表同源于 `policy/dns-allow.txt`，当前包括原有三个业务例外和三个已授权的 TNC 主机。`adguard.txt` 仍包含这些例外，现有订阅无需迁移；独立白名单可单独查看和刷新，不会放行整个 `zijieapi.com`。DNS 放行只解除解析过滤，**不等于 DIRECT**；国内/代理选路继续由 Mihomo 策略决定。

每日 UTC 02:17（北京时间 10:17）从三个上游同步，也可在 Actions 手动执行 **Sync DNS upstreams**。本地 DNS 例外始终由本仓库维护。下载失败、规则数量突变或校验失败时不会发布；DNS 端继续使用上一版。

| 上游 | 作用 | 选择理由 |
| --- | --- | --- |
| [AdGuard DNS filter](https://github.com/AdguardTeam/HostlistsRegistry) | 基础广告和追踪拦截 | 已在家中使用，专门提供 DNS 过滤列表 |
| [HaGeZi Light](https://github.com/hagezi/dns-blocklists#light) | 补充广告、追踪及恶意域名 | 选 Light 档，兼顾家庭应用可用性；不启用 Ultimate |
| [AWAvenue 秋风规则](https://github.com/TG-Twilight/AWAvenue-Ads-Rule) | 国内应用广告补充 | 列表较小，补充国内场景 |

合并多个列表不保证零误杀。每次发布保存上游固定 commit、下载内容 SHA256、数量、复杂规则及本地例外冲突报告。纯域名规则去重；复杂规则原样保留，不剥离 URL/查询类型等限制，也不丢弃上游例外或 badfilter。三份列表均按 GPL-3.0 许可保留来源。

## 日常修改位置

| 文件 | 用途 |
| --- | --- |
| `policy/dns-allow.txt` | DNS 放行例外，使用 `$important` 保持本地优先 |
| `policy/dns-block.txt` | 从旧 adhomeRules 和 AdGuard 手写项迁入的个人屏蔽规则 |
| `policy/mihomo/custom-rules.yaml` | 网关现行自定义 DIRECT / 普通 / DMIT / 下载组分流 |
| `policy/mihomo/rules/` | 已审核 AI 源及公司 ASN 策略；不是完整网关配置 |
| `upstreams.json` | 上游清单、固定文件路径和最小规则数量 |
| `docs/DECISIONS.md` | 自定义例外原因与边界 |

```sh
python3 -m unittest discover -s tests -v
python3 scripts/check_policy.py
python3 scripts/build.py
# 使用 Docker 中的 AdGuard 验证实际拦截/放行语义
python3 scripts/verify_adguard.py build/adguard.txt --allowlist build/allowlist.txt
# 重现已缓存输入；不会联网
python3 scripts/build.py --offline --output build-replay
# 更新时用上一发布版的 report.json 做数量变化检查
python3 scripts/build.py --previous /path/to/previous-report.json
```

DNS 订阅随发布自动更新；Mihomo 规则从此仓库维护，但部署仍通过网关现有唯一更新器，按当前源合并、校验、热加载。订阅密钥、代理节点、私密 DNS 地址不存入本仓库。

详见 [维护与回退](docs/OPERATIONS.md)、[例外决策](docs/DECISIONS.md)、[发布说明](docs/SUBSCRIPTION.md)。
