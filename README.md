# 家庭 DNS 订阅发布物

订阅地址：https://raw.githubusercontent.com/hewenyu/home-network-policy/dist/adguard.txt

家庭 DNS 使用的 GitHub Proxy 地址：https://gh-proxy.com/https://raw.githubusercontent.com/hewenyu/home-network-policy/dist/adguard.txt

独立白名单：https://raw.githubusercontent.com/hewenyu/home-network-policy/dist/allowlist.txt

白名单 GitHub Proxy 地址：https://gh-proxy.com/https://raw.githubusercontent.com/hewenyu/home-network-policy/dist/allowlist.txt

在 AdGuard Home 的 **DNS 白名单** 中添加独立白名单；屏蔽列表继续订阅 `adguard.txt`。两份文件从同一个 `policy/dns-allow.txt` 生成，原合并列表保留全部本地例外以兼容已有安装。白名单只解除 DNS 屏蔽，不代表流量会走 DIRECT。三个 TNC 例外只覆盖 `tnc0-aliec2.zijieapi.com`、`tnc0-alisc1.zijieapi.com`、`tnc3-bjlgy.zijieapi.com`；其他 TNC 与监测域不随之放行。

源代码与个人规则：https://github.com/hewenyu/home-network-policy/tree/master

每日 UTC 02:17 构建。生成物包括：

- adguard.txt：AdGuard Home 订阅；本地例外使用 important 优先级。
- allowlist.txt：独立的本地 DNS 白名单；使用 important 优先级，不包含上游白名单或任何屏蔽规则。
- report.json：来源 commit、SHA256、规则数量、策略版本、本地放行冲突及独立白名单 SHA256。
- passthrough.json：原样保留的复杂规则，避免剥离限制或丢失上游例外。
- LICENSE：GPL-3.0；上游包括 AdGuardTeam/HostlistsRegistry、hagezi/dns-blocklists、TG-Twilight/AWAvenue-Ads-Rule。

不要手改此分支。需要修改时编辑 master 的 policy 或上游清单。发布失败保留当前版本；原子 Git 提交确保不会下载到半个文件。
