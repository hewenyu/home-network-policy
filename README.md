# 家庭 DNS 订阅发布物

订阅地址：https://raw.githubusercontent.com/hewenyu/home-network-policy/dist/adguard.txt

家庭 DNS 使用的 GitHub Proxy 地址：https://github.boki.moe/https://raw.githubusercontent.com/hewenyu/home-network-policy/dist/adguard.txt

源代码与个人规则：https://github.com/hewenyu/home-network-policy/tree/master

每日 UTC 02:17 构建。生成物包括：

- adguard.txt：AdGuard Home 订阅；本地例外使用 important 优先级。
- report.json：来源 commit、SHA256、规则数量、策略版本及本地放行冲突。
- passthrough.json：原样保留的复杂规则，避免剥离限制或丢失上游例外。
- LICENSE：GPL-3.0；上游包括 AdGuardTeam/HostlistsRegistry、hagezi/dns-blocklists、TG-Twilight/AWAvenue-Ads-Rule。

不要手改此分支。需要修改时编辑 master 的 policy 或上游清单。发布失败保留当前版本；原子 Git 提交确保不会下载到半个文件。
