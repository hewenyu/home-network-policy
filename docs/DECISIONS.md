# 已确认的策略与待验证事项

## DNS

- 保留旧 `hewenyu/adhomeRules` 的个人屏蔽规则，以及 AdGuard `user_rules` 中的手写屏蔽；重复项合并，不自行解封西瓜视频、PCDN 或厂商遥测。
- 保留 `cps-api.zve.ccwu.cc`、`ddd.zve.ccwu.cc` 原有 DNS 放行。
- 放行 `dns.weixin.qq.com.cn` 及其下级域。现场国内 DNS 返回 0.0.0.0，导致网关向 0.0.0.0:80 连接被拒绝。旧 217heidai 列表合并的 Cats-Team 规则将其分类为 HTTPDNS；[HaGeZi #10254](https://github.com/hagezi/dns-blocklists/issues/10254) 亦有阻断微信视频的报告并已修复。该放行不扩大到 qq.com.cn，不解除 beacon/trace 的其他拦截，不等于登记页面已验证恢复。
- 新订阅替换原三份启用列表的入口；不再把 217heidai 的聚合规则作为第四层叠加。AdAway 原本禁用，继续禁用。
- 当前启用上游为 AdGuard DNS + HaGeZi Light + AWAvenue；每个源每次下载锁定到 commit，单源规则数变化超过 25% 时停止发布并交由维护者检查。

## Mihomo

迁入的是线上当前文件，不按历史报告重建：

- npmmirror 全域 DIRECT；GitHub Git 的 github.com、ssh.github.com 精确走 DMIT。
- CF 自身登录域、Stripe 走现有 AI 专线 DMIT；不引流全部 Cloudflare 托管网站。
- Grok、Cursor、X/Twitter 和 Microsoft 现有例外走普通代理；旧 AI 清单有历史重合，网关更新器负责应用例外。
- Hugging Face 和 AGY 已批准下载域走下载组；普通 npmjs.org 现有分流不变。
- DNS 上游由网关根据最终流量域名规则派生，不能另写一套失配的分流清单。

本次只迁入 Mihomo 策略，没有变更线上选路。三个腾讯缓存域的海外分流现象尚未与具体失败页面建立因果，不在本次 DNS 迁移中顺手改线。
