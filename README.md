# surge-rules

个人 Surge 规则自动聚合与去重仓库（仅包含公共域名与公共 IP 规则，**不包含任何私人订阅、内网地址、设备信息或证书**）。

## 目录结构

- `custom/`：自维护规则（Grindr / Hornet / Jack'd / Tinder 广告专项、高频上报 DROP 专项与 Reject 误杀白名单、Apple Intelligence PCC / OHTTP、Antigravity / Google 补充、台湾流媒体补充、国内/美国业务补充）
- `sources.json`：各输出规则集的上游来源、发布位置（`git` / `release`）与去重排除清单
- `scripts/build.py`：纯 Python 标准库构建脚本，拉取上游规则、统一格式化、去重并裁剪被父级 `DOMAIN-SUFFIX` 覆盖的冗余项
- `dist/`：轻量 `RULE-SET` 构建产物（由 GitHub Actions 每天凌晨自动同步更新）
- GitHub Release `latest`：大体积 `DOMAIN-SET` 产物（`Reject.domainset`，不进入 Git 历史）

## 产物清单

| 文件 | 用途 | 对应策略组 |
| --- | --- | --- |
| `dist/RejectDrop.list` | 高频重连广告遥测/事件上报静默丢包（Grindr 实测高频上报 + skk.moe `reject-drop`） | REJECT-DROP |
| Release `latest/Reject.domainset` | 全量广告与追踪拦截（Grindr / Hornet / Jack'd / Tinder 专项 + skk.moe `reject` & `reject_extra`，按白名单剔除误杀项；原生 `DOMAIN-SET`） | REJECT-TINYGIF |
| `dist/RejectExtra.list` | 非域名广告规则与 HTTPDNS IP 防绕过（skk.moe `non_ip/reject` + `ip/reject`） | REJECT |
| `dist/TWMedia.list` | 台湾流媒体（CATCHPLAY+ / LineTV / friDay / KKTV / KKBOX） | 🇹🇼 台湾节点 |
| `dist/HKMedia.list` | 香港流媒体（HBO / NowE / TVB / myTVSUPER 等） | 🇭🇰 香港节点 |
| `dist/YouTube.list` | YouTube | YouTube |
| `dist/Google.list` | Google 全家桶 + Antigravity / Google API / DNS | Google 专线 |
| `dist/ApplePCC.list` | Apple Intelligence PCC / OHTTP / 盲签名 / Siri | Apple |
| `dist/AppleDirect.list` | Apple CDN 与中国大陆本土服务 | DIRECT |
| `dist/AI.list` | ChatGPT / Claude / OpenAI / Grok 等 | 智能助理 |
| `dist/Netflix.list` | Netflix | Netflix |
| `dist/Disney.list` | Disney+ | Disney+ |
| `dist/OverseasCNMedia.list` | 港澳台/海外华语媒体（已剔除国内 B 站/爱奇艺重叠） | 港澳台海外媒体 |
| `dist/UKMedia.list` | 英国流媒体 | 🇬🇧 英国节点 |
| `dist/USMedia.list` | 美国流媒体与美国专用站点 | 🇺🇲 美国节点 |
| `dist/Games.list` | Epic / Sony / Steam / Nintendo | 游戏平台 |
| `dist/ChinaMedia.list` | 国内视频/音乐（BiliBili / iQIYI / ChinaMedia） | 国内媒体 |
| `dist/Direct.list` | 国内常用服务 / CDN / PT / 测速 / 通用直连 | DIRECT |
| `dist/Proxy.list` | 海外常用服务与全量代理聚合 | Proxy |

## 本地手动更新

```bash
python3 scripts/build.py
```

## 发布前检查

保留现有上游聚合、精确去重和父域覆盖裁剪逻辑。`quality.json` 负责在去重后检查：

- 19 个规则集（含 1 个 Release `DOMAIN-SET` 广告拦截集与 18 个 `RULE-SET`）必须完整；每个集合有固定数量下限。
- 相比上一次发布，数量减少超过 20% 或增加超过 50% 时停止发布，等待人工审查。
- 按规则集顺序检查关键域名和 17 个国内游戏域名的根域及示例子域。Apple TV 视频主机 `vod-ap-aoc.tv.apple.com` 仅按完整域名直连。Games 在去重前排除 `domestic_games` 中的根域和子域，保留其他游戏平台。11 个根域应归 Direct，6 个应归 ChinaMedia。归属有误或 Games 中残留受保护的明确域名时停止发布。
- 定时构建下载上游时，超时、临时 DNS 或网络故障、HTTP 408、429、500、502、503、504 最多尝试 5 次，间隔 2、5、15、30 秒。其他构建最多尝试 3 次。遇到数字形式的 Retry-After 会按较长间隔等待，超过 60 秒或格式不支持时停止。空响应、证书错误、规则校验失败不重试。
- 失败时不覆盖 `dist/`。数量阈值是防止异常更新的保护，合理的大规模调整也需要先审查再修改阈值。

```bash
python3 -m unittest discover -s tests -v
python3 scripts/validate_rules.py
python3 scripts/build.py
```

域名回归只模拟 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DOMAIN-WILDCARD；不模拟 IP、DNS、设备条件或完整 Surge 引擎。主配置规则顺序变更时，需要同步审查 `quality.json`，并用 Surge `rule explain` 验证实际策略链。

Push 和 Pull Request 执行离线检查，不立即拉上游改变线上规则。每天的定时任务继续自动更新；需要提前发布时，在 Actions 手动运行并选择 `refresh_upstream=true`。发布任务仅在检查通过后推送，不强制覆盖变化的分支；更新前后产物保留为 Actions artifact 14 天，Git 历史长期保留。失败原因在 Actions 日志中查看。

## 规则冲突与上游差异

AI 自维护清单包含 v0.dev、v0.app、lovable.dev、bolt.new 和 gamma.app。与上游合并时按原逻辑去重。Netflix 的 `exclude_exact` 在父域裁剪之前仅排除 onetrust.com 和 us-west-2.amazonaws.com 两个宽泛后缀，保留服务专属子域。网站负载均衡器另用受限的 AWS 通配规则匹配。Disney 的隐私门户继续由 Disney 列表负责。

报告的 `routing_violations` 单列违反归属约定的情况。即使两个策略出口相同，归属错误仍会阻止发布。`overlap_indices` 使用 `overlaps` 从 0 开始的行号，将重叠分为明确保留的兼容项、按 `audit_policy.assumed_exits` 推定同出口的项和待复核项。出口假设只用于解释报告，实际出口以 Surge 当前选择为准。候选报告在写入 dist 前生成，校验失败时也会上传已生成的报告。

- 跨列表检查按首次命中顺序报告完全重复、父域、关键词和通配符覆盖。后缀使用根域和一个示例子域抽样，不能穷举任意模式的交集。重叠可能是有意安排，因此保留原规则，关键用例错分会阻止发布。
- 共享基础设施检查拦截专用列表对已列共享根域、常见 AWS 区域后缀及宽泛关键词和通配符的匹配。Proxy 是通用兜底。现有 Google 关键词和 Disney 的美东 API Gateway 后缀作为明确例外列在 quality.json 中，报告仍会标出。
- 每天定时、主分支相关推送和手动运行生成只读参考报告。v2fly 递归读取选定 AI、Google、视频、开发、游戏分类，跳过广告、遥测、正则及带过滤条件的 include。Loyalsoldier 的 Google、Apple、iCloud、GFW 补充缺口，Direct 和 Proxy 作为交叉核对标签。仅展示候选，不自动合入。候选的 current 为空表示未命中仓库域名规则，实际仍可能命中设备规则、GeoIP 或 FINAL。

在 Actions 对应运行的 Artifacts 下载 `published-audit-*`、`candidate-audit-*`（构建时）和 `upstream-review-*`。参考报告含两份上游提交号，按上次成功缓存区分新增、变化、消失的候选。首次或缓存失效时建立基线。比较基于本次检出的已发布规则，独立于日常构建，参考源不可用不会覆盖任何规则。报告保留 14 天。

```sh
python3 scripts/audit_rules.py --out reports/published.json
python3 scripts/upstream_diff.py --v2fly /path/to/domain-list-community --loyal /path/to/surge-rules-release --state review-state/last.json --out reports/upstream.json
```

## 本地主配置保护（不上传任何本地文件）

GitHub 自动任务只处理公共规则集，不会编辑本机 Surge 主配置。`scripts/profile_guard.py` 用于每次本地编辑的前置和后置检查：检查 Tailscale 策略和配置段、设备条件、规则、MITM、字幕脚本及本地 Scripts 目录的文件指纹是否保留。

```bash
# 先确认此时的主配置工作正常，再生成本地基线。
python3 scripts/profile_guard.py snapshot /path/to/current.conf /private/path/profile.baseline.json

# 检查待应用配置；候选放在别处时指定实际脚本目录的父目录。
python3 scripts/profile_guard.py check /path/to/candidate.conf /private/path/profile.baseline.json --asset-root /path/to/profile-directory
```

仅调整手动组的默认顺序时，显式指定原配置与允许调整的组：

```bash
python3 scripts/profile_guard.py check /path/to/candidate.conf /private/path/profile.baseline.json \
  --before /private/path/before.conf --asset-root /path/to/profile-directory \
  --reorder 'Google 专线=🇺🇲 美国节点' --reorder 'Youtube=🇺🇲 美国节点'
```

该命令仍要求其他组不变、组成员不变，仅允许指定组把指定选项放在首位。检查通过后，继续使用 Surge CLI 的 `profile section set` 和 section revision 修改单个段；不要覆盖整个主配置。应用后复查实际选择、Tailscale、网关和字幕配置。手动组的默认首项不会覆盖已保存的用户选择。

基线是只包含指纹和本地路径的私有文件，也不要提交。生成基线不会备份配置，编辑前仍应保留可恢复的本地备份。这个检查器不是后台拦截器，不能阻止绕过检查的 GUI、iCloud 或其他编辑器写入；不要在配置已经损坏时重新生成基线。

## 借鉴项目

- [SukkaW/Surge](https://github.com/SukkaW/Surge)：本仓库已经使用其上游内容。其工作流区分构建、部署前检查、产物和发布；这里采用适合小型仓库的发布门槛与产物备份，不重复叠加规则源。
- [Loyalsoldier/surge-rules](https://github.com/Loyalsoldier/surge-rules)：可参考 DOMAIN-SET / RULE-SET 分类和规则顺序说明；其 Google 直连示例不应直接套用到要求 Google 走美国的主配置。本次未新增其规则源。
