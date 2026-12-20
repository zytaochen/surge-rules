# surge-rules

个人 Surge 规则自动聚合与去重仓库（仅包含公共域名与公共 IP 规则，**不包含任何私人订阅、内网地址、设备信息或证书**）。

## 目录结构

- `custom/`：自维护规则（Apple Intelligence PCC / OHTTP、Antigravity / Google 补充、台湾流媒体补充、国内/美国业务补充）
- `sources.json`：各输出规则集的上游来源与去重排除清单
- `scripts/build.py`：纯 Python 标准库构建脚本，拉取上游规则、统一格式化、去重并裁剪被父级 `DOMAIN-SUFFIX` 覆盖的冗余项
- `dist/`：构建产物（由 GitHub Actions 每天凌晨自动同步更新）

## 产物清单

| 文件 | 用途 | 对应策略组 |
| --- | --- | --- |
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

- 16 个规则集必须完整；每个集合有固定数量下限。
- 相比上一次发布，数量减少超过 20% 或增加超过 50% 时停止发布，等待人工审查。
- 按主配置当前规则集顺序，对 Gmail、YouTube、Gemini、OpenAI、Apple PCC、Disney+、台湾视频 CDN 等 25 个域名做首个匹配归属检查。
- 失败时不覆盖 `dist/`。数量阈值是防止异常更新的保护，合理的大规模调整也需要先审查再修改阈值。

```bash
python3 -m unittest discover -s tests -v
python3 scripts/validate_rules.py
python3 scripts/build.py
```

域名回归只模拟 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、DOMAIN-WILDCARD；不模拟 IP、DNS、设备条件或完整 Surge 引擎。主配置规则顺序变更时，需要同步审查 `quality.json`，并用 Surge `rule explain` 验证实际策略链。

Push 和 Pull Request 执行离线检查，不立即拉上游改变线上规则。每天的定时任务继续自动更新；需要提前发布时，在 Actions 手动运行并选择 `refresh_upstream=true`。发布任务仅在检查通过后推送，不强制覆盖变化的分支；更新前后产物保留为 Actions artifact 14 天，Git 历史长期保留。失败原因在 Actions 日志中查看。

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
