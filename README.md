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
