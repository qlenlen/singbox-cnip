# singbox-cnip

基于 [DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata) 的 sing-box `cnip.srs`，
每隔 **3 小时**自动解析 `targets.txt` 中域名的真实 IP，
把这些 IP 从 CN IP 集合中精确剔除后重新编译发布。

生成结果已通过反编译回读校验：被剔除的 IP 不会被任何前缀覆盖，其余地址段保持原样。

## 订阅地址

| 用途 | 地址 |
| --- | --- |
| Release（推荐，稳定） | `https://github.com/qlenlen/singbox-cnip/releases/latest/download/cnip.srs` |
| 仓库 raw | `https://raw.githubusercontent.com/qlenlen/singbox-cnip/main/cnip.srs` |
| 国内加速（gh-proxy） | `https://v6.gh-proxy.org/https://raw.githubusercontent.com/qlenlen/singbox-cnip/main/cnip.srs` |

## sing-box 配置示例

```json
{
  "route": {
    "rule_set": [
      {
        "tag": "cnip",
        "type": "remote",
        "format": "binary",
        "url": "https://github.com/qlenlen/singbox-cnip/releases/latest/download/cnip.srs",
        "download_detour": "direct",
        "update_interval": "6h"
      }
    ],
    "rules": [
      { "ip_is_private": true, "outbound": "direct" },
      { "rule_set": "cnip", "outbound": "direct" }
    ],
    "final": "proxy"
  }
}
```

`targets.txt` 中域名 解析出的 IP 不再被 `cnip` 命中，因此会落到 `final`（代理）出站。

## 工作方式

1. 通过阿里、腾讯（DNSPod）、Google、Cloudflare 的 DoH 以及系统解析器解析 `targets.txt` 里的域名，
   取所有 A/AAAA 结果的并集（不同线路解析结果可能不同，取并集更保险）。
2. 下载上游 `cnip.srs`，用官方 `sing-box` CLI 反编译为 JSON。
3. 从 CIDR 列表中扣除解析出的 IP。若某个 IP 被一条大前缀覆盖（例如 `150.158.0.0/16`），
   会把该前缀拆成"仅缺少这一个地址"的最小前缀集合，不影响同段内其他地址。
4. 重新编译 `cnip.srs`，再反编译回读，确认：
   - 被剔除的 IP 不再被任何前缀覆盖；
   - 条目数量没有异常缩水；
   - 编译结果与 `cnip.json` 完全一致。

## 自动更新

- 定时：GitHub Actions `cron: "23 */3 * * *"`（UTC，实际可能延迟数分钟到数十分钟）。
- 手动：Actions → **Update cnip.srs** → *Run workflow*。
- 只有语义变化（IP 集合变化或上游规则变化）才提交，避免产生空提交。
- 每次更新会同时刷新仓库内的 `cnip.srs` / `cnip.json` 与 `rolling` Release 资产。

GitHub 对长期无活动的仓库会暂停定时任务；本仓库每次运行都会产生提交（有变化时），
若发现长期未更新，手动触发一次即可。

## 文件说明

| 路径 | 说明 |
| --- | --- |
| `cnip.srs` | 最终产物，sing-box binary 规则集 |
| `cnip.json` | 对应的明文规则集，便于审阅与自行二次加工 |
| `targets.txt` | 需要剔除真实 IP 的域名列表，每行一个 |
| `data/resolved.json` | 最近一次内容变更时的解析明细、剔除的 IP、上游校验和与产物哈希 |
| `scripts/update.py` | 完整生成与校验逻辑，仅依赖 Python 标准库 + sing-box CLI |

## 本地生成

```bash
python3 scripts/update.py          # 首次会自动下载 sing-box CLI 到 .cache/
SING_BOX=/path/to/sing-box python3 scripts/update.py   # 使用已有的 sing-box
```

需要 Python 3.9+。脚本会就地更新 `cnip.srs`、`cnip.json`、`data/resolved.json`。

## 注意事项

- 如果客户端同时启用了 geosite 的域名规则（如 `geosite:cn`、`geosite:geolocation-cn`），
  该域名可能仍会命中**域名规则**走直连。本仓库只处理 IP 规则集，必要时请额外加一条域名规则覆盖。
- DNS 结果存在地域与缓存差异，客户端侧也可能缓存旧 IP；切换后建议重启 sing-box 或等待 DNS 缓存过期。
- 上游 `cnip.srs` 的更新频率未知，本仓库最多滞后约 3 小时加上执行延迟。

## 致谢

规则数据来自 [DustinWin/ruleset_geodata](https://github.com/DustinWin/ruleset_geodata)，
编译与反编译使用 [SagerNet/sing-box](https://github.com/SagerNet/sing-box)。
