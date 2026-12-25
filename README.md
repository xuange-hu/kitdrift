# kitdrift


[![ci](https://github.com/xuange-hu/kitdrift/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/kitdrift/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/kitdrift/releases/tag/v1)

**Docker Sandboxes 事件：第三方 agent kit 一次「恶意更新」就泄了开发者的 API key。kitdrift 用「版本固定 × 来源校验 × 权限范围」对账，找出「自动跟随更新」的那个 kit。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd kitdrift
python -m pip install "kitdrift @ git+https://github.com/xuange-hu/kitdrift@v1"
python -m kitdrift --kits config/kits.json
python -m kitdrift --kits config/kits.json --format json
python -m kitdrift --kits config/kits.json --fail-on critical
```

第一条命令输出：

```text
kitdrift report
  scanned   : 3
  findings  : 7
  [critical] KD001 kits.json:1 kit follows latest version
             evidence: docker-agent-kit@latest
  [critical] KD001 kits.json:3 kit follows latest version
             evidence: helper@@next
  [high    ] KD002 kits.json:1 kit has credential scope
             evidence: docker-agent-kit: creds=['api_key']
  [high    ] KD003 kits.json:1 no integrity pin on kit
             evidence: docker-agent-kit: integrity=null
  [high    ] KD002 kits.json:3 kit has credential scope
             evidence: helper: creds=['token']
  [medium  ] KD004 kits.json:1 auto-update without review
             evidence: docker-agent-kit: auto_update=true
  [medium  ] KD004 kits.json:3 auto-update without review
             evidence: helper: auto_update=true
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| KD001 | critical | kit version is unpinned (latest/@next) and auto-updates |
| KD002 | high | kit is granted credential/secret access |
| KD003 | high | kit has no hash/signature integrity check |
| KD004 | medium | updates apply with no approval step |

## 设计要点

- Version pinning follows the rfind('@') rule: @scope/kit@1.2.3 is pinned, @scope/kit@next is not.
- A kit holding credentials and following latest simultaneously is the critical combination from the Docker incident.
- Integrity and auto-update are independent signals so a pinned-but-unreviewed kit is still visible.
- Empty credential list is treated as reviewed only when an explicit scope field exists.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026-12 Docker Sandboxes flaw（BleepingComputer / realground）：恶意第三方 agent kit 更新暴露 API key，LLM03:2025 供应链。与 lockdrift(v7) 的 manifest↔lockfile 不同：这里审 agent kit 的更新策略与凭据范围。

## 许可

MIT — xuange-hu
