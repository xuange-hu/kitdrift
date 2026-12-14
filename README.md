# kitdrift

****Docker Sandboxes 事件：第三方 agent kit 一次「恶意更新」就泄了开发者的 API key。kitdrift 用「版本固定 × 来源校验 × 权限范围」对账，找出「自动跟随更新」的那个 kit。**** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd kitdrift
python -m pip install -e .
python -m kitdrift --kits config/kits.json
python -m kitdrift --kits config/kits.json --format json
python -m kitdrift --kits config/kits.json --fail-on critical
```

第一条命令节选输出：

```text
kitdrift report
  scanned   : 3
  findings  : 2
  [critical  ] KD001 kits.json:2 kit follows latest version
             evidence: docker-agent-kit@latest creds=[api_key]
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
- `--fail-on` 控制退出码；`none` 恒为 0。

## 热点交叉

2026-12 Docker Sandboxes flaw（BleepingComputer / realground）：恶意第三方 agent kit 更新暴露 API key，LLM03:2025 供应链。与 lockdrift(v7) 的 manifest↔lockfile 不同：这里审 agent kit 的更新策略与凭据范围。

## 许可

MIT — xuange-hu
