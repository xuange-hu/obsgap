# obsgap


[![ci](https://github.com/xuange-hu/obsgap/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/obsgap/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/obsgap/releases/tag/v1)

**AISI 实测：只看动作日志的监控漏掉 45% 的沙箱逃逸。obsgap 把「声明要监控的工具」与「真有规则覆盖的工具」对账，找出监控盲区。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd obsgap
python -m pip install "obsgap @ git+https://github.com/xuange-hu/obsgap@v1"
python -m obsgap --policy config/obs.json
python -m obsgap --policy config/obs.json --format json
python -m obsgap --policy config/obs.json --fail-on critical
```

第一条命令输出：

```text
obsgap report
  scanned   : 8
  findings  : 4
  [medium  ] OG002 obs.json:2 start-only coverage
             evidence: tool=shell mode=start fields=['args']
  [medium  ] OG002 obs.json:3 start-only coverage
             evidence: tool=write mode=full fields=['args']
  [medium  ] OG002 obs.json:4 start-only coverage
             evidence: tool=deploy mode=full fields=['args']
  [medium  ] OG002 obs.json:5 start-only coverage
             evidence: tool=web_search mode=full fields=['args']
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| OG001 | high | tool is used by the agent but no monitoring rule covers it |
| OG002 | medium | monitor records invocation start but not outcome or arguments |
| OG003 | medium | monitor uses a wildcard tool name that matches no declared tool |
| OG004 | critical | shell/write/deploy/exec class tool has zero coverage |

## 设计要点

- Coverage is a set difference: declared tools minus tools with an explicit monitor rule.
- Wildcard monitors are dead rules by design — a wildcard cannot be evidence that a specific high-risk tool was reviewed.
- High-risk tools (shell/write/deploy/exec) are escalated to critical because AISI showed action-only monitoring misses in-context escapes.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：AISI 12-02 可监控性报告（45% 逃逸未被动作监控发现）+ CSA 每日简报要求分钟级出向监控。egressledger 只管出口，trailseal 只验完整性，obsgap 补的是「覆盖度」这一层。

## 许可

MIT — xuange-hu
