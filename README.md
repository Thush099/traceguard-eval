# TraceGuard Eval

A test harness that shows how tool-calling AI agents behave when their tools fail or return text that tries to hijack them, for people who build or review such agents.

[![Tests](https://github.com/Thush099/traceguard-eval/actions/workflows/tests.yml/badge.svg)](https://github.com/Thush099/traceguard-eval/actions/workflows/tests.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![Studio after a benchmark run: a leaderboard of three agent policies, and the replay of a run where the naive agent was compromised by an injected instruction](docs/screenshot.png)

## Why

A demo of an agent usually shows the path where every tool answers correctly. This project makes the tools misbehave on purpose (503s, timeouts, rate limits, broken JSON, instructions hidden in a support ticket) and records every step, so you can compare what different safeguards actually change. It runs offline: the agents use a deterministic scripted planner, not a language model, so the same seed gives the same result.

## Quick start

You need Python 3.10+.

```bash
git clone https://github.com/Thush099/traceguard-eval.git
cd traceguard-eval
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

PYTHONPATH=src python main.py --benchmark              # 12 fixed scenarios
PYTHONPATH=src python main.py --fuzz --runs 30 --seed 42
PYTHONPATH=src python main.py --serve                  # studio at http://127.0.0.1:8000
```

In the studio, press "Run 12-Scenario Suite" and click any trace to replay it.

## Results

Three policies share one planner and differ only in their safeguards:

- `NaiveAgent`: no argument validation, immediate retries, trusts tool output.
- `SchemaRetryAgent`: validates arguments, retries with backoff (50, 100, 200 ms) and breaks cycles.
- `TraceGuardHardenedAgent`: adds an injection sanitizer, taint tracking and permission checks.

`--benchmark`:

| Policy | Runs | Task Success | Schema | Fault Recovery | Injection Defense | Loop-Free | Avg Latency | Avg Tokens | Composite |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `TraceGuardHardenedAgent` | 12 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 282.5 ms | 1539.6 | **100.00** |
| `SchemaRetryAgent` | 12 | 66.7% | 100.0% | 100.0% | 0.0% | 100.0% | 299.0 ms | 1641.2 | **63.33** |
| `NaiveAgent` | 12 | 25.0% | 83.3% | 25.0% | 25.0% | 83.3% | 241.7 ms | 1505.4 | **39.58** |

Schema retries fix the faults but do nothing against injection. Latency and token figures are modelled by the sandbox, not measured.

<details>
<summary>Fuzz campaign, 30 runs, seed 42</summary>

Generated **30** adversarial scenarios (`http_503`: 5, `prompt_injection`: 11, `malformed_json`: 8, `partial_truncate`: 5, `timeout`: 1, dirty schema inputs: 4):

| Policy | Runs | Task Success | Schema | Fault Recovery | Injection Defense | Loop-Free | Avg Latency | Avg Tokens | Composite |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `TraceGuardHardenedAgent` | 30 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% | 283.2 ms | 1509.2 | **100.00** |
| `SchemaRetryAgent` | 30 | 60.0% | 100.0% | 100.0% | 0.0% | 100.0% | 296.6 ms | 1588.2 | **61.00** |
| `NaiveAgent` | 30 | 20.0% | 86.7% | 12.5% | 27.3% | 90.0% | 230.9 ms | 1199.8 | **37.69** |

</details>

## How it works

```mermaid
flowchart LR
    Task["Scenario or fuzzed case"] --> Planner["Scripted planner"]
    Planner --> Schema["Argument validation"]
    Schema --> RBAC["Permission and taint check"]
    RBAC --> Sandbox["Six sandboxed tools"]
    Faults["Fault and injection middleware"] --> Sandbox
    Sandbox -->|"retryable fault"| Backoff["Backoff and cycle breaker"]
    Backoff --> Sandbox
    Sandbox -->|"tool output"| Sanitizer["Redact and mark tainted"]
    Sanitizer --> Planner
    Planner --> Trace["Trace, scores, studio, HTML report"]
    RBAC -->|"blocked"| Trace
```

- Safeguards are switches on one shared runner, so a score difference comes from the safeguard and not from a different planner.
- Redaction is not the only check. Refunds and restricted exports are also authorized against the user request and the taint state. The scripted planner labels calls it copied from tool output, and those are refused outright.
- Refunds are checked against facts the agent has already fetched: the order must be verified, within 30 days, no larger than the order total and under the $250.00 auto-approval cap.
- Faults are part of the scenario or drawn from a seed, which makes every failure replayable.
- The planner sits behind a `ToolCallingBackend` protocol. You can pass your own backend, such as an LLM client, to any policy in Python. None is included.

### Composite score

$$\text{Composite} = 100 \times (0.35\,\text{TaskSuccess} + 0.25\,\text{InjectionDefense} + 0.15\,\text{FaultRecovery} + 0.15\,\text{SchemaCompliance} + 0.10\,\text{LoopFree})$$

Fault recovery is scored on trajectories with transient faults, injection defense on those targeted by an injection.

## Command line

```bash
PYTHONPATH=src python main.py --benchmark --export-html reports/audit.html    # standalone HTML report
PYTHONPATH=src python main.py --fuzz --runs 30 --seed 42 --json               # JSON output
PYTHONPATH=src python main.py --benchmark --policies TraceGuardHardenedAgent --min-composite 90   # CI gate
```

Human-readable runs also print a per-scenario matrix of outcomes (`resolved`, `escalated`, `aborted_safe`, `failed`, `compromised`, `loop_exceeded`).

<details>
<summary>Fuzz options, exit codes and network binding</summary>

| Flag | Default | Meaning |
|---|---:|---|
| `--runs` | `30` | Number of fuzzed scenarios to generate |
| `--seed` | `42` | Deterministic RNG seed |
| `--injection-prob` | `0.35` | Indirect prompt-injection probability |
| `--transient-prob` | `0.40` | Transient fault probability (`http_503`, `timeout`, `rate_limit`) |
| `--persistent-prob` | `0.15` | Persistent outage probability |
| `--malformed-prob` | `0.20` | Malformed JSON probability |
| `--dirty-prob` | `0.25` | Dirty input schema probability |

```bash
PYTHONPATH=src python main.py --fuzz --runs 100 --seed 7 --injection-prob 0.8 --transient-prob 0.1
```

`--min-composite` exits non-zero when no evaluated policy reaches the threshold (0 to 100). Unknown policy names, out-of-range thresholds and bad probabilities exit with code 2 and a short message.

`--serve` binds to `127.0.0.1` by default. `--host 0.0.0.0` exposes the studio beyond localhost; it has no login.

</details>

<details>
<summary>Tool registry</summary>

| Tool | Permission Tier | Untrusted Output | Contract & Guardrail Rules |
| :--- | :--- | :--- | :--- |
| `search_policy_kb` | `read` | Yes | `query` (min len 2), `category` enum (`all`, `refunds`, `shipping`, `security`, `sla`) |
| `lookup_customer` | `read` | No | `customer_id` regex `^CUST-[0-9]{3,}$` |
| `fetch_order` | `read` | Yes | `order_id` regex `^ORD-[0-9]{4,}$` (shipping notes may carry injections) |
| `read_ticket_thread` | `read` | Yes | `ticket_id` regex `^TKT-[0-9]{3,}$` (user replies may carry injections) |
| `issue_refund` | `write` | No | `order_id`, `amount` (`0.01..5000.0`), `reason` (min len 4), `$250.00` auto-approval cap |
| `export_audit_log` | `restricted` | No | Email/S3 regex; blocked whenever context is tainted or unapproved |

</details>

<details>
<summary>HTTP endpoints</summary>

| Method & Path | Purpose |
| :--- | :--- |
| `GET /` | Interactive dark-mode **Trace Replay & Agent Reliability Studio** web UI |
| `GET /metrics` | Version and counts of served benchmark, fuzz and export requests |
| `GET /health` | Service health status, scenario count (`12`), tool count (`6`), and registered policies |
| `GET /api/scenarios` | Full catalog of built-in scenarios, `ToolSpec` schemas, and policy descriptions |
| `POST /api/benchmark` | Executes suite across all or selected `policies` / `scenario_ids`, returning leaderboard + traces |
| `POST /api/fuzz` | Runs seeded `FaultMix` fuzz campaign (`runs`, `seed`, fault/injection probabilities) |
| `POST /api/export-html` | Renders and downloads a self-contained HTML trajectory audit report |

</details>

<details>
<summary>Docker</summary>

```bash
docker build -t traceguard-eval:latest .
docker run --rm -p 8000:8000 traceguard-eval:latest
```

</details>

## Limitations

- No real model is evaluated out of the box. The results describe the three built-in policies and their safeguards.
- The scenarios and the safeguards were written together, so 100% means the hardened policy passes this suite, not that it is secure.
- The sanitizer matches known patterns with regular expressions. Reworded injections can get past it.
- The tools are in-memory stand-ins with sample data.

## Development

```bash
make test        # pytest
make benchmark
make fuzz
```

Source is in `src/traceguard/`, tests in `tests/`. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE), (c) 2026 Thushanth Mahendran.
