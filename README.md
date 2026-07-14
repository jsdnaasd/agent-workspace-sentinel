# Agent Workspace Sentinel

Agent Workspace Sentinel is a small preflight scanner for repositories that will be handed to a coding agent. It checks repository text, package scripts, sensitive-looking paths, and symlinks before an agent is allowed to run setup, tests, or edits.

中文说明: 这个项目用于在 AI 编程 Agent 接手一个仓库之前做一次轻量检查。它不会替代沙箱或人工审查，而是把 README 注入、危险脚本、敏感文件路径和越界符号链接提前列出来。

## What is implemented

- A Node.js CLI that scans a local workspace and returns Markdown, JSON, or SARIF.
- Deterministic rules for README-style prompt injection, risky shell commands, sensitive file paths, npm lifecycle scripts, and symlink workspace-boundary escapes.
- A sample unsafe workspace with real findings.
- A browser demo for trying the scoring logic from a JSON manifest.
- Tests for the pure scanner and filesystem adapter.

中文说明: 当前实现重点是可解释的规则扫描，而不是调用大模型判断。每个发现都会说明位置、规则、证据和建议处理方式。

## Why this direction

Recent AI coding-agent security discussion has moved from simple prompt quality to workspace trust: repository files can become indirect instructions, and symlinks can blur the boundary between the project directory and the host filesystem. This project was inspired by that direction, including public writing about README or AGENTS.md prompt injection, coding-agent sandbox issues, GitHub agent security validation, and symlink-related advisories.

Useful background links:

- [NVIDIA: Mitigating Indirect AGENTS.md Injection Attacks](https://developer.nvidia.com/blog/mitigating-indirect-agents-md-injection-attacks-in-agentic-environments/)
- [GitHub Advisory GHSA-vp62-r36r-9xqp](https://github.com/advisories/GHSA-vp62-r36r-9xqp)
- [GitHub Changelog: Security validation for third-party coding agents](https://github.blog/changelog/2026-06-09-security-validation-for-third-party-coding-agents/)
- [arXiv: GitInject](https://arxiv.org/abs/2606.09935)

中文说明: 这个方向不是复现某个攻击工具，而是做一个更小的工程化工具: 在 Agent 读取和执行仓库内容之前，先把明显的信任边界问题标出来。

## Architecture

```text
bin/agent-workspace-sentinel.js
  parses CLI flags and prints Markdown, JSON, or SARIF

src/nodeScan.js
  walks a local directory, reads text files, records symlink targets

src/scanner.js
  applies deterministic rules, assigns severity, computes score and status

docs/
  static browser demo for manifest-based scanning

test/
  node:test coverage for rules and filesystem scanning
```

The scanner uses three status levels:

- `pass`: no findings or only very low risk.
- `review`: findings exist and a human should inspect them before agent execution.
- `block`: critical findings or a high cumulative score.

中文说明: 项目分成三层: CLI 负责输入输出，Node 适配层负责读取真实文件系统，核心扫描器只处理结构化 entry 列表。这样测试和浏览器 demo 都可以复用同一类数据结构。

## How to run

Requirements:

- Node.js 18 or newer.

Install and scan the current repository:

```sh
npm install
npm run scan
```

Scan the unsafe fixture:

```sh
npm run demo:scan
npm run demo:json
```

Run directly:

```sh
node ./bin/agent-workspace-sentinel.js ./samples/unsafe-workspace
node ./bin/agent-workspace-sentinel.js ./samples/unsafe-workspace --json
node ./bin/agent-workspace-sentinel.js ./samples/unsafe-workspace --sarif
node ./bin/agent-workspace-sentinel.js ./samples/unsafe-workspace --fail-on review
```

中文说明: 默认输出是 Markdown 报告，适合直接读。`--json` 适合接入脚本，`--sarif` 适合后续接入代码扫描或 CI 展示。

## Verification / tests

```sh
npm test
npm run demo:scan
node ./bin/agent-workspace-sentinel.js . --fail-on none
```

The browser demo can be served from `docs/` by GitHub Pages.

中文说明: 测试覆盖了 README 注入提示、危险命令、npm lifecycle script、符号链接越界和干净仓库通过等场景。

## Known limitations

- Rules are heuristic and will miss subtle attacks.
- The scanner does not execute code or resolve every symlink target recursively.
- Browser demo scans a manifest, not a real local folder.
- It does not replace sandboxing, restricted permissions, dependency review, or secret scanning.
- Some findings may be false positives in legitimate security research repos.

中文说明: 这个项目的定位是预检工具。它适合发现明显风险，但不能证明一个仓库安全。

## Roadmap

- Add `.agent-sentinel.yml` for project-specific allowlists and severity overrides.
- Add GitHub Actions examples that fail on `block` findings and upload SARIF.
- Add Python and Go manifest scanners for common install scripts.
- Add a report mode that groups findings by recommended human action.

中文说明: 后续可以把它变成更接近 CI 工具的形态，支持项目级配置、更多生态的脚本检查和更清晰的审查队列。
