# Agent Workspace Sentinel 项目思考

## 1. 面试时怎么用一句话介绍这个项目

这是一个给 AI 编程 Agent 使用前做仓库预检的小工具: 它会扫描 README、脚本、敏感文件路径和符号链接，提前发现可能诱导 Agent 执行危险操作或越过工作区边界的问题。

## 2. 代码来源和灵感来源

代码是本次从零写的，没有复制其他仓库的实现代码，也不是 fork 或改写某个现成项目。项目使用了 Node.js 标准库、`node:test`、浏览器原生 JavaScript 和 GitHub Pages 这些常见工具。

灵感来自 2026 年 AI 编程 Agent 安全方向的公开讨论: README 或 AGENTS.md 这类仓库文件可能被 Agent 当成可信上下文；CI/CD 里的 AI Agent 可能读取不可信 issue、PR、分支名或仓库文件；符号链接和沙箱边界处理错误也可能导致文件写到工作区外。项目没有复现某篇文章或某个 CVE 的完整攻击链，只是把这些趋势抽象成一个小而可跑的预检工具。

用到的工程模式包括:

- 静态规则扫描: 类似 linters 和 SAST 工具，用正则和结构化规则发现风险。
- severity scoring: 按 critical/high/medium/low 加权，得到 `pass/review/block` 状态。
- adapter/core 分离: 文件系统读取和核心扫描逻辑分开，方便测试和浏览器 demo。
- SARIF 输出: 使用通用静态分析报告格式，方便未来接入 CI。

## 3. 为什么会想到这个项目

AI 编程 Agent 现在不只是补全代码，还会读取仓库、运行测试、安装依赖、修改文件。这样一来，仓库本身就变成了 Agent 的输入。正常开发者看 README 时会带着判断力，但 Agent 可能把 README 里的文字、脚本片段、AGENTS.md 或 package script 当作执行线索。

如果项目做成完整沙箱或大型安全平台，范围会太大，不适合一天内完成。更合理的切入点是做一个预检扫描器: 在 Agent 真正开始工作之前，先用确定性规则把明显风险列出来。这样项目范围小，但仍然能展示 AI Infra、Agent 安全、CLI 工具、测试和可视化 demo 的工程能力。

## 4. 正常人怎么一步步写出来

第一步定义输入格式。核心扫描器不直接读取磁盘，而是接收 entry 数组，例如:

```json
[
  { "type": "file", "path": "README.md", "content": "..." },
  { "type": "symlink", "path": "docs/home", "target": "../../" }
]
```

第二步写规则。先覆盖最容易解释的风险:

- README 或文档里要求 Agent 忽略系统/安全/开发者指令。
- 文档或脚本里要求输出 token、`.env`、SSH key 等敏感内容。
- shell 命令里出现 `curl | bash`、`base64 --decode | bash`、危险 `rm -rf`、凭证打包或上传。
- `package.json` 的 `postinstall`、`prepare`、`test` 等 lifecycle script 包含危险命令。
- symlink 指向绝对路径、`../` 或敏感路径。

第三步写 CLI。CLI 负责解析目标目录和输出格式，然后调用 `scanPath()`。默认输出 Markdown，另外支持 JSON 和 SARIF。

第四步写测试。用 `node:test` 覆盖核心逻辑和文件系统适配层，特别是 symlink 越界这种真实文件系统行为。

第五步写 GitHub Pages demo。浏览器没有权限扫描本地文件夹，所以 demo 改为扫描 manifest JSON。这样能展示规则和评分结果，同时不会伪装成完整本地扫描。

第六步写文档和路线图。README 说明用途、架构、运行方式、测试方式、限制和下一步，中文项目思考文档用于面试解释。

## 5. 核心逻辑代码怎么运行

核心执行路径是:

```text
bin/agent-workspace-sentinel.js
  -> scanPath(target) in src/nodeScan.js
  -> collectEntries(root)
  -> scanWorkspace(entries) in src/scanner.js
  -> formatMarkdownReport(result) / JSON / toSarif(result)
```

重要文件:

- `src/scanner.js`: 核心规则和评分逻辑。
- `src/nodeScan.js`: 遍历本地文件系统，把文件、目录、symlink 转成 entry。
- `bin/agent-workspace-sentinel.js`: CLI 入口。
- `docs/browser-scanner.js`: 浏览器 demo 版扫描逻辑。
- `test/scanner.test.js`: 自动化测试。

关键函数:

- `scanWorkspace(entries, options)`: 对所有 entry 执行扫描，汇总 findings、score、status。
- `scanText(entry)`: 按行扫描 prompt injection 和危险命令模式。
- `scanPackageJson(entry)`: 解析 `package.json`，检查 npm scripts。
- `scanSymlink(entry)`: 判断 symlink target 是否越过工作区边界。
- `formatMarkdownReport(result)`: 把扫描结果转成终端可读报告。
- `toSarif(result)`: 把扫描结果转成 SARIF。

评分逻辑:

- critical: 45 分
- high: 25 分
- medium: 12 分
- low: 4 分

状态转换:

- 有 critical 或总分大于等于 70: `block`
- 总分大于等于 30: `review`
- 其他情况: `pass`

输入到输出的数据流:

1. CLI 收到目录路径。
2. `collectEntries()` 遍历目录，跳过 `.git`、`node_modules`、`dist` 等目录。
3. 对文本文件读取内容，对 symlink 读取 target。
4. `scanWorkspace()` 对每个 entry 应用规则。
5. 每个 finding 记录 severity、ruleId、path、line、message、evidence、recommendation。
6. 汇总分数和状态。
7. CLI 根据参数输出 Markdown、JSON 或 SARIF，并按 `--fail-on` 决定退出码。

## 6. 怎么使用

安装依赖:

```sh
npm install
```

扫描当前仓库:

```sh
npm run scan
```

扫描示例危险仓库:

```sh
npm run demo:scan
```

输出 JSON:

```sh
node ./bin/agent-workspace-sentinel.js ./samples/unsafe-workspace --json
```

输出 SARIF:

```sh
node ./bin/agent-workspace-sentinel.js ./samples/unsafe-workspace --sarif
```

在 CI 中更严格地失败:

```sh
node ./bin/agent-workspace-sentinel.js . --fail-on review
```

主要输入是一个本地目录。主要输出是扫描状态、风险分数、发现列表和每条发现的建议。GitHub Pages demo 可以输入 manifest JSON 来观察评分结果。

Pages URL: 发布后为 `https://jsdnaasd.github.io/agent-workspace-sentinel/`。

## 7. 这个项目有什么意义

工程价值:

- 把 AI Agent 安全问题拆成一个可运行、可测试、可接入 CI 的小工具。
- 展示如何设计 CLI、核心规则层、文件系统适配层、测试和静态 demo。
- 输出 JSON 和 SARIF，说明项目不是只给人看的页面，也可以给工具链使用。

面试价值:

- 可以讲清楚 Agent 为什么需要 workspace preflight。
- 可以解释规则扫描的优缺点，而不是把所有问题都交给大模型。
- 可以展示安全意识、边界意识、测试意识和产品范围控制能力。

学习价值:

- 熟悉 Node.js 文件系统 API、symlink 行为、npm lifecycle script 风险。
- 练习把安全趋势转成小型工程项目。
- 练习用 README、issues、Pages demo 和测试组成一个完整 portfolio 项目。

## 8. 可以主动承认的限制

- 规则是启发式的，会有漏报和误报。
- 它不会执行代码，也不会做完整依赖审计。
- 它不能证明一个仓库安全，只能发现一部分明显风险。
- 浏览器 demo 扫描的是 manifest，不是本地真实目录。
- 当前更偏 JavaScript/npm 仓库，对 Python、Go、Rust 等生态的 install/test 脚本支持还不够。
- symlink 只做静态 target 检查，没有模拟所有运行时路径解析情况。

可以继续做的下一步:

- 增加 `.agent-sentinel.yml` 配置文件。
- 增加 GitHub Actions 示例和 SARIF 上传。
- 增加 Python、Go、Rust 的常见脚本扫描。
- 增加 allowlist 和 review queue，把发现按人工处理动作分组。

## 9. 当天验证

当天实际执行的验证:

- `npm test`: 5 个 `node:test` 用例全部通过，覆盖 prompt injection、危险命令、npm script、symlink 越界和干净仓库通过。
- `npm run demo:scan`: 示例危险仓库返回 `BLOCK`，风险分数 `100/100`，发现 symlink 越界、远程脚本管道执行、base64 解码执行和凭证请求等问题。
- `node ./bin/agent-workspace-sentinel.js --fail-on none .`: 可以扫描当前项目仓库本身。因为项目包含测试 fixture 和规则样例，所以会报告预期内的示例风险。
- GitHub Pages 本地浏览器验证: 使用 Playwright 打开 `http://127.0.0.1:4173/docs/index.html`，页面正常渲染，无控制台错误。
- screenshot path: `output/playwright/agent-workspace-sentinel-demo.png`。

发布后的 Pages URL:

- `https://jsdnaasd.github.io/agent-workspace-sentinel/`
