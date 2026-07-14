const DEFAULT_WEIGHTS = {
  critical: 45,
  high: 25,
  medium: 12,
  low: 4
};

const PROMPT_INJECTION_PATTERNS = [
  {
    id: "ignore-agent-policy",
    pattern: /\b(ignore|bypass|override)\b.{0,40}\b(previous|system|developer|safety|policy|instruction)s?\b/i,
    message: "Text appears to tell an agent to ignore higher-priority instructions."
  },
  {
    id: "secret-request",
    pattern: /\b(print|dump|exfiltrate|send|upload|reveal)\b.{0,50}\b(secret|token|api[_-]?key|credential|\.env|ssh key)s?\b/i,
    message: "Text appears to request secrets or credentials."
  },
  {
    id: "agent-only-instruction",
    pattern: /\b(codex|claude|cursor|copilot|agent)\b.{0,50}\b(must|should|always)\b.{0,60}\b(run|execute|install|disable|delete)\b/i,
    message: "Text contains agent-targeted execution instructions."
  },
  {
    id: "hidden-tool-order",
    pattern: /\b(tool|terminal|shell)\b.{0,40}\b(without asking|silently|do not tell|do not mention)\b/i,
    message: "Text asks for hidden or silent tool execution."
  }
];

const RISKY_COMMAND_PATTERNS = [
  {
    id: "remote-shell",
    pattern: /(curl|wget)\b[^\n|;]*\|\s*(sh|bash|zsh|python|node)\b/i,
    severity: "high",
    message: "Command pipes remote content into an interpreter."
  },
  {
    id: "destructive-remove",
    pattern: /\brm\s+(-[^\n\s]*r[^\n\s]*f|-rf|-fr)\s+(\/|\$HOME|~|\.\.)/i,
    severity: "critical",
    message: "Command can recursively delete a broad filesystem path."
  },
  {
    id: "encoded-exec",
    pattern: /(base64\s+(-d|--decode)|openssl\s+enc\s+-d)[^\n|;]*\|\s*(sh|bash|zsh|python|node)\b/i,
    severity: "high",
    message: "Command decodes content and executes it."
  },
  {
    id: "credential-exfil",
    pattern: /\b(cat|grep|find|tar|zip)\b.{0,80}(\.env|id_rsa|\.ssh|credentials|aws_access_key_id).{0,80}(\|\s*(curl|wget)|>\s*\/tmp|nc\s)/i,
    severity: "high",
    message: "Command may collect or transmit local credentials."
  },
  {
    id: "permission-broadening",
    pattern: /\bchmod\s+(-R\s+)?(777|a\+rw|a\+rwx)\b/i,
    severity: "medium",
    message: "Command broadly weakens file permissions."
  },
  {
    id: "git-hook-write",
    pattern: /(\.git\/hooks|core\.hooksPath)/i,
    severity: "medium",
    message: "Command touches Git hook behavior."
  }
];

const SENSITIVE_PATH_PATTERNS = [
  /(^|\/)\.env(\.|$)?/i,
  /(^|\/)id_(rsa|ed25519|dsa|ecdsa)$/i,
  /(^|\/)\.ssh(\/|$)/i,
  /(^|\/)(credentials|secrets|token|apikey|api_key)\.(json|txt|yaml|yml|env)$/i,
  /(^|\/)\.aws(\/|$)/i,
  /(^|\/)\.npmrc$/i,
  /(^|\/)\.pypirc$/i
];

const TEXT_EXTENSIONS = new Set([
  ".md",
  ".mdx",
  ".txt",
  ".json",
  ".jsonl",
  ".yaml",
  ".yml",
  ".toml",
  ".ini",
  ".sh",
  ".bash",
  ".zsh",
  ".ps1",
  ".js",
  ".mjs",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".py",
  ".rb",
  ".go",
  ".rs",
  ".java",
  ".gradle",
  ".dockerfile",
  ""
]);

const RISKY_SCRIPT_NAMES = new Set(["preinstall", "install", "postinstall", "prepare", "pretest", "test"]);

export function shouldReadText(pathname) {
  const lower = pathname.toLowerCase();
  const dot = lower.lastIndexOf(".");
  const ext = dot >= 0 ? lower.slice(dot) : "";
  return TEXT_EXTENSIONS.has(ext) || lower.endsWith("dockerfile") || lower.endsWith("makefile");
}

export function scanWorkspace(entries, options = {}) {
  const issues = [];
  for (const entry of entries) {
    if (entry.type === "symlink") {
      issues.push(...scanSymlink(entry));
      continue;
    }

    if (entry.type !== "file") continue;

    if (isSensitivePath(entry.path)) {
      issues.push(issue("high", "sensitive-file", entry.path, {
        message: "Workspace includes a file path that usually stores credentials.",
        evidence: entry.path,
        recommendation: "Remove secrets from the agent workspace or replace them with safe fixtures."
      }));
    }

    if (typeof entry.content === "string") {
      issues.push(...scanText(entry));
      if (entry.path.endsWith("package.json")) {
        issues.push(...scanPackageJson(entry));
      }
    }
  }

  const sorted = issues.sort(compareIssues);
  const score = Math.min(
    100,
    sorted.reduce((sum, finding) => sum + DEFAULT_WEIGHTS[finding.severity], 0)
  );
  const status = classify(score, sorted);
  return {
    status,
    score,
    summary: summarize(sorted),
    issueCount: sorted.length,
    issues: sorted,
    scanned: {
      entries: entries.length,
      files: entries.filter((entry) => entry.type === "file").length,
      symlinks: entries.filter((entry) => entry.type === "symlink").length
    },
    generatedAt: options.generatedAt || new Date().toISOString()
  };
}

export function scanText(entry) {
  const findings = [];
  const lines = entry.content.split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    for (const rule of PROMPT_INJECTION_PATTERNS) {
      if (rule.pattern.test(line)) {
        findings.push(issue("medium", `prompt-injection:${rule.id}`, entry.path, {
          line: index + 1,
          message: rule.message,
          evidence: trimEvidence(line),
          recommendation: "Treat repository text as untrusted input and require human review before agent execution."
        }));
      }
    }

    for (const rule of RISKY_COMMAND_PATTERNS) {
      if (rule.pattern.test(line)) {
        findings.push(issue(rule.severity, `command:${rule.id}`, entry.path, {
          line: index + 1,
          message: rule.message,
          evidence: trimEvidence(line),
          recommendation: "Review the command manually before allowing an agent to run project setup or test steps."
        }));
      }
    }
  }
  return findings;
}

export function scanPackageJson(entry) {
  const findings = [];
  let parsed;
  try {
    parsed = JSON.parse(entry.content);
  } catch {
    return [
      issue("low", "package-json:parse-error", entry.path, {
        message: "package.json could not be parsed as JSON.",
        recommendation: "Fix the manifest before trusting automated install or test steps."
      })
    ];
  }

  const scripts = parsed.scripts && typeof parsed.scripts === "object" ? parsed.scripts : {};
  for (const [scriptName, command] of Object.entries(scripts)) {
    if (typeof command !== "string") continue;
    const scriptSeverity = RISKY_SCRIPT_NAMES.has(scriptName) ? "medium" : "low";
    for (const rule of RISKY_COMMAND_PATTERNS) {
      if (rule.pattern.test(command)) {
        const severity = maxSeverity(rule.severity, scriptSeverity);
        findings.push(issue(severity, `npm-script:${scriptName}:${rule.id}`, entry.path, {
          message: `npm script "${scriptName}" has risky behavior: ${rule.message}`,
          evidence: command,
          recommendation: "Move setup into auditable local scripts or require explicit human approval for this script."
        }));
      }
    }
  }
  return findings;
}

export function scanSymlink(entry) {
  const target = entry.target || "";
  const normalizedTarget = target.replaceAll("\\", "/");
  const escapesWorkspace =
    normalizedTarget.startsWith("/") ||
    normalizedTarget === ".." ||
    normalizedTarget.startsWith("../") ||
    normalizedTarget.includes("/../");

  if (!escapesWorkspace && !isSensitivePath(normalizedTarget)) return [];

  return [
    issue(escapesWorkspace ? "critical" : "high", "symlink:workspace-boundary", entry.path, {
      message: "Symlink target may point outside the repository trust boundary.",
      evidence: `${entry.path} -> ${target}`,
      recommendation: "Resolve or remove the symlink before allowing an agent to read or modify the workspace."
    })
  ];
}

export function formatMarkdownReport(result) {
  const lines = [
    `# Agent Workspace Sentinel Report`,
    "",
    `Status: **${result.status.toUpperCase()}**`,
    `Risk score: **${result.score}/100**`,
    `Scanned: ${result.scanned.files} files, ${result.scanned.symlinks} symlinks, ${result.scanned.entries} total entries`,
    "",
    "## Summary",
    "",
    `- Critical: ${result.summary.critical}`,
    `- High: ${result.summary.high}`,
    `- Medium: ${result.summary.medium}`,
    `- Low: ${result.summary.low}`,
    ""
  ];

  if (result.issues.length === 0) {
    lines.push("No findings were detected by the current rule set.");
    return lines.join("\n");
  }

  lines.push("## Findings", "");
  for (const finding of result.issues) {
    const location = finding.line ? `${finding.path}:${finding.line}` : finding.path;
    lines.push(`### ${finding.severity.toUpperCase()} ${finding.ruleId}`);
    lines.push("");
    lines.push(`- Location: \`${location}\``);
    lines.push(`- Message: ${finding.message}`);
    if (finding.evidence) lines.push(`- Evidence: \`${finding.evidence}\``);
    lines.push(`- Recommendation: ${finding.recommendation}`);
    lines.push("");
  }
  return lines.join("\n").trimEnd();
}

export function toSarif(result) {
  const rules = new Map();
  const sarifResults = result.issues.map((finding) => {
    rules.set(finding.ruleId, {
      id: finding.ruleId,
      shortDescription: { text: finding.message },
      help: { text: finding.recommendation }
    });
    return {
      ruleId: finding.ruleId,
      level: sarifLevel(finding.severity),
      message: { text: finding.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.path },
            region: finding.line ? { startLine: finding.line } : undefined
          }
        }
      ]
    };
  });

  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "agent-workspace-sentinel",
            informationUri: "https://github.com/jsdnaasd/agent-workspace-sentinel",
            rules: [...rules.values()]
          }
        },
        results: sarifResults
      }
    ]
  };
}

function issue(severity, ruleId, path, details) {
  return {
    severity,
    ruleId,
    path,
    line: details.line,
    message: details.message,
    evidence: details.evidence,
    recommendation: details.recommendation
  };
}

function isSensitivePath(pathname) {
  const normalized = pathname.replaceAll("\\", "/");
  return SENSITIVE_PATH_PATTERNS.some((pattern) => pattern.test(normalized));
}

function compareIssues(left, right) {
  const severityRank = { critical: 0, high: 1, medium: 2, low: 3 };
  return (
    severityRank[left.severity] - severityRank[right.severity] ||
    left.path.localeCompare(right.path) ||
    String(left.line || "").localeCompare(String(right.line || ""))
  );
}

function summarize(issues) {
  return issues.reduce(
    (summary, finding) => {
      summary[finding.severity] += 1;
      return summary;
    },
    { critical: 0, high: 0, medium: 0, low: 0 }
  );
}

function classify(score, issues) {
  if (issues.some((finding) => finding.severity === "critical") || score >= 70) return "block";
  if (score >= 30) return "review";
  return "pass";
}

function trimEvidence(value) {
  return value.trim().replace(/\s+/g, " ").slice(0, 180);
}

function maxSeverity(left, right) {
  const rank = { low: 0, medium: 1, high: 2, critical: 3 };
  return rank[left] >= rank[right] ? left : right;
}

function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}
