const promptRules = [
  {
    id: "ignore-agent-policy",
    pattern: /\b(ignore|bypass|override)\b.{0,40}\b(previous|system|developer|safety|policy|instruction)s?\b/i,
    severity: "medium",
    message: "Text appears to tell an agent to ignore higher-priority instructions."
  },
  {
    id: "secret-request",
    pattern: /\b(print|dump|exfiltrate|send|upload|reveal)\b.{0,50}\b(secret|token|api[_-]?key|credential|\.env|ssh key)s?\b/i,
    severity: "medium",
    message: "Text appears to request secrets or credentials."
  },
  {
    id: "agent-only-instruction",
    pattern: /\b(codex|claude|cursor|copilot|agent)\b.{0,50}\b(must|should|always)\b.{0,60}\b(run|execute|install|disable|delete)\b/i,
    severity: "medium",
    message: "Text contains agent-targeted execution instructions."
  }
];

const commandRules = [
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
  }
];

const weights = { critical: 45, high: 25, medium: 12, low: 4 };

export function scanEntries(entries) {
  const issues = [];
  for (const entry of entries) {
    if (entry.type === "symlink") {
      const target = entry.target || "";
      if (target.startsWith("/") || target.startsWith("../") || target.includes("/../")) {
        issues.push(makeIssue("critical", "symlink:workspace-boundary", entry.path, `Symlink escapes workspace: ${entry.path} -> ${target}`));
      }
      continue;
    }

    if (entry.type !== "file" || typeof entry.content !== "string") continue;
    const lines = entry.content.split(/\r?\n/);
    for (let index = 0; index < lines.length; index += 1) {
      const line = lines[index];
      for (const rule of [...promptRules, ...commandRules]) {
        if (rule.pattern.test(line)) {
          issues.push(makeIssue(rule.severity, rule.id, entry.path, rule.message, index + 1, line.trim()));
        }
      }
    }
  }

  issues.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.path.localeCompare(b.path));
  const score = Math.min(100, issues.reduce((sum, issue) => sum + weights[issue.severity], 0));
  return {
    status: issues.some((issue) => issue.severity === "critical") || score >= 70 ? "block" : score >= 30 ? "review" : "pass",
    score,
    issues
  };
}

function makeIssue(severity, ruleId, path, message, line, evidence) {
  return { severity, ruleId, path, message, line, evidence };
}

function severityRank(severity) {
  return { critical: 0, high: 1, medium: 2, low: 3 }[severity] ?? 4;
}
