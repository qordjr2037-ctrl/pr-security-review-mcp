# pr-security-review-mcp

> **[Try Free Online PR Diff Security Checker (Zero Install)](https://qordjr2037-ctrl.github.io/pr-security-review-mcp/)** — paste any `git diff` in your browser for instant 12-rule OWASP/CWE security review & fix suggestions, or [get a 1-click free GuardPR repo audit](https://4eok.185.8.106.224.sslip.io/h/L102?utm_source=github-readme).

Local, zero-dependency stdio MCP server for **pull request diff security review** with 12 OWASP/CWE rules, concrete fix suggestions, and merge-gate decisions (`BLOCK` / `WARN` / `PASS`).

[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-pr--security--review--mcp-blue)](https://registry.modelcontextprotocol.io/v0/servers?search=pr-review)

## Tools

- **`review_pr_diff_security`**: Scans added lines in a unified `git diff` for 12 security risks (SQLi CWE-89, Command Injection CWE-78, XSS CWE-79, Hardcoded Secrets CWE-798, Path Traversal CWE-22, `eval`/`new Function` CWE-95, SSRF CWE-918, Disabled TLS CWE-295, Unverified JWT CWE-347, CORS wildcard CWE-942, Weak Hash CWE-328, Open Redirect CWE-601) and returns concrete fix guidance.
- **`audit_pr_risk_summary`**: Scores PR risk (0-100) from changed file paths and optional diff, flagging high-risk surfaces (auth, payments, migrations, CI/IAM, dependencies).

## Quick Install

Download `pr-security-review-mcp-1.0.0.mcpb` from [Releases](https://github.com/qordjr2037-ctrl/pr-security-review-mcp/releases) for one-click install in Claude Desktop, or run directly with Node 18+:

```json
{
  "mcpServers": {
    "pr-security-review": {
      "command": "node",
      "args": ["/path/to/pr-security-review-mcp/index.js"]
    }
  }
}
```

## Continuous GitHub PR Security Review (GuardPR)

Want automated PR security reviews with one-click fix PRs on every pull request? See [GuardPR](https://4eok.185.8.106.224.sslip.io/h/L102?utm_source=pr-security-review-mcp&utm_medium=readme).
