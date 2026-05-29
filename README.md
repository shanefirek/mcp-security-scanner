<div align="center">

# MCP Security Scanner

**35+ checks. 11 threat categories. Audit your MCP servers before someone else does.**

MCP adoption is outpacing its security model. This scanner audits MCP configurations and server code against the NSA's May 2026 security guidance — finding hardcoded secrets, unpinned versions, excessive permissions, and unaudited third-party servers.

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Built by [Shane Firek](https://shanefirek.com) · [LinkedIn](https://linkedin.com/in/shanefirek) · [GitHub](https://github.com/shanefirek)

</div>

---

<table>
<tr>
<td width="25%" align="center"><strong>35+ Checks</strong><br/>Covers access control, injection, supply chain, output poisoning, session security, and more</td>
<td width="25%" align="center"><strong>NSA-Aligned</strong><br/>Mapped to the NSA CSI "MCP Security Design Considerations" (May 2026) threat taxonomy</td>
<td width="25%" align="center"><strong>Static Analysis</strong><br/>Reads configs and code. No live probing, no network scanning, safe to run anywhere</td>
<td width="25%" align="center"><strong>Scan History</strong><br/>SQLite-backed findings, baselines, and trend tracking across projects and time</td>
</tr>
</table>

---

## Why This Exists

The NSA published [MCP security guidance](https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf) in May 2026 identifying 11 categories of risk in MCP deployments. Tools like MCP Scanner and Ramparts scan networks for rogue servers — but nobody was auditing the configs and code developers actually ship.

Most MCP setups fail on the basics. A first scan of a typical configuration commonly surfaces:

- **Hardcoded secrets** in plaintext config files (session cookies, bearer tokens)
- **Unpinned server versions** pulling `@latest` from npm on every launch
- **Unauthenticated third-party servers** on public URLs with zero auth in either direction
- **Bearer tokens passed as CLI arguments** — visible to any process via `ps aux`

The scanner finds them, ranks them by severity, and tells you exactly how to fix each one.

---

## What It Scans

| Config | Path |
|--------|------|
| Claude Code | `~/.claude/settings.json`, `.claude/settings.local.json` |
| Claude Desktop | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Cursor | `.cursor/mcp.json` |
| Generic | Any JSON file with `mcpServers` configuration |
| Server source | MCP server implementations (tool handlers, validation, auth, logging) |

---

## Installation & Usage

This scanner is a portable **agent spec**, not a binary. The two files that do the work are [`agent.md`](agent.md) (the 5-stage scan procedure) and [`vulnerability-reference.md`](vulnerability-reference.md) (the threat taxonomy it scans against). You load them into whatever agent runtime you already use. `config.json` is optional metadata — you don't need it to run a scan.

It needs **read access to files**, and ideally **shell access** (to inspect lock files and resolve server versions). CLI agents have both natively and run the full scan. Desktop chat apps need a filesystem connection or manual file uploads, and are best for config-level checks.

```bash
git clone https://github.com/shanefirek/mcp-security-scanner.git
```

### Claude Code (native subagent)

Copy the spec into your agents directory:

```bash
mkdir -p ~/.claude/agents
cp mcp-security-scanner/agent.md ~/.claude/agents/mcp-security-scanner.md
cp mcp-security-scanner/vulnerability-reference.md ~/.claude/agents/
```

Then, in any project:

```
> Use the mcp-security-scanner agent to audit this project's MCP setup
```

For a project-scoped install, copy into `.claude/agents/` inside the repo instead of `~/.claude/agents/`.

### OpenAI Codex CLI

Define a custom subagent at `~/.codex/agents/mcp-security-scanner.toml` (personal) or `.codex/agents/` (project-scoped):

```toml
name = "mcp-security-scanner"
description = "Audit MCP server configs and code for vulnerabilities (NSA CSI taxonomy)."
developer_instructions = """
Follow the 5-stage scan procedure in agent.md and the threat taxonomy in
vulnerability-reference.md from the mcp-security-scanner repo. Audit the MCP
configuration of the current project and produce the severity-ranked report.
Read and analyze only — never execute MCP tools or modify files.
"""
```

Or run it with zero setup by pointing Codex at the files directly:

```
codex "Read agent.md and vulnerability-reference.md from ./mcp-security-scanner, then audit my .claude/ and Cursor MCP configs following that procedure."
```

Codex has shell + file access, so it runs the full scan including version-pinning and code-level checks.

### Claude Desktop

Claude Desktop can't read local files on its own, so give it access via the [Filesystem MCP server](https://support.claude.com/en/articles/10949351-getting-started-with-local-mcp-servers-on-claude-desktop), then paste the spec.

1. Add the filesystem server to `claude_desktop_config.json`, scoped to the directory holding your MCP configs:
   ```json
   {
     "mcpServers": {
       "filesystem": {
         "command": "npx",
         "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/you/.config", "/Users/you/projects"]
       }
     }
   }
   ```
2. Restart Claude Desktop.
3. Paste the contents of `agent.md` into a new chat (or a Project's custom instructions), then ask: *"Scan my MCP configs for vulnerabilities using the read_file tool only."*

### ChatGPT Desktop

ChatGPT has no native local-file agent, so use a **Project** plus uploads:

1. Create a Project and paste the body of `agent.md` into its custom instructions (drop the top frontmatter block — the procedure below it is platform-neutral).
2. Upload your MCP config files (`claude_desktop_config.json`, `.cursor/mcp.json`, `.claude/settings.json`) to the conversation, or connect a filesystem-capable connector if you have one.
3. Ask it to run the 5-stage scan and produce the report.

Desktop apps handle config-level checks well. For code-level checks (parameter injection, input validation) and version-pinning, a CLI agent with shell access is more thorough.

---

## Threat Categories

11 categories mapped to the NSA CSI, with CWE references and real-world exploit examples.

| Category | Check IDs | What It Catches |
|----------|-----------|-----------------|
| **Access Control** | AUTH-01 to AUTH-04 | No auth, hardcoded tokens/cookies, broad OAuth scopes |
| **Data Serialization** | SER-01, SER-02 | Untrusted deserialization, prompt injection in tool descriptions |
| **Approval Workflows** | CHAIN-03 | Auto-approve enabled, no re-approval on capability changes |
| **Token/Session Security** | AUTH-02 | No expiration, no replay protection, tokens in URLs |
| **Parameter Injection** | INJ-01 to INJ-04 | Shell injection, SQL injection, path traversal, eval() |
| **Tool Path Confusion** | SUPPLY-01, SUPPLY-02 | Naming collisions, unpinned versions, unverified registries |
| **Excessive Permissions** | SCOPE-01 to SCOPE-04 | Blanket repo access, unrestricted file/network/DB access |
| **Output Poisoning** | OUT-01, OUT-02 | Unfiltered chained outputs, no content length limits |
| **Missing Audit Logs** | LOG-01, AUDIT-01 to AUDIT-03 | No tool invocation logging, no auth event logging |
| **Denial of Service** | DOS-01, DOS-02 | No rate limiting, no timeout configuration |
| **Misconfigurations** | ENV-01, ENV-02, CMD-01, CMD-02 | Debug mode in prod, secrets in env vars, shell expansion |

See [vulnerability-reference.md](vulnerability-reference.md) for the full taxonomy with CWE mappings, severity levels, and real-world exploit examples.

---

## How It Works

The scanner runs a 5-stage pipeline:

### Stage 1: Discovery
Finds all MCP config files, server source code, and environment files in the target project.

### Stage 2: Server Inventory
Catalogs every declared MCP server — transport type, source, version, pinning status, permissions, env vars.

### Stage 3: Vulnerability Scan
Runs 35+ checks against the NSA threat taxonomy. Config-level checks (AUTH, SCOPE, ISO, VER, LOG, CMD, ENV) and code-level checks (INJ, VAL, SER, OUT, PRIV, AUDIT) when source is available.

### Stage 4: Risk Summary
Rolls up findings by severity with top risks and NSA checklist compliance score.

### Stage 5: Output
Console report + JSON for SQLite persistence. Supports baselines to suppress accepted findings on repeat scans.

---

## Example Output

```
SCAN RESULTS — example-project
Date: 2026-05-28
Servers Scanned: 6

CRITICAL: 3
HIGH:     5
MEDIUM:   4
LOW:      2
INFO:     1

Top 3 Risks:
1. Hardcoded secrets across multiple config files
2. Unpinned server versions with auto-confirm installs
3. No isolation between servers sharing sensitive context

NSA Checklist: 3/17 recommendations met
```

Each finding includes:

```
[CRITICAL] AUTH-03: Hardcoded session cookie in plaintext config
Category: Access Control
Location: ~/.claude/settings.json:58
Evidence: "SESSION_COOKIE": "s%3A<redacted>" — full session cookie in config
Risk: Any process with read access gets full session access
Fix: Move to .env file or OS keychain. Reference via environment variable.
CWE: CWE-798 (Use of Hard-coded Credentials)
```

---

## Scan History (SQLite)

The scanner persists results to SQLite for tracking findings over time.

```bash
sqlite3 scanner.db < scan-schema.sql
```

Tables: `scans`, `findings`, `baselines`, `mcp_servers`

**What this enables:**
- **Diff scans** — what's new since last scan, what's fixed
- **Baselines** — mark accepted/false-positive findings so they don't re-alert
- **Trends** — are we getting more or less secure over time
- **Multi-project** — track posture across multiple MCP deployments

See [scan-schema.sql](scan-schema.sql) for the full schema with example queries.

---

## Project Structure

```
mcp-security-scanner/
├── README.md                    # This file
├── agent.md                     # Agent specification — pipeline, checks, guardrails
├── vulnerability-reference.md   # NSA threat taxonomy — categories, CWEs, exploits
├── scan-schema.sql              # SQLite schema for scan history and baselines
└── config.json                  # Optional metadata (not required to run)
```

---

## Source Material

- NSA CSI "Model Context Protocol (MCP): Security Design Considerations" (U/OO/6030316-26, May 2026)
- CVE-2025-49596 — MCP-Inspector RCE
- Invariantlabs — [GitHub MCP Exploited](https://invariantlabs.ai/blog/mcp-github-vulnerability) / [WhatsApp MCP Exploited](https://invariantlabs.ai/blog/whatsapp-mcp-exploited)
- Zhao et al. — [Parasitic Toolchain Attacks on MCP](https://arxiv.org/abs/2509.06572)
- [Appsec Co. Vulnerable MCP Servers Lab](https://github.com/appsecco/vulnerable-mcp-servers-lab)

---

## License

MIT
