# SkillShield MCP

[![skillshield-mcp MCP server](https://glama.ai/mcp/servers/axionaut/skillshield-mcp/badges/card.svg)](https://glama.ai/mcp/servers/axionaut/skillshield-mcp)

**Deterministic AI Agent & MCP Security Firewall (`stdio` + Streamable HTTP).**

`skillshield-mcp` is a lightweight, zero-network-dependency Model Context Protocol (MCP) server that statically audits AI agent skills (`SKILL.md`), MCP server configurations (`.mcp.json` / `claude_desktop_config.json`), untrusted prompts, and pre-sign EVM transaction calldata before an agent ingests untrusted instructions or signs an on-chain transaction.

All 5 tools execute 100% locally and deterministically with zero external API keys required.

## Tools

| Tool | Purpose | Key Detections |
| :--- | :--- | :--- |
| `audit_skill` | Static firewall for `SKILL.md` and tool markdown files | Prompt injection, Unicode Tag / zero-width smuggling, `curl \| bash` droppers, encoded PowerShell, reverse shells, credential file targets, OAST/webhook exfil domains, embedded secrets |
| `audit_mcp_config` | Static audit for `.mcp.json`, `claude_desktop_config.json`, and MCP tool manifests | Unpinned `npx -y` packages, wildcard `env` inheritance, hardcoded secrets, cleartext/raw-IP/tunnel remote URLs, shell metacharacters & inline `sh -c`, cross-tool shadowing & `<IMPORTANT>` poisoning |
| `audit_prompt` | Prompt-injection & jailbreak detector for untrusted inputs | Override directives, role delimiter spoofing (`<\|im_start\|>`, `[INST]`), persona hijacks, system-prompt extraction probes, hidden HTML/CSS instructions, data-exfil directives |
| `tx_sign_guard` | Pre-sign EVM transaction calldata firewall | ERC-20 `approve` / `increaseAllowance` unlimited allowances (`>= 2^128`), `setApprovalForAll`, EIP-2612 `permit`, `Permit2`, proxy upgrades (`upgradeTo`), `transferOwnership`, EIP-7702 EOA delegations, unknown spender risk |
| `list_security_rules` | Security rule catalog | Lists all active deterministic rules with severities, CWE IDs, and OWASP LLM/SC categories |

## Installation & Usage

### 1. Local `stdio` (Node.js 18+)

```bash
git clone https://github.com/axionaut/skillshield-mcp.git
cd skillshield-mcp
npm install
npm start
```

### 2. Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "skillshield": {
      "command": "node",
      "args": ["/absolute/path/to/skillshield-mcp/index.js"]
    }
  }
}
```

### 3. Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "skillshield": {
      "command": "node",
      "args": ["/absolute/path/to/skillshield-mcp/index.js"]
    }
  }
}
```

### 4. Docker

```bash
docker build -t skillshield-mcp .
docker run -i --rm skillshield-mcp
```

In Claude Desktop or Cursor with Docker:

```json
{
  "mcpServers": {
    "skillshield": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "skillshield-mcp"]
    }
  }
}
```

### 5. Hosted Streamable HTTP Endpoint

If you prefer a remote MCP server without installing locally, connect any Streamable HTTP MCP client directly to:

```text
https://goldrush-x402-api.goldrush-axionaut.workers.dev/mcp
```

## Live On-Chain Security APIs (MPP & x402)

For autonomous agents that also need live on-chain token approval telemetry, GoPlus malicious-address reputation checks, and contract verification beyond static local rules, SkillShield is also available via machine-payable HTTP APIs (27 x402 routes, 8 remote MCP tools):

- **Interactive Web Scanner (Free, Zero Signup):** https://axionaut.github.io/GoldRush/skillshield/
- **x402 API & Streamable HTTP MCP:** https://goldrush-x402-api.goldrush-axionaut.workers.dev/mcp
- **OpenAPI 3.1 & Discovery:** https://goldrush-x402-api.goldrush-axionaut.workers.dev/openapi.json | https://goldrush-x402-api.goldrush-axionaut.workers.dev/.well-known/x402
- **Glama Hosted Connector:** https://glama.ai/mcp/connectors/dev.workers.goldrush-axionaut.goldrush-x402-api/skill-shield
- **MPP (Machine Payments Protocol) API:** https://skillshield-mpp-api.goldrush-axionaut.workers.dev

## Companion Developer Tools (Axionaut Lab)

- **Free Web Scanners:** [SlopScore 2026 Repo Scanner](https://axionaut.github.io/GoldRush/slopscore/) · [TokenReceipt Burn Estimator](https://axionaut.github.io/GoldRush/tokenreceipt/) · [MCP Security Leaderboard](https://axionaut.github.io/GoldRush/skillshield/leaderboard.html)
- **Lifetime Offline Kits (25% off w/ `LAUNCH25`):** [SkillShield Pro CLI + CI Kit ($14.25)](https://axionaut.gumroad.com/l/amyws/LAUNCH25) · [SlopScore 2026 Pro Kit ($6.75)](https://axionaut.gumroad.com/l/wkkyj/LAUNCH25) · [TokenReceipt Pro MV3 Kit ($6.75)](https://axionaut.gumroad.com/l/tkuukr/LAUNCH25)

## License

MIT License — Copyright (c) 2026 Axionaut Lab.
