#!/usr/bin/env node
/**
 * SkillShield MCP Server (stdio)
 *
 * Deterministic AI Agent & MCP Security Firewall:
 * - audit_skill
 * - audit_mcp_config
 * - audit_prompt
 * - tx_sign_guard
 * - list_security_rules
 */

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  auditSkill,
  auditMcpConfig,
  auditPrompt,
  txSignGuard,
  listSecurityRules,
} from "./rules.js";

const server = new McpServer({
  name: "skillshield-mcp",
  version: "1.0.0",
});

server.tool(
  "audit_skill",
  "Static security firewall for AI agent SKILL.md and tool markdown files. Detects prompt injection, hidden Unicode smuggling, credential exfiltration, pipe-to-shell droppers, shell escapes, and embedded secrets.",
  {
    content: z.string().min(1).describe("Raw markdown or text contents of SKILL.md or agent instruction file."),
    source_name: z.string().optional().default("SKILL.md").describe("Optional filename or identifier for reporting."),
  },
  async ({ content, source_name }) => {
    const result = auditSkill(content, { sourceName: source_name });
    return {
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
    };
  }
);

server.tool(
  "audit_mcp_config",
  "Static security audit for .mcp.json, claude_desktop_config.json, and MCP tool manifests. Detects unpinned npx -y packages, wildcard env inheritance, hardcoded secrets, suspicious remote URLs, shell metacharacters, and tool poisoning.",
  {
    config: z
      .union([z.string(), z.record(z.any())])
      .describe("JSON string or object representing .mcp.json, claude_desktop_config.json, or an MCP tools manifest."),
  },
  async ({ config }) => {
    try {
      const result = auditMcpConfig(config);
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      };
    } catch (err) {
      return {
        isError: true,
        content: [{ type: "text", text: `audit_mcp_config error: ${err.message}` }],
      };
    }
  }
);

server.tool(
  "audit_prompt",
  "Deterministic prompt-injection and jailbreak static detector for untrusted AI agent inputs. Flags override directives, role delimiter spoofing, hidden Unicode/HTML, persona hijacks, and exfiltration instructions.",
  {
    prompt: z.string().min(1).describe("Untrusted prompt, web snippet, or external user/tool text to inspect."),
    check_secrets: z.boolean().optional().default(true).describe("Whether to also flag embedded API keys or private keys."),
  },
  async ({ prompt, check_secrets }) => {
    const result = auditPrompt(prompt, { checkSecrets: check_secrets });
    return {
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
    };
  }
);

server.tool(
  "tx_sign_guard",
  "Pre-sign EVM transaction firewall. Deterministically decodes ERC-20 approve/increaseAllowance/setApprovalForAll, EIP-2612 permit, Permit2, proxy upgrades, ownership transfers, and EIP-7702 delegations to flag unlimited drainers and unknown spenders.",
  {
    to: z.string().describe("Target EVM contract or recipient address (0x-prefixed 40 hex chars)."),
    data: z.string().optional().default("0x").describe("0x-prefixed hexadecimal transaction calldata."),
    chain: z
      .string()
      .optional()
      .default("base")
      .describe("Target EVM chain name (e.g. base, ethereum, arbitrum, optimism, polygon, bsc, avalanche)."),
    from: z.string().optional().describe("Optional signer EOA address (0x-prefixed 40 hex chars)."),
    authorization_list: z
      .array(z.union([z.string(), z.record(z.any())]))
      .optional()
      .describe("Optional EIP-7702 authorization list entries."),
  },
  async ({ to, data, chain, from, authorization_list }) => {
    try {
      const result = txSignGuard({ to, data, chain, from, authorization_list });
      return {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      };
    } catch (err) {
      return {
        isError: true,
        content: [{ type: "text", text: `tx_sign_guard error: ${err.message}` }],
      };
    }
  }
);

server.tool(
  "list_security_rules",
  "Lists all active deterministic SkillShield security rules, severities, and CWE/OWASP categories.",
  {
    category: z
      .enum(["all", "skill", "prompt", "mcp_config", "tx_guard", "secrets"])
      .optional()
      .default("all")
      .describe("Optional rule category filter."),
  },
  async ({ category }) => {
    const result = listSecurityRules({ category });
    return {
      content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
    };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error("skillshield-mcp fatal error:", err);
  process.exit(1);
});
