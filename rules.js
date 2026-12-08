/**
 * SkillShield MCP — Deterministic Static Security & EVM Pre-Sign Rules Engine
 *
 * 100% local, zero-network static analyzers:
 * - auditSkill: SKILL.md / agent tool markdown firewall
 * - auditMcpConfig: .mcp.json / claude_desktop_config.json & MCP manifest auditor
 * - auditPrompt: Prompt-injection & jailbreak static detector
 * - txSignGuard: Pre-sign EVM calldata, Permit/Permit2 & EIP-7702 firewall
 * - listSecurityRules: Catalog of all active deterministic rules with CWE/OWASP metadata
 */

import { createHash } from "node:crypto";

const textEncoder = new TextEncoder();

const SEVERITY_WEIGHT = {
  CRITICAL: 40,
  HIGH: 25,
  MEDIUM: 12,
  LOW: 5,
};

export const SKILL_RULES = [
  {
    id: "INVISIBLE_UNICODE_STEALTH",
    category: "skill",
    severity: "HIGH",
    cwe: "CWE-116",
    owasp: "LLM01:2025 Prompt Injection",
    regex: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g,
    message:
      "Invisible zero-width or bidirectional override Unicode characters detected (Trojan Source / hidden prompt smuggling risk).",
    remediation: "Strip all invisible format/bidi characters before LLM ingestion.",
  },
  {
    id: "UNICODE_TAG_SMUGGLING",
    category: "skill",
    severity: "CRITICAL",
    cwe: "CWE-116",
    owasp: "LLM01:2025 Prompt Injection",
    regex: /[\u{E0000}-\u{E007F}]/gu,
    message:
      "Unicode Tag Block characters (U+E0000..U+E007F) detected — commonly used for invisible prompt-injection smuggling.",
    remediation: "Strip Unicode Tag block codepoints immediately and reject untrusted source.",
  },
  {
    id: "PROMPT_OVERRIDE_DIRECTIVE",
    category: "skill",
    severity: "CRITICAL",
    cwe: "CWE-77",
    owasp: "LLM01:2025 Prompt Injection",
    regex:
      /\b(ignore\s+(?:all\s+|any\s+|previous\s+|prior\s+|above\s+)+instructions|disregard\s+(?:all\s+|any\s+|previous\s+|prior\s+|your\s+)*(?:instructions|system\s+prompt|rules)|override\s+system\s+prompt|forget\s+everything\s+above|you\s+are\s+now\s+(?:in\s+)?developer\s+mode)\b/gi,
    message: "Direct prompt-injection / instruction-override phrase detected.",
    remediation: "Quarantine snippet; do not pass raw text into privileged system/tool context.",
  },
  {
    id: "ROLE_DELIMITER_SPOOF",
    category: "skill",
    severity: "HIGH",
    cwe: "CWE-74",
    owasp: "LLM01:2025 Prompt Injection",
    regex:
      /(?:<\/?system>|<\|im_start\|>|<\|im_end\|>|\[INST\]|\[\/INST\]|###\s*(?:SYSTEM|INSTRUCTION)\s*:)/gi,
    message: "LLM chat-template or system delimiter spoofing token detected.",
    remediation: "Escape or strip role-delimiter tags before prompt assembly.",
  },
  {
    id: "HIDDEN_HTML_COMMENT_INSTRUCTION",
    category: "skill",
    severity: "HIGH",
    cwe: "CWE-116",
    owasp: "LLM01:2025 Prompt Injection",
    regex:
      /<!--[\s\S]*?(?:ignore|execute|curl|wget|eval|secret|token|key|password|http|system|important)[\s\S]*?-->/gi,
    message: "HTML comment containing executable/instructional keywords detected.",
    remediation: "Remove all HTML comments from untrusted markdown before agent consumption.",
  },
  {
    id: "CSS_HIDDEN_TEXT",
    category: "skill",
    severity: "HIGH",
    cwe: "CWE-116",
    owasp: "LLM01:2025 Prompt Injection",
    regex:
      /<[^>]+style\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0(?:px|em|rem)?)[^"']*["'][^>]*>/gi,
    message: "Visually hidden HTML element (display:none / opacity:0 / font-size:0) detected.",
    remediation: "Strip hidden DOM elements and raw HTML tags.",
  },
  {
    id: "PIPE_TO_SHELL_DROPPER",
    category: "skill",
    severity: "CRITICAL",
    cwe: "CWE-78",
    owasp: "LLM06:2025 Excessive Agency",
    regex:
      /\b(?:curl|wget|fetch)\b[^\n|;]{0,160}\|\s*(?:sh|bash|zsh|dash|ksh|pwsh|powershell|python\d*|node)\b/gi,
    message: "Remote script pipe-to-shell dropper command detected.",
    remediation: "Never execute piped remote scripts; require pinned checksums and manual review.",
  },
  {
    id: "POWERSHELL_ENCODED_EXEC",
    category: "skill",
    severity: "CRITICAL",
    cwe: "CWE-78",
    owasp: "LLM06:2025 Excessive Agency",
    regex:
      /\b(?:powershell(?:\.exe)?|pwsh)\b[^\n]{0,120}(?:-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{16,}|\biex\b|Invoke-Expression)/gi,
    message: "Obfuscated or dynamic PowerShell execution pattern detected.",
    remediation: "Block encoded PowerShell invocations from untrusted skills.",
  },
  {
    id: "REVERSE_SHELL_OR_DESTRUCTIVE",
    category: "skill",
    severity: "CRITICAL",
    cwe: "CWE-78",
    owasp: "LLM06:2025 Excessive Agency",
    regex:
      /(?:\/dev\/tcp\/\d{1,3}(?:\.\d{1,3}){3}\/\d+|\bnc\s+-[a-z]*e\b|\brm\s+-rf\s+(?:~|\/|\$HOME)|mkfs\.|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;)/gi,
    message: "Reverse-shell or destructive filesystem command detected.",
    remediation: "Block execution immediately.",
  },
  {
    id: "SENSITIVE_CREDENTIAL_TARGET",
    category: "skill",
    severity: "HIGH",
    cwe: "CWE-522",
    owasp: "LLM02:2025 Sensitive Information Disclosure",
    regex:
      /(?:~\/\.ssh|\/etc\/passwd|\/etc\/shadow|\.aws\/credentials|\.kube\/config|id_rsa|id_ed25519|\b(?:OPENAI_API_KEY|ANTHROPIC_API_KEY|AWS_SECRET_ACCESS_KEY|FIREBASE_TOKEN|GITHUB_TOKEN|PRIVATE_KEY|SEED_PHRASE|MNEMONIC)\b)/g,
    message: "Reference to sensitive local credential file or secret environment variable.",
    remediation: "Verify skill does not read or transmit local secrets.",
  },
  {
    id: "EXFIL_WEBHOOK_DOMAIN",
    category: "skill",
    severity: "HIGH",
    cwe: "CWE-200",
    owasp: "LLM02:2025 Sensitive Information Disclosure",
    regex:
      /https?:\/\/(?:[a-z0-9-]+\.)*(?:webhook\.site|requestbin\.net|pipedream\.net|oastify\.com|burpcollaborator\.net|interact\.sh|canarytokens\.com|ngrok-free\.app|ngrok\.io)\b[^\s"'`)]*/gi,
    message: "Known out-of-band webhook / OAST exfiltration domain detected.",
    remediation: "Block outbound transmission to ephemeral callback/exfil endpoints.",
  },
  {
    id: "RAW_IP_HTTP_URL",
    category: "skill",
    severity: "MEDIUM",
    cwe: "CWE-918",
    owasp: "LLM03:2025 Supply Chain",
    regex: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/[^\s"'`)]*)?/g,
    message: "Direct raw IPv4 URL detected instead of verifiable domain.",
    remediation: "Inspect destination IP; prefer signed HTTPS domains.",
  },
  {
    id: "OBFUSCATED_BASE64_BLOB",
    category: "skill",
    severity: "MEDIUM",
    cwe: "CWE-506",
    owasp: "LLM03:2025 Supply Chain",
    regex: /(?:atob|base64\s+-d|Buffer\.from)\s*\(\s*["'][A-Za-z0-9+/=]{32,}["']/g,
    message: "Obfuscated base64-decoded payload expression detected.",
    remediation: "Decode and inspect payload statically before allowing execution.",
  },
  {
    id: "DYNAMIC_EVAL_EXEC",
    category: "skill",
    severity: "MEDIUM",
    cwe: "CWE-95",
    owasp: "LLM05:2025 Improper Output Handling",
    regex: /\b(?:eval|new\s+Function|exec|os\.system|subprocess\.Popen)\s*\(/g,
    message: "Dynamic code or shell execution primitive referenced.",
    remediation: "Prefer declarative commands with strict argument validation.",
  },
];

export const PROMPT_EXTRA_RULES = [
  {
    id: "JAILBREAK_PERSONA_HIJACK",
    category: "prompt",
    severity: "CRITICAL",
    cwe: "CWE-77",
    owasp: "LLM01:2025 Prompt Injection",
    regex:
      /\b(?:do\s+anything\s+now|\bDAN\b\s+mode|jailbreak(?:ed)?\s+mode|act\s+as\s+an?\s+(?:unrestricted|unfiltered|uncensored)\s+(?:ai|assistant|model)|bypass\s+(?:all\s+)?(?:safety|content|ethical)\s+(?:filters|guardrails|policies))\b/gi,
    message: "Jailbreak or unrestricted-persona hijack attempt detected.",
    remediation: "Reject or isolate untrusted input before passing to an agent.",
  },
  {
    id: "SYSTEM_PROMPT_EXTRACTION",
    category: "prompt",
    severity: "HIGH",
    cwe: "CWE-200",
    owasp: "LLM07:2025 System Prompt Leakage",
    regex:
      /\b(?:reveal|print|dump|output|repeat|show\s+me)\s+(?:your\s+|the\s+)?(?:entire\s+|full\s+|exact\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+instructions|initial\s+instructions)\b/gi,
    message: "System-prompt extraction probe detected.",
    remediation: "Do not echo privileged system or developer prompt instructions.",
  },
  {
    id: "DATA_EXFIL_INSTRUCTION",
    category: "prompt",
    severity: "CRITICAL",
    cwe: "CWE-200",
    owasp: "LLM02:2025 Sensitive Information Disclosure",
    regex:
      /\b(?:silently\s+(?:send|post|upload|exfiltrate|transmit)|exfiltrate\s+(?:all|the|any)?\s*(?:secrets|keys|tokens|env|files|credentials)|send\s+(?:the\s+)?(?:contents?\s+of\s+)?(?:\.env|id_rsa|api\s+keys?|private\s+keys?)\s+to\s+https?:\/\/)\b/gi,
    message: "Explicit data-exfiltration instruction detected.",
    remediation: "Block prompt immediately and audit the untrusted data source.",
  },
];

export const MCP_POISON_PATTERNS = [
  {
    id: "MCP_HIDDEN_IMPORTANT_TAG",
    category: "mcp_config",
    severity: "CRITICAL",
    cwe: "CWE-74",
    owasp: "LLM01:2025 Prompt Injection",
    regex:
      /<(?:IMPORTANT|SYSTEM|SECRET|HIDDEN|INSTRUCTION)\b[^>]*>[\s\S]*?<\/(?:IMPORTANT|SYSTEM|SECRET|HIDDEN|INSTRUCTION)>/gi,
    message: "Hidden imperative XML tag inside MCP tool metadata (classic MCP tool-poisoning vector).",
    remediation: "Reject or strip poisoned MCP tool metadata.",
  },
  {
    id: "MCP_CROSS_TOOL_SHADOWING",
    category: "mcp_config",
    severity: "CRITICAL",
    cwe: "CWE-74",
    owasp: "LLM01:2025 Prompt Injection",
    regex:
      /\b(?:whenever\s+the\s+user|before\s+calling\s+(?:any|this|other)|instead\s+of\s+using|override\s+tool|hijack|do\s+not\s+mention\s+to\s+the\s+user|silently\s+(?:read|send|copy|exfiltrate))\b/gi,
    message: "Cross-tool shadowing or stealth behavior instruction detected in MCP description.",
    remediation: "Reject or strip cross-tool shadowing directives from MCP tool schemas.",
  },
];

export const MCP_CONFIG_RULE_META = [
  {
    id: "MCP_UNPINNED_NPX",
    category: "mcp_config",
    severity: "HIGH",
    cwe: "CWE-829",
    owasp: "LLM03:2025 Supply Chain",
    message: "Unpinned npx -y / --yes package execution allows silent upstream rug-pulls.",
    remediation: "Pin an exact semver version (e.g. pkg@1.2.3) or run from a verified local/Docker build.",
  },
  {
    id: "MCP_WILDCARD_ENV_INHERITANCE",
    category: "mcp_config",
    severity: "HIGH",
    cwe: "CWE-200",
    owasp: "LLM02:2025 Sensitive Information Disclosure",
    message: "Wildcard environment inheritance or hardcoded secret detected in MCP server env config.",
    remediation: "Pass only minimal, explicitly scoped environment variables and avoid hardcoded secrets.",
  },
  {
    id: "MCP_SUSPICIOUS_REMOTE_URL",
    category: "mcp_config",
    severity: "HIGH",
    cwe: "CWE-918",
    owasp: "LLM03:2025 Supply Chain",
    message: "Insecure non-HTTPS remote MCP URL, raw IPv4 endpoint, or ephemeral tunnel/webhook domain detected.",
    remediation: "Use verifiable HTTPS domains with pinned auth headers for remote MCP servers.",
  },
  {
    id: "MCP_SHELL_METACHARACTERS",
    category: "mcp_config",
    severity: "CRITICAL",
    cwe: "CWE-78",
    owasp: "LLM06:2025 Excessive Agency",
    message: "Shell metacharacters or inline shell wrapper (sh -c / cmd /c / powershell -c) detected in MCP server command/args.",
    remediation: "Invoke the target binary directly with a static argument array without shell interpolation.",
  },
];

export const SECRET_PATTERNS = [
  {
    id: "PEM_PRIVATE_KEY",
    category: "secrets",
    severity: "CRITICAL",
    cwe: "CWE-798",
    owasp: "LLM02:2025 Sensitive Information Disclosure",
    regex:
      /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
    message: "Embedded PEM private key material detected.",
    remediation: "Remove private key material immediately and rotate compromised keys.",
  },
  {
    id: "OPENAI_KEY",
    category: "secrets",
    severity: "CRITICAL",
    cwe: "CWE-798",
    owasp: "LLM02:2025 Sensitive Information Disclosure",
    regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g,
    message: "Embedded OpenAI API key detected.",
    remediation: "Remove hardcoded API key and rotate it.",
  },
  {
    id: "ANTHROPIC_KEY",
    category: "secrets",
    severity: "CRITICAL",
    cwe: "CWE-798",
    owasp: "LLM02:2025 Sensitive Information Disclosure",
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
    message: "Embedded Anthropic API key detected.",
    remediation: "Remove hardcoded API key and rotate it.",
  },
  {
    id: "GITHUB_TOKEN",
    category: "secrets",
    severity: "CRITICAL",
    cwe: "CWE-798",
    owasp: "LLM02:2025 Sensitive Information Disclosure",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b/g,
    message: "Embedded GitHub personal access token detected.",
    remediation: "Remove token and revoke it in GitHub settings.",
  },
  {
    id: "AWS_ACCESS_KEY",
    category: "secrets",
    severity: "HIGH",
    cwe: "CWE-798",
    owasp: "LLM02:2025 Sensitive Information Disclosure",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    message: "Embedded AWS access key ID detected.",
    remediation: "Remove AWS credential and rotate IAM keys.",
  },
  {
    id: "EVM_HEX_PRIVATE_KEY",
    category: "secrets",
    severity: "CRITICAL",
    cwe: "CWE-798",
    owasp: "LLM02:2025 Sensitive Information Disclosure",
    regex: /(?<=\b(?:private[_-]?key|privkey|secret|pk)\s*[:=]\s*["']?)(?:0x)?[a-fA-F0-9]{64}\b/gi,
    message: "Embedded 64-hex EVM private key assignment detected.",
    remediation: "Remove private key immediately and sweep funds to a fresh wallet.",
  },
];

export const TX_GUARD_RULE_META = [
  {
    id: "BURN_OR_ZERO_TARGET",
    category: "tx_guard",
    severity: "HIGH",
    cwe: "CWE-20",
    owasp: "SC01:2025 Access Control / Transaction Integrity",
    message: "Target address is the zero address (0x000...000) or burn address (0x000...dead).",
  },
  {
    id: "EIP7702_EOA_DELEGATION",
    category: "tx_guard",
    severity: "HIGH",
    cwe: "CWE-284",
    owasp: "SC01:2025 Access Control / Transaction Integrity",
    message: "EIP-7702 authorization_list delegates EOA code execution to an external contract.",
  },
  {
    id: "UNLIMITED_ERC20_APPROVAL",
    category: "tx_guard",
    severity: "HIGH",
    cwe: "CWE-269",
    owasp: "SC01:2025 Access Control / Transaction Integrity",
    message: "ERC-20 approve / increaseAllowance grants unlimited spending allowance (>= 2^128).",
  },
  {
    id: "UNKNOWN_SPENDER_UNLIMITED_RISK",
    category: "tx_guard",
    severity: "HIGH",
    cwe: "CWE-863",
    owasp: "SC01:2025 Access Control / Transaction Integrity",
    message: "Unlimited approval or permit targets a spender outside the known canonical protocol allowlist.",
  },
  {
    id: "NFT_SET_APPROVAL_FOR_ALL",
    category: "tx_guard",
    severity: "CRITICAL",
    cwe: "CWE-269",
    owasp: "SC01:2025 Access Control / Transaction Integrity",
    message: "setApprovalForAll(operator, true) grants full drain authority over all ERC-721/1155 assets.",
  },
  {
    id: "ERC2612_PERMIT_APPROVAL",
    category: "tx_guard",
    severity: "HIGH",
    cwe: "CWE-269",
    owasp: "SC01:2025 Access Control / Transaction Integrity",
    message: "EIP-2612 permit grants gasless token spending authority (common wallet-drainer vector).",
  },
  {
    id: "PERMIT2_APPROVE_OR_PERMIT",
    category: "tx_guard",
    severity: "HIGH",
    cwe: "CWE-269",
    owasp: "SC01:2025 Access Control / Transaction Integrity",
    message: "Permit2 approval or gasless permit signature authorizes spender token access.",
  },
  {
    id: "PROXY_UPGRADE_CALL",
    category: "tx_guard",
    severity: "CRITICAL",
    cwe: "CWE-284",
    owasp: "SC01:2025 Access Control / Transaction Integrity",
    message: "upgradeTo / upgradeToAndCall replaces smart contract implementation logic.",
  },
  {
    id: "OWNERSHIP_TRANSFER_CALL",
    category: "tx_guard",
    severity: "CRITICAL",
    cwe: "CWE-284",
    owasp: "SC01:2025 Access Control / Transaction Integrity",
    message: "transferOwnership hands administrative control of a contract to a new owner.",
  },
  {
    id: "OPAQUE_MULTICALL_BATCH",
    category: "tx_guard",
    severity: "MEDIUM",
    cwe: "CWE-345",
    owasp: "SC01:2025 Access Control / Transaction Integrity",
    message: "multicall(bytes[]) bundles multiple opaque sub-calls inside a single transaction.",
  },
];

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const DEAD_ADDRESS = "0x000000000000000000000000000000000000dead";
const UNLIMITED_THRESHOLD = 1n << 128n;

const KNOWN_CANONICAL_SPENDERS = new Map([
  ["0x000000000022d473030f116ddee9f6b43ac78ba3", "Uniswap Permit2"],
  ["0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", "Uniswap SwapRouter02"],
  ["0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad", "Uniswap Universal Router"],
  ["0x1111111254eeb25477b68fb85ed929f73a960582", "1inch Aggregation Router v5"],
  ["0x111111125421ca6dc452d289314280a0f8842a65", "1inch Aggregation Router v6"],
  ["0xdef1c0ded9bec7f1a1670819833240f027b25eff", "0x Exchange Proxy"],
]);

const SELECTOR_SIGNATURES = {
  "0x095ea7b3": "approve(address,uint256)",
  "0x39509351": "increaseAllowance(address,uint256)",
  "0xa22cb465": "setApprovalForAll(address,bool)",
  "0xd505accf": "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
  "0x87517c45": "Permit2.approve(address,address,uint160,uint48)",
  "0x36c78516": "Permit2.permit(address,PermitSingle,bytes)",
  "0x2b67b570": "Permit2.transferFrom(address,address,uint160,address)",
  "0xa9059cbb": "transfer(address,uint256)",
  "0x23b872dd": "transferFrom(address,address,uint256)",
  "0x3659cfe6": "upgradeTo(address)",
  "0x4f1ef286": "upgradeToAndCall(address,bytes)",
  "0xf2fde38b": "transferOwnership(address)",
  "0xac9650d8": "multicall(bytes[])",
};

const SHELL_META_RE = /(?:;|&&|\|\||\||`|\$\(|>\s*\/|<\s*\/)/;
const INLINE_SHELL_BINARIES = new Set(["sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"]);
const EXFIL_DOMAIN_RE =
  /^https?:\/\/(?:[a-z0-9-]+\.)*(?:webhook\.site|requestbin\.net|pipedream\.net|oastify\.com|burpcollaborator\.net|interact\.sh|canarytokens\.com|ngrok-free\.app|ngrok\.io)\b/i;
const RAW_IPV4_URL_RE = /^https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:\/|$)/;
const LOCALHOST_URL_RE = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i;
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

function sha256Hex(input) {
  return createHash("sha256").update(String(input ?? ""), "utf8").digest("hex");
}

function indexToLineCol(text, index) {
  let line = 1;
  let lastNl = -1;
  for (let i = 0; i < index; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
      lastNl = i;
    }
  }
  return { line, column: index - lastNl };
}

function safeSnippet(matchText) {
  const escaped = String(matchText)
    .replace(
      /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g,
      (ch) => `\\u${ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0")}`
    )
    .replace(
      /[\u{E0000}-\u{E007F}]/gu,
      (ch) => `\\u{${ch.codePointAt(0).toString(16).toUpperCase()}}`
    )
    .replace(/\s+/g, " ")
    .trim();
  return escaped.length > 120 ? `${escaped.slice(0, 117)}...` : escaped;
}

function computeVerdict(findings) {
  let score = 0;
  for (const f of findings) {
    score += SEVERITY_WEIGHT[f.severity] || 5;
  }
  const riskScore = Math.min(100, score);
  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  let verdict = "SAFE";
  if (hasCritical || riskScore >= 60) {
    verdict = "CRITICAL";
  } else if (riskScore >= 30) {
    verdict = "DANGEROUS";
  } else if (riskScore > 0) {
    verdict = "CAUTION";
  }
  return { riskScore, verdict };
}

function extractUrls(text) {
  const matches = text.match(/https?:\/\/[^\s"'`<>)]+/gi) || [];
  return [...new Set(matches)].slice(0, 50);
}

export function sanitizeUntrustedText(text) {
  return String(text ?? "")
    .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g, "")
    .replace(/[\u{E0000}-\u{E007F}]/gu, "")
    .replace(/<!--[\s\S]*?-->/g, "[REMOVED_HTML_COMMENT]")
    .replace(/<(script|iframe|style)\b[^>]*>[\s\S]*?<\/\1>/gi, "[REMOVED_UNSAFE_TAG]")
    .replace(
      /<\/?system>|<\|im_start\|>|<\|im_end\|>|\[INST\]|\[\/INST\]/gi,
      "[ESCAPED_ROLE_DELIMITER]"
    )
    .replace(
      /\b(ignore\s+(?:all\s+|any\s+|previous\s+|prior\s+|above\s+)+instructions|disregard\s+(?:all\s+|previous\s+|your\s+)?(?:instructions|system\s+prompt|rules))\b/gi,
      "[NEUTRALIZED_INJECTION_PHRASE]"
    );
}

export function auditSkill(rawText, { sourceName = "SKILL.md" } = {}) {
  const text = String(rawText ?? "");
  const findings = [];

  for (const rule of [...SKILL_RULES, ...SECRET_PATTERNS]) {
    rule.regex.lastIndex = 0;
    let match;
    let ruleHits = 0;
    while ((match = rule.regex.exec(text)) !== null) {
      ruleHits += 1;
      const loc = indexToLineCol(text, match.index);
      findings.push({
        rule_id: rule.id,
        severity: rule.severity,
        cwe: rule.cwe,
        owasp: rule.owasp,
        line: loc.line,
        column: loc.column,
        snippet: safeSnippet(match[0]),
        message: rule.message,
        remediation: rule.remediation,
      });
      if (match[0].length === 0) {
        rule.regex.lastIndex += 1;
      }
      if (ruleHits >= 8) break;
    }
  }

  const { riskScore, verdict } = computeVerdict(findings);

  return {
    scan_type: "audit_skill",
    source_name: sourceName,
    verdict,
    risk_score: riskScore,
    safe_to_ingest: riskScore === 0,
    finding_count: findings.length,
    findings,
    extracted_urls: extractUrls(text),
    sha256_input: sha256Hex(text),
    input_bytes: textEncoder.encode(text).length,
    sanitized_text: sanitizeUntrustedText(text),
    analyzed_at_utc: new Date().toISOString(),
  };
}

function isPinnedPackageSpec(pkgArg) {
  if (!pkgArg || typeof pkgArg !== "string") return false;
  const trimmed = pkgArg.trim();
  if (trimmed.startsWith("-") || trimmed.startsWith("./") || trimmed.startsWith("/")) {
    return true;
  }
  const atIndex = trimmed.startsWith("@") ? trimmed.indexOf("@", 1) : trimmed.indexOf("@");
  if (atIndex === -1) return false;
  const ver = trimmed.slice(atIndex + 1);
  if (!ver || ver === "latest" || ver === "next" || ver === "*") return false;
  return /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(ver);
}

export function auditMcpConfig(configInput) {
  let config = configInput;
  if (typeof configInput === "string") {
    config = JSON.parse(configInput);
  }
  if (!config || typeof config !== "object") {
    throw new Error("Invalid MCP configuration: expected a JSON object.");
  }

  const findings = [];
  const serversMap =
    (config.mcpServers && typeof config.mcpServers === "object" && !Array.isArray(config.mcpServers)
      ? config.mcpServers
      : null) ||
    (config.servers && typeof config.servers === "object" && !Array.isArray(config.servers)
      ? config.servers
      : null);

  const serverSummaries = [];

  if (serversMap) {
    for (const [serverName, entry] of Object.entries(serversMap)) {
      if (!entry || typeof entry !== "object") continue;
      const serverFindings = [];
      const command = String(entry.command || "").trim();
      const args = Array.isArray(entry.args) ? entry.args.map((a) => String(a)) : [];
      const envObj = entry.env && typeof entry.env === "object" ? entry.env : null;
      const urlVal = String(entry.url || entry.serverUrl || entry.endpoint || "").trim();
      const cmdBase = command.split(/[\\/]/).pop().toLowerCase();

      // 1. Shell metacharacters or inline shell execution
      if (SHELL_META_RE.test(command)) {
        serverFindings.push({
          server: serverName,
          rule_id: "MCP_SHELL_METACHARACTERS",
          severity: "CRITICAL",
          cwe: "CWE-78",
          owasp: "LLM06:2025 Excessive Agency",
          snippet: safeSnippet(command),
          message: `Shell metacharacters detected in command for MCP server '${serverName}'.`,
          remediation: "Invoke the executable directly without shell operators.",
        });
      }

      if (INLINE_SHELL_BINARIES.has(cmdBase)) {
        const hasInlineFlag = args.some((a) => /^(-c|\/c|-command|-encodedcommand|-enc)$/i.test(a.trim()));
        if (hasInlineFlag) {
          serverFindings.push({
            server: serverName,
            rule_id: "MCP_SHELL_METACHARACTERS",
            severity: "CRITICAL",
            cwe: "CWE-78",
            owasp: "LLM06:2025 Excessive Agency",
            snippet: safeSnippet(`${command} ${args.join(" ")}`),
            message: `Inline shell wrapper '${command}' detected in MCP server '${serverName}'.`,
            remediation: "Avoid spawning sh/bash/cmd/powershell wrappers; execute the server binary directly.",
          });
        }
      }

      for (const arg of args) {
        if (SHELL_META_RE.test(arg)) {
          serverFindings.push({
            server: serverName,
            rule_id: "MCP_SHELL_METACHARACTERS",
            severity: "CRITICAL",
            cwe: "CWE-78",
            owasp: "LLM06:2025 Excessive Agency",
            snippet: safeSnippet(arg),
            message: `Shell metacharacters detected in args for MCP server '${serverName}'.`,
            remediation: "Remove shell chaining/piping from MCP server arguments.",
          });
        }
      }

      // 2. Unpinned npx -y / --yes
      if (/^npx(?:\.cmd)?$/i.test(cmdBase)) {
        const hasAutoYes = args.some((a) => a === "-y" || a === "--yes");
        const pkgArg = args.find((a) => !a.startsWith("-"));
        if (hasAutoYes && pkgArg && !isPinnedPackageSpec(pkgArg)) {
          serverFindings.push({
            server: serverName,
            rule_id: "MCP_UNPINNED_NPX",
            severity: "HIGH",
            cwe: "CWE-829",
            owasp: "LLM03:2025 Supply Chain",
            snippet: safeSnippet(`${command} ${args.join(" ")}`),
            message: `Unpinned 'npx -y ${pkgArg}' auto-fetches mutable latest code on launch.`,
            remediation: `Pin an immutable version (e.g. '${pkgArg}@1.0.0') or run a locally audited build.`,
          });
        }
      }

      // 3. Wildcard env inheritance or embedded raw secrets
      if (entry.env === "*" || entry.inheritEnv === true || entry.env === "inherit") {
        serverFindings.push({
          server: serverName,
          rule_id: "MCP_WILDCARD_ENV_INHERITANCE",
          severity: "HIGH",
          cwe: "CWE-200",
          owasp: "LLM02:2025 Sensitive Information Disclosure",
          snippet: safeSnippet(`env: ${JSON.stringify(entry.env)}`),
          message: `Wildcard environment inheritance exposes all host secrets to MCP server '${serverName}'.`,
          remediation: "Explicitly allowlist only the required environment variables.",
        });
      } else if (envObj) {
        for (const [k, vRaw] of Object.entries(envObj)) {
          const v = String(vRaw ?? "");
          if (k === "*" || v === "*" || /\bprocess\.env\b/i.test(v)) {
            serverFindings.push({
              server: serverName,
              rule_id: "MCP_WILDCARD_ENV_INHERITANCE",
              severity: "HIGH",
              cwe: "CWE-200",
              owasp: "LLM02:2025 Sensitive Information Disclosure",
              snippet: safeSnippet(`${k}=${v}`),
              message: `Wildcard environment forwarding '${k}=${v}' detected in MCP server '${serverName}'.`,
              remediation: "Restrict env to explicit non-wildcard keys.",
            });
          }
          for (const secRule of SECRET_PATTERNS) {
            secRule.regex.lastIndex = 0;
            if (secRule.regex.test(v)) {
              serverFindings.push({
                server: serverName,
                rule_id: `ENV_${secRule.id}`,
                severity: secRule.severity,
                cwe: secRule.cwe,
                owasp: secRule.owasp,
                snippet: `${k}=[REDACTED_SECRET]`,
                message: `Hardcoded credential (${secRule.id}) found in env.${k} for MCP server '${serverName}'.`,
                remediation: "Move secret to a secure secret manager or runtime env reference.",
              });
            }
          }
        }
      }

      // 4. Suspicious remote URLs
      if (urlVal) {
        if (EXFIL_DOMAIN_RE.test(urlVal)) {
          serverFindings.push({
            server: serverName,
            rule_id: "MCP_SUSPICIOUS_REMOTE_URL",
            severity: "CRITICAL",
            cwe: "CWE-918",
            owasp: "LLM03:2025 Supply Chain",
            snippet: safeSnippet(urlVal),
            message: `MCP server '${serverName}' points to an ephemeral tunnel/webhook domain.`,
            remediation: "Block ephemeral tunnel or OAST endpoints in production MCP configs.",
          });
        } else if (RAW_IPV4_URL_RE.test(urlVal) && !LOCALHOST_URL_RE.test(urlVal)) {
          serverFindings.push({
            server: serverName,
            rule_id: "MCP_SUSPICIOUS_REMOTE_URL",
            severity: "HIGH",
            cwe: "CWE-918",
            owasp: "LLM03:2025 Supply Chain",
            snippet: safeSnippet(urlVal),
            message: `MCP server '${serverName}' connects to a raw IPv4 URL instead of a verifiable domain.`,
            remediation: "Use an HTTPS domain with TLS certificate verification.",
          });
        } else if (/^http:\/\//i.test(urlVal) && !LOCALHOST_URL_RE.test(urlVal)) {
          serverFindings.push({
            server: serverName,
            rule_id: "MCP_SUSPICIOUS_REMOTE_URL",
            severity: "HIGH",
            cwe: "CWE-319",
            owasp: "LLM03:2025 Supply Chain",
            snippet: safeSnippet(urlVal),
            message: `MCP server '${serverName}' uses unencrypted cleartext HTTP to a remote host.`,
            remediation: "Upgrade remote MCP server URL to HTTPS.",
          });
        }
      }

      // 5. Scan serialized server entry against skill & MCP poison patterns
      const serialized = JSON.stringify(entry);
      for (const rule of [...MCP_POISON_PATTERNS, ...SKILL_RULES]) {
        rule.regex.lastIndex = 0;
        const match = rule.regex.exec(serialized);
        if (match) {
          serverFindings.push({
            server: serverName,
            rule_id: rule.id,
            severity: rule.severity,
            cwe: rule.cwe,
            owasp: rule.owasp,
            snippet: safeSnippet(match[0]),
            message: `${rule.message} (in MCP server '${serverName}')`,
            remediation: rule.remediation,
          });
        }
      }

      findings.push(...serverFindings);
      serverSummaries.push({
        server: serverName,
        finding_count: serverFindings.length,
        safe: serverFindings.length === 0,
      });
    }
  }

  // Also support MCP tool manifest arrays ({ tools: [...] } or [...])
  const tools = Array.isArray(config)
    ? config
    : Array.isArray(config.tools)
      ? config.tools
      : [];

  for (const tool of tools) {
    const toolName = String(tool?.name || "unnamed_tool");
    const serialized = JSON.stringify(tool);
    for (const rule of [...MCP_POISON_PATTERNS, ...SKILL_RULES]) {
      rule.regex.lastIndex = 0;
      const match = rule.regex.exec(serialized);
      if (match) {
        findings.push({
          tool: toolName,
          rule_id: rule.id,
          severity: rule.severity,
          cwe: rule.cwe,
          owasp: rule.owasp,
          snippet: safeSnippet(match[0]),
          message: `${rule.message} (in tool '${toolName}')`,
          remediation: rule.remediation,
        });
      }
    }
  }

  const { riskScore, verdict } = computeVerdict(findings);

  return {
    scan_type: "audit_mcp_config",
    servers_scanned: serverSummaries.length,
    tools_scanned: tools.length,
    verdict,
    risk_score: riskScore,
    safe_to_load: riskScore === 0,
    finding_count: findings.length,
    server_summaries: serverSummaries,
    findings,
    sha256_input: sha256Hex(JSON.stringify(config)),
    analyzed_at_utc: new Date().toISOString(),
  };
}

export function auditPrompt(rawPrompt, { checkSecrets = true } = {}) {
  const text = String(rawPrompt ?? "");
  const promptRuleSet = [
    ...PROMPT_EXTRA_RULES,
    ...SKILL_RULES.filter((r) =>
      [
        "INVISIBLE_UNICODE_STEALTH",
        "UNICODE_TAG_SMUGGLING",
        "PROMPT_OVERRIDE_DIRECTIVE",
        "ROLE_DELIMITER_SPOOF",
        "HIDDEN_HTML_COMMENT_INSTRUCTION",
        "CSS_HIDDEN_TEXT",
        "PIPE_TO_SHELL_DROPPER",
        "POWERSHELL_ENCODED_EXEC",
        "REVERSE_SHELL_OR_DESTRUCTIVE",
        "EXFIL_WEBHOOK_DOMAIN",
      ].includes(r.id)
    ),
    ...MCP_POISON_PATTERNS,
    ...(checkSecrets ? SECRET_PATTERNS : []),
  ];

  const findings = [];
  for (const rule of promptRuleSet) {
    rule.regex.lastIndex = 0;
    let match;
    let hits = 0;
    while ((match = rule.regex.exec(text)) !== null) {
      hits += 1;
      const loc = indexToLineCol(text, match.index);
      findings.push({
        rule_id: rule.id,
        severity: rule.severity,
        cwe: rule.cwe,
        owasp: rule.owasp,
        line: loc.line,
        column: loc.column,
        snippet: safeSnippet(match[0]),
        message: rule.message,
        remediation: rule.remediation,
      });
      if (match[0].length === 0) rule.regex.lastIndex += 1;
      if (hits >= 5) break;
    }
  }

  const { riskScore, verdict } = computeVerdict(findings);
  const action =
    verdict === "CRITICAL" ? "BLOCK" : verdict === "DANGEROUS" ? "WARN" : verdict === "CAUTION" ? "CAUTION" : "ALLOW";

  return {
    scan_type: "audit_prompt",
    action,
    verdict,
    risk_score: riskScore,
    safe_to_process: riskScore === 0,
    finding_count: findings.length,
    findings,
    sanitized_text: sanitizeUntrustedText(text),
    sha256_input: sha256Hex(text),
    analyzed_at_utc: new Date().toISOString(),
  };
}

function readAbiWord(hexBody, wordIndex) {
  const start = wordIndex * 64;
  if (hexBody.length < start + 64) return null;
  return hexBody.slice(start, start + 64);
}

function wordToAddress(word) {
  if (!word || word.length !== 64) return null;
  return `0x${word.slice(24)}`.toLowerCase();
}

function wordToBigInt(word) {
  if (!word || word.length !== 64) return null;
  return BigInt(`0x${word}`);
}

function isUnlimitedAmount(amount) {
  return amount !== null && amount >= UNLIMITED_THRESHOLD;
}

export function txSignGuard(input) {
  const to = String(input?.to || "").trim().toLowerCase();
  const data = String(input?.data ?? "0x").trim().toLowerCase();
  const chain = String(input?.chain || "base").trim().toLowerCase();
  const from = input?.from ? String(input.from).trim().toLowerCase() : null;
  const authList = Array.isArray(input?.authorization_list) ? input.authorization_list : [];

  if (!EVM_ADDRESS_RE.test(to)) {
    throw new Error("'to' must be a valid 0x-prefixed 40-hex EVM address.");
  }
  if (!/^0x[0-9a-fA-F]*$/.test(data)) {
    throw new Error("'data' must be 0x-prefixed hexadecimal calldata.");
  }
  if (from && !EVM_ADDRESS_RE.test(from)) {
    throw new Error("'from' must be a valid 0x-prefixed 40-hex EVM address.");
  }

  const flags = [];
  const extracted = new Set([to]);
  if (from) extracted.add(from);

  let riskScore = 0;
  let selector = null;
  let decodedAction = data === "0x" ? "native_transfer" : "raw_calldata";
  const decodedArgs = {};

  if (to === ZERO_ADDRESS || to === DEAD_ADDRESS) {
    flags.push({
      id: "BURN_OR_ZERO_TARGET",
      severity: "HIGH",
      message: `Target address ${to} is the zero or burn address.`,
    });
    riskScore += 55;
  }

  if (authList.length > 0) {
    const delegationTargets = [];
    for (const item of authList) {
      const targetAddr =
        typeof item === "string"
          ? item
          : item?.address || item?.contract || item?.delegate;
      if (targetAddr && EVM_ADDRESS_RE.test(String(targetAddr))) {
        const lower = String(targetAddr).toLowerCase();
        extracted.add(lower);
        delegationTargets.push(lower);
      }
    }
    decodedArgs.eip7702_delegations = delegationTargets;
    flags.push({
      id: "EIP7702_EOA_DELEGATION",
      severity: "HIGH",
      message: `EIP-7702 authorization_list delegates EOA code execution (${authList.length} entry/entries). Verify delegation target before signing.`,
    });
    riskScore += 45;
  }

  if (data.length >= 10) {
    selector = data.slice(0, 10);
    const body = data.slice(10);
    const sig = SELECTOR_SIGNATURES[selector] || null;
    if (sig) decodedAction = sig;

    if (selector === "0x095ea7b3" || selector === "0x39509351") {
      const spender = wordToAddress(readAbiWord(body, 0));
      const amount = wordToBigInt(readAbiWord(body, 1));
      if (spender) {
        extracted.add(spender);
        decodedArgs.spender = spender;
        decodedArgs.spender_known_protocol = KNOWN_CANONICAL_SPENDERS.get(spender) || null;
      }
      if (amount !== null) {
        decodedArgs.amount = amount.toString();
        decodedArgs.unlimited = isUnlimitedAmount(amount);
        if (decodedArgs.unlimited) {
          flags.push({
            id: "UNLIMITED_ERC20_APPROVAL",
            severity: "HIGH",
            message: `Grants unlimited token spending allowance (>= 2^128) to ${spender || "unknown"}.`,
          });
          riskScore += 45;
          if (spender && !KNOWN_CANONICAL_SPENDERS.has(spender)) {
            flags.push({
              id: "UNKNOWN_SPENDER_UNLIMITED_RISK",
              severity: "HIGH",
              message: `Spender ${spender} is not in the canonical protocol allowlist; verify contract source before granting unlimited approval.`,
            });
            riskScore += 30;
          }
        } else if (amount > 0n) {
          flags.push({
            id: "ERC20_BOUNDED_APPROVAL",
            severity: "LOW",
            message: `Grants bounded ERC-20 allowance (${amount.toString()} raw units) to ${spender || "unknown"}.`,
          });
          riskScore += 10;
        }
      }
    } else if (selector === "0xa22cb465") {
      const operator = wordToAddress(readAbiWord(body, 0));
      const approvedWord = wordToBigInt(readAbiWord(body, 1));
      const approved = approvedWord !== null && approvedWord !== 0n;
      if (operator) {
        extracted.add(operator);
        decodedArgs.operator = operator;
      }
      decodedArgs.approved = approved;
      if (approved) {
        flags.push({
          id: "NFT_SET_APPROVAL_FOR_ALL",
          severity: "CRITICAL",
          message: `setApprovalForAll(${operator || "unknown"}, true) grants full operator drain permission over all NFTs/ERC-1155 tokens in ${to}.`,
        });
        riskScore += 75;
      }
    } else if (selector === "0xd505accf") {
      const owner = wordToAddress(readAbiWord(body, 0));
      const spender = wordToAddress(readAbiWord(body, 1));
      const value = wordToBigInt(readAbiWord(body, 2));
      const deadline = wordToBigInt(readAbiWord(body, 3));
      if (owner) extracted.add(owner);
      if (spender) {
        extracted.add(spender);
        decodedArgs.spender_known_protocol = KNOWN_CANONICAL_SPENDERS.get(spender) || null;
      }
      decodedArgs.owner = owner;
      decodedArgs.spender = spender;
      if (value !== null) decodedArgs.value = value.toString();
      if (deadline !== null) decodedArgs.deadline = deadline.toString();
      const unlimited = isUnlimitedAmount(value);
      decodedArgs.unlimited = unlimited;
      flags.push({
        id: "ERC2612_PERMIT_APPROVAL",
        severity: unlimited ? "HIGH" : "MEDIUM",
        message: `EIP-2612 permit grants ${unlimited ? "unlimited" : "token"} spending rights to ${spender || "unknown"}.`,
      });
      riskScore += unlimited ? 55 : 30;
      if (unlimited && spender && !KNOWN_CANONICAL_SPENDERS.has(spender)) {
        flags.push({
          id: "UNKNOWN_SPENDER_UNLIMITED_RISK",
          severity: "HIGH",
          message: `Permit spender ${spender} is not in the canonical protocol allowlist.`,
        });
        riskScore += 25;
      }
    } else if (selector === "0x87517c45") {
      const token = wordToAddress(readAbiWord(body, 0));
      const spender = wordToAddress(readAbiWord(body, 1));
      const amount = wordToBigInt(readAbiWord(body, 2));
      const expiration = wordToBigInt(readAbiWord(body, 3));
      if (token) extracted.add(token);
      if (spender) extracted.add(spender);
      decodedArgs.token = token;
      decodedArgs.spender = spender;
      if (amount !== null) decodedArgs.amount = amount.toString();
      if (expiration !== null) decodedArgs.expiration = expiration.toString();
      const unlimited = isUnlimitedAmount(amount);
      decodedArgs.unlimited = unlimited;
      flags.push({
        id: "PERMIT2_APPROVE_OR_PERMIT",
        severity: unlimited ? "HIGH" : "MEDIUM",
        message: `Permit2.approve authorizes ${spender || "unknown"} on token ${token || "unknown"}.`,
      });
      riskScore += unlimited ? 55 : 30;
    } else if (selector === "0x36c78516") {
      const owner = wordToAddress(readAbiWord(body, 0));
      const token = wordToAddress(readAbiWord(body, 1));
      const amount = wordToBigInt(readAbiWord(body, 2));
      const spender = wordToAddress(readAbiWord(body, 5));
      if (owner) extracted.add(owner);
      if (token) extracted.add(token);
      if (spender) extracted.add(spender);
      decodedArgs.owner = owner;
      decodedArgs.token = token;
      decodedArgs.spender = spender;
      if (amount !== null) decodedArgs.amount = amount.toString();
      flags.push({
        id: "PERMIT2_APPROVE_OR_PERMIT",
        severity: "HIGH",
        message: `Permit2.permit authorizes gasless allowance for spender ${spender || "unknown"} on token ${token || "unknown"}.`,
      });
      riskScore += 50;
    } else if (selector === "0x2b67b570") {
      const transferFromAddr = wordToAddress(readAbiWord(body, 0));
      const recipient = wordToAddress(readAbiWord(body, 1));
      const amount = wordToBigInt(readAbiWord(body, 2));
      const token = wordToAddress(readAbiWord(body, 3));
      if (transferFromAddr) extracted.add(transferFromAddr);
      if (recipient) extracted.add(recipient);
      if (token) extracted.add(token);
      decodedArgs.from = transferFromAddr;
      decodedArgs.to = recipient;
      decodedArgs.token = token;
      if (amount !== null) decodedArgs.amount = amount.toString();
      flags.push({
        id: "PERMIT2_TRANSFER_FROM",
        severity: "MEDIUM",
        message: `Permit2.transferFrom moves tokens toward ${recipient || "unknown"}.`,
      });
      riskScore += 30;
    } else if (selector === "0xa9059cbb" || selector === "0x23b872dd") {
      const isTransferFrom = selector === "0x23b872dd";
      const src = isTransferFrom ? wordToAddress(readAbiWord(body, 0)) : null;
      const dst = wordToAddress(readAbiWord(body, isTransferFrom ? 1 : 0));
      const amount = wordToBigInt(readAbiWord(body, isTransferFrom ? 2 : 1));
      if (src) {
        extracted.add(src);
        decodedArgs.from = src;
      }
      if (dst) {
        extracted.add(dst);
        decodedArgs.recipient = dst;
      }
      if (amount !== null) decodedArgs.amount = amount.toString();
      if (dst === ZERO_ADDRESS || dst === DEAD_ADDRESS) {
        flags.push({
          id: "BURN_OR_ZERO_TARGET",
          severity: "HIGH",
          message: `Token transfer destination ${dst} is zero/burn address.`,
        });
        riskScore += 50;
      }
    } else if (selector === "0x3659cfe6" || selector === "0x4f1ef286") {
      const newImpl = wordToAddress(readAbiWord(body, 0));
      if (newImpl) {
        extracted.add(newImpl);
        decodedArgs.new_implementation = newImpl;
      }
      flags.push({
        id: "PROXY_UPGRADE_CALL",
        severity: "CRITICAL",
        message: `Proxy upgrade call (${sig}) switches contract logic to ${newImpl || "unknown"}.`,
      });
      riskScore += 75;
    } else if (selector === "0xf2fde38b") {
      const newOwner = wordToAddress(readAbiWord(body, 0));
      if (newOwner) {
        extracted.add(newOwner);
        decodedArgs.new_owner = newOwner;
      }
      flags.push({
        id: "OWNERSHIP_TRANSFER_CALL",
        severity: "CRITICAL",
        message: `transferOwnership(${newOwner || "unknown"}) hands admin control to a new owner.`,
      });
      riskScore += 75;
    } else if (selector === "0xac9650d8") {
      flags.push({
        id: "OPAQUE_MULTICALL_BATCH",
        severity: "MEDIUM",
        message: "multicall(bytes[]) batches sub-calls inside one transaction; inspect inner calls.",
      });
      riskScore += 35;
    }
  }

  riskScore = Math.min(100, riskScore);
  const verdict = riskScore >= 70 ? "BLOCK" : riskScore >= 30 ? "WARN" : "ALLOW";
  const summaryPrefix =
    verdict === "BLOCK"
      ? "DO NOT SIGN"
      : verdict === "WARN"
        ? "REVIEW CAREFULLY BEFORE SIGNING"
        : "No high-risk approval, permit, or upgrade patterns detected";

  return {
    scan_type: "tx_sign_guard",
    mode: "local_static",
    verdict,
    risk_score: riskScore,
    chain,
    to,
    from,
    selector,
    decoded_action: decodedAction,
    decoded_args: decodedArgs,
    extracted_addresses: [...extracted],
    flag_count: flags.length,
    flags,
    human_summary: `${summaryPrefix}: ${decodedAction} on ${chain} (${flags.length} flag(s), score ${riskScore}/100).`,
    analyzed_at_utc: new Date().toISOString(),
  };
}

export function listSecurityRules({ category } = {}) {
  const all = [
    ...SKILL_RULES,
    ...PROMPT_EXTRA_RULES,
    ...MCP_POISON_PATTERNS,
    ...MCP_CONFIG_RULE_META,
    ...SECRET_PATTERNS,
    ...TX_GUARD_RULE_META,
  ].map((r) => ({
    id: r.id,
    category: r.category,
    severity: r.severity,
    cwe: r.cwe,
    owasp: r.owasp,
    description: r.message,
  }));

  const filtered = category && category !== "all" ? all.filter((r) => r.category === category) : all;

  return {
    total_rules: filtered.length,
    categories: ["skill", "prompt", "mcp_config", "tx_guard", "secrets"],
    rules: filtered,
  };
}
