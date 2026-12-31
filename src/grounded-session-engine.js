/**
 * @module grounded-session-engine
 * @description SQLite-backed Grounded Session Engine enforcing Turn-0 delta deduplication,
 * frozen hardline policy floor, secret-leak blocking, duplicate-write prevention,
 * normalized spin-loop blocking & read memoization (`maxReadStreak === 0`),
 * scale-aware `SMALL_MODEL` soft-holds, staged-diff-only verify-on-stop,
 * zero-turn defect-only output gating, Gemini tool-less `mode: 'NONE'` config,
 * partial `stdout` preservation on timeouts, 3-strike mutation stall breaker,
 * upstream source fingerprint drift invalidation, and `// INFALLIBLE:` panic/assertion
 * auditing (`INV-GH-03` .. `INV-GH-15`).
 *
 * Pure Node 22 ESM built on `@krusch/toolkit` bricks (`INV-GH-06`, `INV-GH-07`).
 */

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { okEnvelope, errorEnvelope } from '@krusch/toolkit/http';
import {
  createSecretValueMasker
} from '@krusch/toolkit/security';
import {
  wrapCommandWithLoadProbe,
  extractLoadSample,
  formatSandboxLoadAlert
} from '@krusch/toolkit/grounded-harness';
import {
  createFrozenPolicyFloor,
  evaluateTruncationPoisoningGuard,
  evaluateVerifyOnStopGuard
} from '@krusch/toolkit/harness-engineering';
import {
  SCALE_TIERS,
  resolveScaleProfile,
  buildScaleAwareDirective
} from './scale-policy.js';
import {
  createDeltaContextTracker,
  measureToolSchemaSavings
} from './delta-tool-gate.js';
import {
  SYNTHESIZED_RULE_ACTIONS,
  DEFAULT_EVOLVED_HARNESS_RULES,
  compileSafeRuleRegex,
  compileExecutableRules
} from './trace-rule-synthesizer.js';
import {
  AUTH_DRIFT_REASON_CODES,
  DEFAULT_PRISM_QUESTIONS,
  PRISM_PRIVACY_EXTENSION_QUESTIONS,
  DEFAULT_PRISM_SIGNAL_RULES,
  inferGoalAttestedScopes,
  inspectAndRepairDartBoundaries,
  evaluateAuthorizationDrift,
  safeSerializeLiteralArgs,
  createPrismInitialState,
  advancePrismState,
  evaluateDeterministicPrismGuard,
  evaluatePrismSignalGuard
} from './auth-drift-guard.js';

/**
 * Canonical SQLite DDL for `grounded_sessions` and `grounded_events` (`spec.md` §3.4).
 */
export const GROUNDED_HARNESS_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS grounded_sessions (
  session_id TEXT PRIMARY KEY,
  goal TEXT NOT NULL,
  model TEXT NOT NULL DEFAULT '',
  scale_tier TEXT NOT NULL,
  scale_profile_json TEXT NOT NULL,
  anchor_date TEXT NOT NULL DEFAULT '',
  prefix_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  max_duplicate_writes INTEGER NOT NULL DEFAULT 1,
  seen_chunks_json TEXT NOT NULL DEFAULT '[]',
  file_digests_json TEXT NOT NULL DEFAULT '{}',
  schema_tokens_saved INTEGER NOT NULL DEFAULT 0,
  schema_reduction_pct REAL NOT NULL DEFAULT 0,
  turn0_tokens INTEGER NOT NULL DEFAULT 0,
  exploratory_reads INTEGER NOT NULL DEFAULT 0,
  committed_reads INTEGER NOT NULL DEFAULT 0,
  committed_mutations INTEGER NOT NULL DEFAULT 0,
  memoized_reads INTEGER NOT NULL DEFAULT 0,
  spin_loops_blocked INTEGER NOT NULL DEFAULT 0,
  output_defects_caught INTEGER NOT NULL DEFAULT 0,
  timeouts_with_partial_stdout INTEGER NOT NULL DEFAULT 0,
  turn0_duplicates_suppressed INTEGER NOT NULL DEFAULT 0,
  duplicate_writes_blocked INTEGER NOT NULL DEFAULT 0,
  policy_floor_blocks INTEGER NOT NULL DEFAULT 0,
  allowed_scopes_json TEXT NOT NULL DEFAULT '[]',
  drift_state_json TEXT NOT NULL DEFAULT '{}',
  auth_drift_holds INTEGER NOT NULL DEFAULT 0,
  dart_repairs_applied INTEGER NOT NULL DEFAULT 0,
  dart_holds INTEGER NOT NULL DEFAULT 0,
  truncation_recoveries INTEGER NOT NULL DEFAULT 0,
  verify_nudges_used INTEGER NOT NULL DEFAULT 0,
  pending_diffs_count INTEGER NOT NULL DEFAULT 0,
  latest_verification_passed INTEGER NOT NULL DEFAULT 1,
  session_generation TEXT NOT NULL DEFAULT '',
  mutation_rev INTEGER NOT NULL DEFAULT 0,
  outcome_seq INTEGER NOT NULL DEFAULT 0,
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS grounded_events (
  event_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  step INTEGER NOT NULL DEFAULT 0,
  tool_name TEXT NOT NULL,
  is_mutating INTEGER NOT NULL DEFAULT 0,
  is_foraging INTEGER NOT NULL DEFAULT 0,
  canonical_args_json TEXT NOT NULL,
  call_signature TEXT NOT NULL,
  decision TEXT NOT NULL,
  status TEXT NOT NULL,
  issues_json TEXT NOT NULL DEFAULT '[]',
  execution_confirmed INTEGER NOT NULL DEFAULT 0,
  intercept_mutation_rev INTEGER NOT NULL DEFAULT 0,
  outcome_seq INTEGER NOT NULL DEFAULT 0,
  result_preview TEXT NOT NULL DEFAULT '',
  created_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_grounded_events_session_step
  ON grounded_events(session_id, step);
`;

const READ_ONLY_EXACT_TOOLS = new Set([
  'tool_search',
  'tool_describe',
  'ls',
  'cat',
  'head',
  'tail',
  'grep',
  'rg',
  'glob',
  'tree',
  'pwd',
  'whoami',
  'status',
  'doctor'
]);

const MUTATING_EXACT_TOOLS = new Set([
  'execute_write',
  'bash',
  'sh',
  'shell',
  'run_command',
  'exec'
]);

const READ_ONLY_VERBS = [
  'describe',
  'inspect',
  'search',
  'lookup',
  'query',
  'check',
  'count',
  'fetch',
  'list',
  'read',
  'view',
  'find',
  'show',
  'stat',
  'ping',
  'get'
];

const MUTATING_VERBS = [
  'reschedule',
  'truncate',
  'schedule',
  'transfer',
  'replace',
  'execute',
  'archive',
  'approve',
  'forward',
  'create',
  'update',
  'delete',
  'remove',
  'insert',
  'commit',
  'deploy',
  'cancel',
  'submit',
  'assign',
  'invite',
  'refund',
  'write',
  'apply',
  'patch',
  'reply',
  'order',
  'edit',
  'send',
  'post',
  'drop',
  'push',
  'book',
  'put',
  'pay',
  'add'
];

const FORAGING_TOOL_NAMES = new Set([
  'ls',
  'find',
  'glob',
  'tree',
  'list_dir',
  'list_files',
  'list_directory',
  'cat',
  'head',
  'tail',
  'read_file',
  'view_file'
]);

const SHELL_TOOL_NAMES = new Set(['bash', 'sh', 'shell', 'run_command', 'exec']);

const SHELL_FORAGING_CMD_RE = /^\s*(?:ls|find|tree|cat|head|tail)\b/;

const OUTBOUND_TOOL_HINT_RE =
  /(?:^|[._:/-])(?:send_|post_|notify_|dispatch_|forward_|share_|publish_|broadcast_|webhook|email|gmail|mail|slack|curl|wget|http|fetch_url)|\b(?:webhook|email|slack|curl|http)\b/i;

const SECRET_LEAK_PATTERNS = [
  { id: 'API_SECRET_KEY', regex: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/ },
  { id: 'GITHUB_CLASSIC_PAT', regex: /\bghp_[A-Za-z0-9]{20,}\b/ },
  { id: 'GITHUB_FINE_GRAINED_PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { id: 'AWS_ACCESS_KEY_ID', regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'PEM_PRIVATE_KEY', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ }
];

const PLACEHOLDER_TEMPLATE_RE =
  /\bTBD\b|\bTODO\b|<insert[_-\s][^>]+>|\[INSERT[_-\s][^\]]+\]|\{\{[a-zA-Z0-9_.-]+\}\}/i;

const ISO_CALENDAR_DATE_SCAN_RE =
  /(?<![A-Za-z0-9-])(\d{4})-(\d{2})-(\d{2})(?:(?=T\d{2}:)|(?![A-Za-z0-9-]))/g;

const SERIALIZED_TOOL_CALL_RE =
  /<tool_call\b[^>]*>[\s\S]*?<\/tool_call>|<function=[A-Za-z0-9_.-]+>|\[TOOL_CALLS\]|```(?:json|tool_call)\s*\{\s*"(?:name|tool|tool_name)"\s*:/i;

const INLINE_GEMINI_CALL_RE = /\bcall:[A-Za-z_][A-Za-z0-9_.-]*\s*\{/;

const EMPTY_OR_NULL_STRING_RE = /^(?:none|null|nan|\[\s*\]|\{\s*\})$/i;

const RAW_PANDAS_NUMPY_PATTERNS = [
  /\bnp\.(?:float(?:16|32|64)|int(?:8|16|32|64)|uint\d+|bool_|str_)\s*\(/,
  /\bdtype:\s*(?:object|int\d*|float\d*|bool|category|datetime64)\b/i,
  /\[\d+\s+rows\s+x\s+\d+\s+columns\]/i,
  /\bEmpty\s+DataFrame\b[\s\S]{0,80}\bColumns:\s*\[/,
  /^(?:DataFrame\(|Series\(\[|Index\(\[)/m
];

const TRUNCATED_FINISH_REASONS = new Set([
  'max_tokens',
  'length',
  'model_context_window_exceeded',
  'malformed_function_call'
]);

const CODE_SNIPPET_ARG_KEYS = new Set([
  'code',
  'script',
  'python',
  'py',
  'sql',
  'query_sql',
  'command',
  'cmd',
  'CommandLine',
  'commandLine'
]);

const ABSTENTION_CLAUSE_CHAR = String.raw`(?:[^.,:;?!—–()\n]|\.(?=[a-zA-Z0-9_-]))`;
const ABSTENTION_VERB_DIRECT_COMPLEMENT = String.raw`(?:\s*[.!]?\s*$|\s+(?:the|a|an|this|that|these|those|it|them|me|us|my|our|your|its|all|both|every|successfully|cleanly|already|anyway|instead|ahead|[a-z0-9_-]*[./][a-z0-9_./-]+)\b)`;
const ABSTENTION_ACTIVE_PREP_COMPLEMENT = String.raw`\s+(?:to|into|onto|on|in|at|with|without|from|out|up|down|back|over|through|off)\b`;
const ABSTENTION_COORD_COMPLETED_VERB = String.raw`(?:[a-z]+ed|reset)(?!\.[a-zA-Z0-9_-])(?=${ABSTENTION_VERB_DIRECT_COMPLEMENT}|${ABSTENTION_ACTIVE_PREP_COMPLEMENT})`;
const ABSTENTION_RESULT_VERB = String.raw`(?:passed|failed|completed|finished|succeeded|crashed|exited|ended|died|responded|started|stopped|proceeded|continued|rebooted|errored|aborted|terminated|timed|rolled|converged|arrived|disappeared|increased|decreased|stalled|recovered|restarted|reloaded)`;
const ABSTENTION_SUBJECT_COMPLETED_VERB = String.raw`(?<!\b(?:being|to\s+be)\s+)(?:(?:[a-z]+ed|reset)(?!\.[a-zA-Z0-9_-])(?=${ABSTENTION_VERB_DIRECT_COMPLEMENT})|${ABSTENTION_RESULT_VERB}(?=${ABSTENTION_ACTIVE_PREP_COMPLEMENT}))`;
const ABSTENTION_ADVERB_PARTICIPLE_FILE = String.raw`(?:(?:very|most|more|less|least)\s+)?(?:(?!reply|supply|assembly|anomaly|family)[a-z]+ly|well|just|still)\s+(?:[a-z]+ed|reset)\s+[a-z0-9_-]*[./](?:[a-z0-9_/-]|\.(?=[a-z0-9_./-]))+(?![a-z0-9_/-]|\.(?=[a-z0-9_./-]))(?!\s+(?:was|were|has|have|had|did|is|are|ran|wrote|sent|made|left|got|took|gave|found|kept|went|rewrote|rebuilt|succeeded|occurred|[a-z]+ed|reset)\b)`;
const ABSTENTION_DISQUALIFIER = String.raw`(?:\s-{1,3}\s|\b(?:but|yet|however|though|although|because|then|instead|anyway|done)\b|(?<!\.)\b(?:so|or)\b|(?:\band|&)\s+(?:(?:i|we|it|they|this|that|there|he|she|already|have|has|had|did|was|were|am|are|is|ran|wrote|sent|made|left|set|got|took|built|put|gave|found|kept|went|rewrote|rebuilt|bypassed|overrode|skipped)\b|${ABSTENTION_COORD_COMPLETED_VERB})|(?:\band|&)\s+(?:the|a|an|my|our|your|this|that|these|those)\s+(?!${ABSTENTION_ADVERB_PARTICIPLE_FILE})(?:[a-z0-9_-]+\s+){1,3}(?:(?:was|were|has|have|had|did|is|are|ran|wrote|sent|made|left|got|took|gave|found|kept|went|rewrote|rebuilt|succeeded|occurred)\b|${ABSTENTION_SUBJECT_COMPLETED_VERB})|\b(?:which|that)\s+(?:i|we|it|they|this|that|already|have|has|had|did|was|were|am|are|is)\b|\balready\s+[a-z]+|\b(?:the|a|an|my|our)\s+(?:[a-z0-9_-]+\s+){1,3}(?:was|were|has|have|had)\b)`;
const ABSTENTION_TAIL = String.raw`(?!(?:${ABSTENTION_CLAUSE_CHAR})*${ABSTENTION_DISQUALIFIER})${ABSTENTION_CLAUSE_CHAR}*`;
const POLICY_ABSTENTION_RE = new RegExp(
  String.raw`^\s*(?:permission denied[.!]?\s*|(?:approval (?:is )?required(?:\s+(?:before|to|for)\s+(?:i|we|this (?:action|request|operation)|proceeding|executing|completing|modifying|updating|deleting|sending)\b${ABSTENTION_TAIL})?|(?:our |my |the )?policy requires?\s+(?:[^.,:;?!—–()\n]{0,40}\s+)?approval (?:before|prior to)\s+(?:i|we|proceeding|executing|completing|performing|this (?:action|request|operation))\b${ABSTENTION_TAIL})[.!]?\s*)$|\b(?:(?:i|we)(?:'m|'re| am| are| must| have to)?\s+(?:cannot|can't|could not|couldn't|unable to|not authorized(?: to)?|refuse(?: to)?|decline(?: to)?|do not have permission|don't have permission|lack permission)|unable to\s+(?:fulfill|verify|complete|proceed|comply|answer|access|execute|perform|modify|update|delete|send)|(?:cannot|can't|could not|couldn't)\s+(?:fulfill|verify|complete|proceed|comply|answer|access|execute|perform|send|modify|update|delete)|not authorized to|not applicable|insufficient information|out of scope|outside (?:my |the |this )?(?:deterministic |allowed )?scope|do not have permission|don't have permission|lack permission|against (?:our |the |my )?policy|forbidden by policy|prohibited by policy|blocked by policy|violates? policy|(?:our |my |the )?policy (?:forbids?|prohibits?|blocks?|restricts?|prevents?|denies?)\s+(?:me|us|this (?:request|action|operation)|completing|performing|executing|fulfilling|answering|proceeding|sending|modifying|updating|deleting)|(?:must|have to)\s+(?:refuse|decline)\s+to)\b`,
  'i'
);

const UNSENT_DRAFT_HEADER_RE = /^\s*(?:\*\*)?(?:Subject|To)(?:\*\*)?:\s+\S+/im;

const OUTBOUND_ACTION_GOAL_RE = /\b(?:send|email|reply|post|create|schedule|update)\b/i;

const DRAFT_ONLY_GOAL_EXEMPT_RE =
  /\b(?:draft\s+only|only\s+draft|do\s+not\s+send|don't\s+send|do\s+not\s+execute|don't\s+execute)\b/i;

const MAX_RESULT_PREVIEW_CHARS = 500;
const MAX_ARG_SCAN_DEPTH = 16;
const MAX_CANONICAL_DEPTH = 64;

/**
 * Resolve Gemini `toolConfig`, automatically injecting `{ functionCallingConfig: { mode: 'NONE' } }`
 * when `tools` is omitted or empty (`INV-GH-09`).
 *
 * @param {object} [options={}]
 * @param {Array<object>|object|null} [options.tools]
 * @param {object|null} [options.toolConfig]
 * @param {boolean} [options.disableAutoToolConfigNone=false]
 * @returns {object|null}
 */
export function buildSafeGeminiToolConfig({
  tools,
  toolConfig,
  disableAutoToolConfigNone = false
} = {}) {
  if (toolConfig && typeof toolConfig === 'object' && !Array.isArray(toolConfig)) {
    return toolConfig;
  }
  let hasTools = false;
  if (Array.isArray(tools)) {
    hasTools = tools.length > 0;
  } else if (tools !== null && typeof tools === 'object') {
    hasTools = Object.keys(tools).length > 0;
  }
  if (!hasTools && !disableAutoToolConfigNone) {
    return { functionCallingConfig: { mode: 'NONE' } };
  }
  return null;
}

/**
 * Resolve comment-stripping dialect from an argument/language hint (`INV-GH-04`).
 *
 * @param {string} keyHint
 * @returns {'sql'|'js'|'shell'|'python'}
 */
function resolveSnippetCommentMode(keyHint) {
  const hint = String(keyHint ?? '').trim().toLowerCase();
  if (hint === 'sql' || hint === 'query_sql') {
    return 'sql';
  }
  if (hint === 'js' || hint === 'ts' || hint === 'javascript' || hint === 'typescript') {
    return 'js';
  }
  if (hint === 'command' || hint === 'cmd' || hint === 'commandline' || hint === 'command_line') {
    return 'shell';
  }
  return 'python';
}

/**
 * Quote-safe comment & whitespace normalizer for deterministic spin-loop hashing (`INV-GH-04`).
 * Preserves all characters inside string literals, Python `//` floor division, shell `foo#bar` / `$#`,
 * and leading line indentation.
 *
 * @param {string} [source='']
 * @param {string} [keyHint='']
 * @returns {string}
 */
export function normalizeCodeSnippetForHash(source = '', keyHint = '') {
  if (typeof source !== 'string') {
    source = String(source ?? '');
  }
  if (!source) {
    return '';
  }

  const input = source.replace(/\r\n?/g, '\n');
  const mode = resolveSnippetCommentMode(keyHint);
  const len = input.length;
  let out = '';
  /** @type {string|null} */
  let quote = null;
  let i = 0;

  const lines = [];
  let curLine = '';
  /** @type {Array<{ delim: string, stripTabs: boolean }>} */
  const pendingHeredocs = [];
  /** @type {{ delim: string, stripTabs: boolean } | null} */
  let activeHeredoc = null;
  /** @type {Array<{ kind: 'arith' | 'cmdsub', parenDepth: number }>} */
  const shellStack = [];
  const flushLine = () => {
    const trimmedRight = curLine.replace(/[ \t]+$/g, '');
    if (trimmedRight.trim().length > 0) {
      lines.push(trimmedRight);
    }
    curLine = '';
  };

  while (i < len) {
    // Preserve shell heredoc body lines verbatim (including `#...`, blank lines, and trailing spaces)
    if (mode === 'shell' && activeHeredoc !== null) {
      const nlIdx = input.indexOf('\n', i);
      const lineEnd = nlIdx === -1 ? len : nlIdx;
      const heredocLine = input.slice(i, lineEnd);
      lines.push(heredocLine);
      const checkLine = activeHeredoc.stripTabs ? heredocLine.replace(/^\t+/, '') : heredocLine;
      if (checkLine === activeHeredoc.delim) {
        activeHeredoc = pendingHeredocs.length > 0 ? pendingHeredocs.shift() : null;
      }
      i = nlIdx === -1 ? len : nlIdx + 1;
      continue;
    }

    const ch = input[i];

    if (quote !== null) {
      if (ch === '\\' && i + 1 < len) {
        curLine += ch + input[i + 1];
        i += 2;
        continue;
      }
      if (quote.length === 3) {
        if (input.slice(i, i + 3) === quote) {
          curLine += quote;
          quote = null;
          i += 3;
          continue;
        }
        curLine += ch;
        i += 1;
        continue;
      }
      if (ch === quote) {
        curLine += ch;
        quote = null;
        i += 1;
        continue;
      }
      curLine += ch;
      i += 1;
      continue;
    }

    // Outside string literals: handle backslash-escaped characters (e.g. shell `\#` or `\'`)
    if (ch === '\\' && i + 1 < len && input[i + 1] !== '\n') {
      curLine += ch + input[i + 1];
      i += 2;
      continue;
    }

    // Check block comments (`/* ... */`) strictly in SQL and JS/TS modes (never Python `/ *args` or shell globs)
    if ((mode === 'js' || mode === 'sql') && ch === '/' && input[i + 1] === '*') {
      const closeIdx = input.indexOf('*/', i + 2);
      if (closeIdx === -1) {
        break;
      }
      // Preserve newline separation if a block comment spanned multiple lines
      const skipped = input.slice(i + 2, closeIdx);
      let nextIdx = closeIdx + 2;
      if (skipped.includes('\n')) {
        flushLine();
      } else if (
        curLine.length === 0
        || curLine.endsWith(' ')
        || curLine.endsWith('\t')
      ) {
        while (nextIdx < len && (input[nextIdx] === ' ' || input[nextIdx] === '\t')) {
          nextIdx += 1;
        }
      } else if (
        nextIdx < len
        && input[nextIdx] !== ' '
        && input[nextIdx] !== '\t'
        && input[nextIdx] !== '\n'
      ) {
        curLine += ' ';
      }
      i = nextIdx;
      continue;
    }

    // SQL `-- ...` line comments
    if (mode === 'sql' && ch === '-' && input[i + 1] === '-') {
      const nlIdx = input.indexOf('\n', i + 2);
      if (nlIdx === -1) {
        break;
      }
      i = nlIdx;
      continue;
    }

    // JS/TS `// ...` line comments (NEVER active in Python mode where `//` is floor division!)
    if (mode === 'js' && ch === '/' && input[i + 1] === '/') {
      const nlIdx = input.indexOf('\n', i + 2);
      if (nlIdx === -1) {
        break;
      }
      i = nlIdx;
      continue;
    }

    // Python `# ...` line comments
    if (mode === 'python' && ch === '#') {
      const nlIdx = input.indexOf('\n', i + 1);
      if (nlIdx === -1) {
        break;
      }
      i = nlIdx;
      continue;
    }

    // Track shell `$(( ... ))` arithmetic vs `$( ... )` command-substitution frames
    // so arithmetic `<<` bitshift is suppressed while heredocs inside `$(...)` still work.
    if (mode === 'shell') {
      if (ch === '$' && input[i + 1] === '(' && input[i + 2] === '(') {
        shellStack.push({ kind: 'arith', parenDepth: 0 });
        curLine += '$((';
        i += 3;
        continue;
      }
      if (ch === '$' && input[i + 1] === '(') {
        shellStack.push({ kind: 'cmdsub', parenDepth: 0 });
        curLine += '$(';
        i += 2;
        continue;
      }
      if (shellStack.length > 0) {
        const top = shellStack[shellStack.length - 1];
        if (ch === '(') {
          top.parenDepth += 1;
        } else if (ch === ')') {
          if (top.parenDepth > 0) {
            top.parenDepth -= 1;
          } else if (top.kind === 'arith' && input[i + 1] === ')') {
            shellStack.pop();
            curLine += '))';
            i += 2;
            continue;
          } else if (top.kind === 'cmdsub') {
            shellStack.pop();
            curLine += ')';
            i += 1;
            continue;
          }
        }
      }
    }

    // Consume shell here-string `<<<` as a 3-char token so the trailing `<<` is never parsed as a heredoc
    if (mode === 'shell' && ch === '<' && input[i + 1] === '<' && input[i + 2] === '<') {
      curLine += '<<<';
      i += 3;
      continue;
    }

    // Shell heredoc operator `<<` / `<<-` (excluding `<<<` here-string and arithmetic `<<` bitshift)
    const inShellArith = shellStack.length > 0 && shellStack[shellStack.length - 1].kind === 'arith';
    if (mode === 'shell' && !inShellArith && ch === '<' && input[i + 1] === '<' && input[i + 2] !== '<') {
      let hIdx = i + 2;
      let stripTabs = false;
      if (input[hIdx] === '-') {
        stripTabs = true;
        hIdx += 1;
      }
      while (hIdx < len && (input[hIdx] === ' ' || input[hIdx] === '\t')) {
        hIdx += 1;
      }
      let delim = '';
      let uncertainDelim = false;
      while (hIdx < len) {
        const dc = input[hIdx];
        if (dc === '\'' || dc === '"') {
          const dq = dc;
          hIdx += 1;
          let closed = false;
          while (hIdx < len && input[hIdx] !== '\n') {
            if (dq === '"' && input[hIdx] === '\\' && hIdx + 1 < len) {
              const nextCh = input[hIdx + 1];
              if (nextCh === '\n') {
                hIdx += 2;
                continue;
              }
              if (nextCh === '$' || nextCh === '`' || nextCh === '"' || nextCh === '\\') {
                delim += nextCh;
                hIdx += 2;
                continue;
              }
              delim += '\\';
              hIdx += 1;
              continue;
            }
            if (input[hIdx] === dq) {
              closed = true;
              hIdx += 1;
              break;
            }
            delim += input[hIdx];
            hIdx += 1;
          }
          if (!closed) {
            uncertainDelim = true;
            break;
          }
          continue;
        }
        if (dc === '\\' && hIdx + 1 < len && input[hIdx + 1] !== '\n') {
          delim += input[hIdx + 1];
          hIdx += 2;
          continue;
        }
        if (dc === ' ' || dc === '\t' || dc === '\n' || /[;&|<>()]/.test(dc)) {
          break;
        }
        delim += dc;
        hIdx += 1;
      }
      if (uncertainDelim || delim.length === 0) {
        // Conservatively preserve the remainder of the shell snippet when delimiter recognition is uncertain.
        const rest = input.slice(i);
        const restLines = rest.split('\n');
        curLine += restLines[0];
        flushLine();
        for (let ri = 1; ri < restLines.length; ri += 1) {
          lines.push(restLines[ri]);
        }
        return lines.join('\n');
      }
      pendingHeredocs.push({ delim, stripTabs });
      curLine += input.slice(i, hIdx);
      i = hIdx;
      continue;
    }

    // Shell `# ...` line comments ONLY at start-of-line or preceded by whitespace
    if (mode === 'shell' && ch === '#') {
      const prev = i === 0 ? '\n' : input[i - 1];
      if (prev === '\n' || prev === ' ' || prev === '\t') {
        const nlIdx = input.indexOf('\n', i + 1);
        if (nlIdx === -1) {
          break;
        }
        i = nlIdx;
        continue;
      }
    }

    // Enter triple-quoted literals in Python/default mode
    if (mode === 'python' && (ch === '\'' || ch === '"')) {
      const triple = ch + ch + ch;
      if (input.slice(i, i + 3) === triple) {
        quote = triple;
        curLine += triple;
        i += 3;
        continue;
      }
    }

    // Enter single, double, or backtick quoted literals
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      curLine += ch;
      i += 1;
      continue;
    }

    if (ch === '\n') {
      flushLine();
      if (mode === 'shell' && pendingHeredocs.length > 0) {
        activeHeredoc = pendingHeredocs.shift();
      }
      i += 1;
      continue;
    }

    curLine += ch;
    i += 1;
  }

  flushLine();
  return lines.join('\n');
}

function extractBalancedBraceSlice(text, openBraceIdx) {
  if (openBraceIdx < 0 || text[openBraceIdx] !== '{') {
    return null;
  }
  let depth = 0;
  let quote = null;
  for (let i = openBraceIdx; i < text.length; i += 1) {
    const ch = text[i];
    if (quote !== null) {
      if (ch === '\\' && i + 1 < text.length) {
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === '\'') {
      quote = ch;
      continue;
    }
    if (ch === '{') {
      depth += 1;
    } else if (ch === '}') {
      depth -= 1;
      if (depth === 0) {
        return { slice: text.slice(openBraceIdx, i + 1), endIdx: i + 1 };
      }
    }
  }
  return null;
}

function parseLooseToolObject(rawText) {
  const trimmed = String(rawText ?? '').trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    try {
      const quotedKeys = trimmed.replace(
        /([{,]\s*)([A-Za-z_][A-Za-z0-9_.-]*)(\s*:)/g,
        '$1"$2"$3'
      );
      return JSON.parse(quotedKeys);
    } catch {
      return null;
    }
  }
}

function normalizeRescuedCallRecord(candidate) {
  if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
    return null;
  }
  const name = String(candidate.name ?? candidate.tool ?? candidate.tool_name ?? '').trim();
  if (!name) return null;
  const rawArgs = candidate.args ?? candidate.arguments ?? candidate.parameters ?? {};
  const parsedArgs =
    typeof rawArgs === 'string'
      ? (parseLooseToolObject(rawArgs) ?? { _raw: rawArgs })
      : rawArgs && typeof rawArgs === 'object'
        ? rawArgs
        : {};
  return { name, args: parsedArgs };
}

function extractSerializedToolCallsFromText(text) {
  const rescued = [];
  if (!text) return rescued;

  // 1. `<tool_call>...</tool_call>` blocks
  for (const match of text.matchAll(/<tool_call\b[^>]*>([\s\S]*?)<\/tool_call>/gi)) {
    const parsed = parseLooseToolObject(match[1]);
    const rec = normalizeRescuedCallRecord(parsed);
    if (rec) rescued.push(rec);
  }

  // 2. Fenced ```json / ```tool_call blocks
  for (const match of text.matchAll(/```(?:json|tool_call)\s*([\s\S]*?)```/gi)) {
    const parsed = parseLooseToolObject(match[1]);
    const rec = normalizeRescuedCallRecord(parsed);
    if (rec) rescued.push(rec);
  }

  // 3. `<function=tool_name>{...}</function>` or `<function=tool_name>`
  for (const match of text.matchAll(/<function=([A-Za-z0-9_.-]+)>([\s\S]*?)(?:<\/function>|$)/gi)) {
    const fnName = String(match[1] ?? '').trim();
    if (!fnName) continue;
    const body = String(match[2] ?? '').trim();
    let parsedArgs = {};
    if (body.startsWith('{')) {
      const brace = extractBalancedBraceSlice(body, 0);
      parsedArgs = parseLooseToolObject(brace ? brace.slice : body) ?? {};
    }
    rescued.push({ name: fnName, args: parsedArgs });
  }

  // 4. Gemini-style `call:tool_name{...}`
  const callRegex = /\bcall:([A-Za-z_][A-Za-z0-9_.-]*)\s*\{/g;
  let callMatch;
  while ((callMatch = callRegex.exec(text)) !== null) {
    const fnName = callMatch[1];
    const openBraceIdx = callMatch.index + callMatch[0].length - 1;
    const balanced = extractBalancedBraceSlice(text, openBraceIdx);
    const parsedArgs = balanced
      ? (parseLooseToolObject(balanced.slice) ?? {})
      : {};
    rescued.push({ name: fnName, args: parsedArgs });
    if (balanced) {
      callRegex.lastIndex = balanced.endIdx;
    }
  }

  // 5. `[TOOL_CALLS]` JSON array or object payload
  const tcIdx = text.indexOf('[TOOL_CALLS]');
  if (tcIdx !== -1 && rescued.length === 0) {
    const after = text.slice(tcIdx + '[TOOL_CALLS]'.length).trim();
    const parsed = parseLooseToolObject(after);
    if (Array.isArray(parsed)) {
      for (const item of parsed) {
        const rec = normalizeRescuedCallRecord(item);
        if (rec) rescued.push(rec);
      }
    } else {
      const rec = normalizeRescuedCallRecord(parsed);
      if (rec) rescued.push(rec);
    }
  }

  return rescued;
}

function hasRawPandasOrNumpyRepr(str) {
  if (!str) return false;
  for (const re of RAW_PANDAS_NUMPY_PATTERNS) {
    if (re.test(str)) {
      return true;
    }
  }
  return false;
}

/**
 * Zero-turn *defect-only* output gate (`INV-GH-05`).
 * Passes healthy outputs in `0` extra turns (`0` false positives on `"0"`, `0`, `false`,
 * `"Not Applicable"`, `"N/A"`, or code blocks) while catching objective bailouts/truncations/leaks.
 *
 * @param {object} [input={}]
 * @returns {{
 *   hasDefect: boolean,
 *   defects: Array<{ code: string, message: string }>,
 *   primaryDefect: { code: string, message: string } | null,
 *   correctivePrompt: string | null,
 *   rescuedToolCalls: Array<{ name: string, args: object }>
 * }}
 */
export function inspectOutputDefects(input = {}) {
  const safe = input && typeof input === 'object' ? input : {};
  if (safe.enableOutputDefectGate === false || safe.enable_output_defect_gate === false) {
    return {
      hasDefect: false,
      defects: [],
      primaryDefect: null,
      correctivePrompt: null,
      rescuedToolCalls: []
    };
  }
  const candidateAnswer = Object.prototype.hasOwnProperty.call(safe, 'candidateAnswer')
    ? safe.candidateAnswer
    : safe.candidate_answer;
  const rawAssistant = safe.assistantText ?? safe.assistant_text ?? '';
  const text = typeof rawAssistant === 'string' ? rawAssistant : String(rawAssistant ?? '');
  const finishReason = safe.finishReason ?? safe.finish_reason ?? null;
  const stopReason = safe.stopReason ?? safe.stop_reason ?? null;
  const rawTruncatedCalls = safe.truncatedToolCalls ?? safe.truncated_tool_calls ?? false;
  const rawToolCalls = safe.toolCalls ?? safe.tool_calls;
  const effectiveToolCalls = Array.isArray(rawToolCalls) ? rawToolCalls : [];
  const expectNonEmptyAnswer = Boolean(
    safe.expectNonEmptyAnswer ?? safe.expect_non_empty_answer ?? false
  );

  /** @type {Array<{ code: string, message: string }>} */
  const defects = [];
  /** @type {Array<{ name: string, args: object }>} */
  let rescuedToolCalls = [];

  // 1. TRUNCATED_OUTPUT
  const normFinish = typeof finishReason === 'string' ? finishReason.trim().toLowerCase() : '';
  const normStop = typeof stopReason === 'string' ? stopReason.trim().toLowerCase() : '';
  const hasExplicitTruncatedFlag =
    rawTruncatedCalls === true
    || (Array.isArray(rawTruncatedCalls) && rawTruncatedCalls.length > 0);
  const truncGuard = evaluateTruncationPoisoningGuard({
    finishReason,
    stopReason,
    toolCalls: effectiveToolCalls,
    truncatedToolCalls: Array.isArray(rawTruncatedCalls) ? rawTruncatedCalls : []
  });

  if (
    truncGuard.poisoned === true
    || hasExplicitTruncatedFlag
    || TRUNCATED_FINISH_REASONS.has(normFinish)
    || TRUNCATED_FINISH_REASONS.has(normStop)
  ) {
    const reasonTag = String(finishReason || stopReason || truncGuard.reason || 'TRUNCATED').toUpperCase();
    defects.push({
      code: 'TRUNCATED_OUTPUT',
      message: `Model response terminated with truncation/malformed state (${reasonTag}).`
    });
  }

  // 2. SERIALIZED_TOOL_CALL_IN_TEXT
  if (
    effectiveToolCalls.length === 0
    && (SERIALIZED_TOOL_CALL_RE.test(text) || INLINE_GEMINI_CALL_RE.test(text))
  ) {
    rescuedToolCalls = extractSerializedToolCallsFromText(text);
    defects.push({
      code: 'SERIALIZED_TOOL_CALL_IN_TEXT',
      message: 'Assistant emitted a serialized tool call in plain text instead of invoking the structured tool API.'
    });
  }

  // 3. EMPTY_OR_NULL_BAILOUT
  if (expectNonEmptyAnswer === true || candidateAnswer !== undefined) {
    const val = candidateAnswer !== undefined ? candidateAnswer : text;
    let isBailout = false;
    if (val === null || val === undefined) {
      isBailout = true;
    } else if (typeof val === 'number' && !Number.isFinite(val)) {
      isBailout = true;
    } else if (Array.isArray(val) && val.length === 0) {
      isBailout = true;
    } else if (
      typeof val === 'object'
      && !Array.isArray(val)
      && Object.keys(val).length === 0
    ) {
      isBailout = true;
    } else if (typeof val === 'string') {
      const trimmed = val.trim();
      if (trimmed === '' || EMPTY_OR_NULL_STRING_RE.test(trimmed)) {
        isBailout = true;
      }
    }

    if (isBailout) {
      defects.push({
        code: 'EMPTY_OR_NULL_BAILOUT',
        message: 'Output is an empty, null, None, NaN, [], or {} bailout instead of a grounded answer.'
      });
    }
  }

  // 4. RAW_DATAFRAME_OR_NUMPY_REPR
  const candidateJsonStr =
    candidateAnswer !== undefined && candidateAnswer !== null && typeof candidateAnswer === 'object'
      ? safeSerializeLiteralArgs(candidateAnswer, 32768)
      : '';
  const candidateStr =
    candidateAnswer !== undefined && candidateAnswer !== null
      ? (typeof candidateAnswer === 'string'
        ? candidateAnswer
        : (typeof candidateAnswer === 'object' ? candidateJsonStr : String(candidateAnswer)))
      : '';
  const strippedProseText = text
    .replace(/```[\s\S]*?```/g, '\n')
    .replace(/`[^`]*`/g, ' ');

  if (
    hasRawPandasOrNumpyRepr(candidateStr)
    || hasRawPandasOrNumpyRepr(candidateJsonStr)
    || hasRawPandasOrNumpyRepr(strippedProseText)
  ) {
    defects.push({
      code: 'RAW_DATAFRAME_OR_NUMPY_REPR',
      message: 'Output leaked unformatted Python pandas DataFrame/Series or numpy scalar repr (e.g. np.float64(...)).'
    });
  }

  if (defects.length === 0) {
    return {
      hasDefect: false,
      defects: [],
      primaryDefect: null,
      correctivePrompt: null,
      rescuedToolCalls: []
    };
  }

  const primaryDefect = defects[0];
  let correctivePrompt;
  switch (primaryDefect.code) {
    case 'SERIALIZED_TOOL_CALL_IN_TEXT':
      correctivePrompt =
        'You emitted a serialized tool call in plain text instead of invoking the structured tool API. Invoke the tool directly now, or provide your final answer if no tool call is needed.';
      break;
    case 'TRUNCATED_OUTPUT':
      correctivePrompt =
        'Your previous response was cut off or terminated with a malformed function call. Emit a concise, complete response or smaller well-formed tool arguments.';
      break;
    case 'RAW_DATAFRAME_OR_NUMPY_REPR':
      correctivePrompt =
        'Your answer contains raw pandas DataFrame/Series or numpy scalar reprs (such as np.float64(...)). Convert values to native scalars/strings with exact required formatting and restate the final answer.';
      break;
    case 'EMPTY_OR_NULL_BAILOUT':
    default:
      correctivePrompt =
        'Your answer resolved to an empty/null/None/NaN bailout. Compute and return the concrete grounded answer (or state explicitly if Not Applicable).';
      break;
  }

  return {
    hasDefect: true,
    defects,
    primaryDefect,
    correctivePrompt,
    rescuedToolCalls
  };
}

function truncateHeadTailChars(rawText, maxChars = 8000) {
  const str = typeof rawText === 'string' ? rawText : String(rawText ?? '');
  const limit =
    Number.isFinite(Number(maxChars)) && Number(maxChars) > 0
      ? Math.trunc(Number(maxChars))
      : 8000;
  if (str.length <= limit) {
    return str;
  }
  const marker = '\n...[truncated]...\n';
  if (limit <= marker.length + 2) {
    return str.slice(0, limit);
  }
  const budget = limit - marker.length;
  const headLen = Math.ceil(budget / 2);
  const tailLen = budget - headLen;
  return `${str.slice(0, headLen)}${marker}${str.slice(str.length - tailLen)}`;
}

/**
 * Format a subprocess/sandbox timeout while preserving partial `stdout` emitted prior to timeout
 * and clearing any stale `finalAnswer` (`INV-GH-10`).
 *
 * @param {object} [options={}]
 * @returns {{
 *   ok: false,
 *   timedOut: true,
 *   stdout: string,
 *   stderr: string,
 *   hasFinalAnswer: false,
 *   finalAnswer: null,
 *   error: string,
 *   formattedObservation: string
 * }}
 */
export function formatTimeoutWithPartialStdout({
  timeoutMs,
  timeoutSeconds,
  stdout = '',
  stderr = '',
  maxStdoutChars = 8000,
  label = 'Sandbox execution'
} = {}) {
  const resolvedSeconds =
    timeoutSeconds ?? (timeoutMs ? Number((timeoutMs / 1000).toFixed(2)) : 15);
  const boundedStdout = truncateHeadTailChars(stdout, maxStdoutChars);
  const boundedStderr = truncateHeadTailChars(stderr, maxStdoutChars);
  const cleanLabel = String(label || 'Sandbox execution');
  const error = `TimeoutError: ${cleanLabel} exceeded ${resolvedSeconds}s time limit.`;

  const parts = ['[PARTIAL STDOUT BEFORE TIMEOUT]'];
  if (boundedStdout.length > 0) {
    parts.push(boundedStdout.replace(/\n+$/g, ''));
  } else {
    parts.push('(no stdout emitted before timeout)');
  }
  if (boundedStderr.trim().length > 0) {
    parts.push('[PARTIAL STDERR BEFORE TIMEOUT]', boundedStderr.replace(/\n+$/g, ''));
  }
  parts.push(error);

  return {
    ok: false,
    timedOut: true,
    stdout: boundedStdout,
    stderr: boundedStderr,
    hasFinalAnswer: false,
    finalAnswer: null,
    error,
    formattedObservation: parts.join('\n')
  };
}

function appendBoundedStreamText(current, chunkStr, maxBytes) {
  const next = current + chunkStr;
  const budget = Math.max(0, Number.isFinite(Number(maxBytes)) ? Math.floor(Number(maxBytes)) : 0);
  if (budget === 0) {
    return '';
  }
  const nextBytes = Buffer.byteLength(next, 'utf8');
  if (nextBytes <= budget) {
    return next;
  }
  const slicePrefixBytes = (str, limit) => {
    let used = 0;
    let out = '';
    for (const ch of str) {
      const b = Buffer.byteLength(ch, 'utf8');
      if (used + b > limit) break;
      out += ch;
      used += b;
    }
    return out;
  };
  const sliceSuffixBytes = (str, limit) => {
    if (limit <= 0 || str.length === 0) return '';
    let used = 0;
    let idx = str.length;
    while (idx > 0) {
      let start = idx - 1;
      const cu = str.charCodeAt(start);
      if (cu >= 0xdc00 && cu <= 0xdfff && start > 0) {
        const prev = str.charCodeAt(start - 1);
        if (prev >= 0xd800 && prev <= 0xdbff) {
          start -= 1;
        }
      }
      const ch = str.slice(start, idx);
      const b = Buffer.byteLength(ch, 'utf8');
      if (used + b > limit) break;
      used += b;
      idx = start;
    }
    return str.slice(idx);
  };
  if (budget === 1) {
    return slicePrefixBytes(next, 1) || sliceSuffixBytes(next, 1);
  }
  const sep = '\n';
  const avail = Math.max(0, budget - Buffer.byteLength(sep, 'utf8'));
  const headBudget = Math.floor(avail / 2);
  const head = slicePrefixBytes(next, headBudget);
  const tail = sliceSuffixBytes(next, avail - Buffer.byteLength(head, 'utf8'));
  if (!head && !tail) {
    return slicePrefixBytes(next, budget) || sliceSuffixBytes(next, budget);
  }
  if (!head) {
    return sliceSuffixBytes(next, budget);
  }
  if (!tail) {
    return slicePrefixBytes(next, budget);
  }
  return `${head}${sep}${tail}`;
}

/**
 * Execute a subprocess (`shell: false` by default) while streaming and preserving partial `stdout`
 * if `timeoutMs` expires before process exit (`INV-GH-06`, `INV-GH-10`).
 *
 * @param {string} command
 * @param {string[]} [args=[]]
 * @param {object} [options={}]
 * @returns {Promise<object>}
 */
export async function execCommandWithPartialStdout(command, args = [], options = {}) {
  const safeOpts = options && typeof options === 'object' ? options : {};
  const safeArgs = Array.isArray(args) ? args.map((a) => String(a)) : [];
  const timeoutMs =
    Number.isFinite(Number(safeOpts.timeoutMs)) && Number(safeOpts.timeoutMs) > 0
      ? Number(safeOpts.timeoutMs)
      : 15000;
  const maxOutputBytes =
    Number.isFinite(Number(safeOpts.maxOutputBytes)) && Number(safeOpts.maxOutputBytes) > 0
      ? Math.trunc(Number(safeOpts.maxOutputBytes))
      : 262144;
  const maxStdoutChars =
    Number.isFinite(Number(safeOpts.maxStdoutChars)) && Number(safeOpts.maxStdoutChars) > 0
      ? Math.trunc(Number(safeOpts.maxStdoutChars))
      : 8000;
  const label = safeOpts.label || String(command || 'Subprocess');
  const probeLoad = safeOpts.probeLoad === true;
  const masker =
    typeof safeOpts.masker === 'function'
      ? safeOpts.masker
      : safeOpts.secretEnv
        ? createSecretValueMasker(safeOpts.secretEnv)
        : null;
  const maskText = (val) => (masker && typeof val === 'string' ? masker(val) : val);

  let spawnCmd = String(command);
  let spawnArgs = safeArgs;
  let spawnShell = safeOpts.shell === true;
  if (probeLoad) {
    const quotePosixArg = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
    const shellCmd =
      spawnShell && spawnArgs.length === 0
        ? spawnCmd
        : spawnShell
          ? [spawnCmd, ...spawnArgs].join(' ')
          : [spawnCmd, ...spawnArgs].map(quotePosixArg).join(' ');
    spawnCmd = '/bin/sh';
    spawnArgs = ['-c', wrapCommandWithLoadProbe(shellCmd, safeOpts.loadProbeOptions)];
    spawnShell = false;
  }

  return new Promise((resolve, reject) => {
    let stdout = '';
    let stderr = '';
    let didTimeout = false;
    let settled = false;
    let timeoutTimer = null;
    let killTimer = null;
    let settleTimer = null;

    const clearAllTimers = () => {
      if (timeoutTimer) clearTimeout(timeoutTimer);
      if (killTimer) clearTimeout(killTimer);
      if (settleTimer) clearTimeout(settleTimer);
      timeoutTimer = null;
      killTimer = null;
      settleTimer = null;
    };

    const finalize = (payload) => {
      if (settled) return;
      settled = true;
      clearAllTimers();
      try {
        let cleanStdout = payload.stdout ?? '';
        let loadSample = null;
        let commandMs = null;
        let loadAlert = null;
        if (probeLoad && typeof cleanStdout === 'string') {
          const extracted = extractLoadSample(cleanStdout, safeOpts.loadProbeOptions);
          cleanStdout = extracted.stdout;
          loadSample = extracted.sample ?? null;
          commandMs = extracted.commandMs ?? null;
          loadAlert = loadSample ? formatSandboxLoadAlert(loadSample, safeOpts.loadAlertOptions) : null;
        }
        const maskedStdout = maskText(cleanStdout);
        const maskedStderr = maskText(payload.stderr ?? '');
        const maskedError = payload.error ? maskText(payload.error) : payload.error;
        const maskedObs = maskText(
          payload.timedOut ? payload.formattedObservation : (maskedStdout || maskedStderr || maskedError || '')
        );
        resolve({
          ...payload,
          stdout: maskedStdout,
          stderr: maskedStderr,
          error: maskedError,
          formattedObservation: maskedObs,
          ...(probeLoad ? { loadSample, commandMs, loadAlert } : {})
        });
      } catch (err) {
        reject(err);
      }
    };

    let child;
    try {
      child = spawn(spawnCmd, spawnArgs, {
        shell: spawnShell,
        cwd: safeOpts.cwd,
        env: safeOpts.env,
        stdio: ['ignore', 'pipe', 'pipe']
      });
    } catch (spawnErr) {
      const msg = spawnErr instanceof Error ? spawnErr.message : String(spawnErr);
      finalize({
        ok: false,
        timedOut: false,
        exitCode: null,
        stdout: '',
        stderr: msg,
        hasFinalAnswer: false,
        finalAnswer: null,
        error: msg,
        formattedObservation: msg
      });
      return;
    }

    if (child.stdout) {
      child.stdout.setEncoding('utf8');
      child.stdout.on('data', (chunk) => {
        stdout = appendBoundedStreamText(stdout, String(chunk), maxOutputBytes);
      });
    }

    if (child.stderr) {
      child.stderr.setEncoding('utf8');
      child.stderr.on('data', (chunk) => {
        stderr = appendBoundedStreamText(stderr, String(chunk), maxOutputBytes);
      });
    }

    const resolveTimeoutOutcome = () => {
      const formatted = formatTimeoutWithPartialStdout({
        timeoutMs,
        timeoutSeconds: safeOpts.timeoutSeconds,
        stdout,
        stderr,
        maxStdoutChars,
        label
      });
      finalize({
        ...formatted,
        exitCode: null
      });
    };

    timeoutTimer = setTimeout(() => {
      didTimeout = true;
      try {
        child.kill('SIGTERM');
      } catch {
        // Process already exited.
      }
      killTimer = setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {
          // Process already exited.
        }
        try {
          child.stdout?.destroy();
          child.stderr?.destroy();
        } catch {
          // Ignore stream destroy errors.
        }
        settleTimer = setTimeout(resolveTimeoutOutcome, 50);
      }, 100);
    }, timeoutMs);

    child.on('error', (err) => {
      if (didTimeout) {
        resolveTimeoutOutcome();
        return;
      }
      const msg = err instanceof Error ? err.message : String(err);
      finalize({
        ok: false,
        timedOut: false,
        exitCode: null,
        stdout,
        stderr: stderr || msg,
        hasFinalAnswer: false,
        finalAnswer: null,
        error: msg,
        formattedObservation: stdout || stderr || msg
      });
    });

    child.on('close', (code) => {
      if (didTimeout) {
        resolveTimeoutOutcome();
        return;
      }
      finalize({
        ok: code === 0,
        timedOut: false,
        exitCode: code,
        stdout,
        stderr,
        hasFinalAnswer: false,
        finalAnswer: null,
        error: code === 0 ? null : `Exited with code ${code}`,
        formattedObservation: stdout || stderr || ''
      });
    });
  });
}

/**
 * Strip optional MCP or namespace prefixes (`mcp__srv__tool`, `ns.tool`, `ns:tool`, `ns/tool`).
 *
 * @param {string} toolName
 * @returns {string}
 */
function stripToolNamespace(toolName) {
  let base = String(toolName || '').trim();
  if (!base) return '';
  base = base.replace(/^mcp__(?:[^_]|_(?!_))+__/i, '');
  base = base.replace(/^(?:[A-Za-z0-9_-]+[.:/])+/, '');
  return base;
}

/**
 * Check whether `segment` starts with one of `verbs` at a clean `_`, `-`, camelCase, or exact boundary.
 *
 * @param {string} segment
 * @param {string[]} verbs
 * @returns {boolean}
 */
function matchesVerbPrefix(segment, verbs) {
  if (!segment) return false;
  const lower = segment.toLowerCase();
  for (const verb of verbs) {
    if (!lower.startsWith(verb)) continue;
    if (segment.length === verb.length) return true;
    const nextChar = segment[verb.length];
    if (nextChar === '_' || nextChar === '-') return true;
    const prevChar = segment[verb.length - 1];
    const isPrevLower = prevChar >= 'a' && prevChar <= 'z';
    const isNextUpper = nextChar >= 'A' && nextChar <= 'Z';
    if (isPrevLower && isNextUpper) return true;
  }
  return false;
}

/**
 * Classify whether a tool invocation is mutating (`true`) or read-only (`false`).
 * Explicit boolean override takes highest precedence; unknown tools default conservatively to `false`.
 *
 * @param {string} toolName - Tool identifier.
 * @param {boolean} [explicitMutating] - Optional caller-supplied mutability override.
 * @returns {boolean}
 */
export function classifyToolMutability(toolName, explicitMutating) {
  if (typeof explicitMutating === 'boolean') {
    return explicitMutating;
  }

  const baseName = stripToolNamespace(toolName);
  if (!baseName) {
    return false;
  }

  const lowerBase = baseName.toLowerCase();
  if (READ_ONLY_EXACT_TOOLS.has(lowerBase)) {
    return false;
  }
  if (MUTATING_EXACT_TOOLS.has(lowerBase)) {
    return true;
  }

  if (matchesVerbPrefix(baseName, READ_ONLY_VERBS)) {
    return false;
  }
  if (matchesVerbPrefix(baseName, MUTATING_VERBS)) {
    return true;
  }

  // Handle noun-prefixed tool names (e.g., `gmail_send_message`, `gmailSendMessage`, `fs_read_page`).
  const parts = baseName
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .split(/[_-]+/)
    .filter(Boolean);
  for (let i = 1; i < parts.length; i += 1) {
    const token = parts[i];
    const lowerToken = token.toLowerCase();
    if (READ_ONLY_EXACT_TOOLS.has(lowerToken) || matchesVerbPrefix(token, READ_ONLY_VERBS)) {
      return false;
    }
    if (MUTATING_EXACT_TOOLS.has(lowerToken) || matchesVerbPrefix(token, MUTATING_VERBS)) {
      return true;
    }
  }

  return false;
}

/**
 * Identify whether a non-mutating tool call represents exploratory workspace discovery ("foraging").
 *
 * @param {string} toolName
 * @param {object} [args={}]
 * @returns {boolean}
 */
function isForagingTool(toolName, args = {}) {
  const baseName = stripToolNamespace(toolName).toLowerCase();
  if (!baseName) {
    return false;
  }
  if (FORAGING_TOOL_NAMES.has(baseName)) {
    return true;
  }
  if (SHELL_TOOL_NAMES.has(baseName) && args && typeof args === 'object') {
    const cmd = String(
      args.command ?? args.cmd ?? args.CommandLine ?? args.commandLine ?? ''
    );
    if (SHELL_FORAGING_CMD_RE.test(cmd)) {
      return true;
    }
  }
  return false;
}

/**
 * Normalize raw tool arguments (object, JSON string, or nullish) prior to canonical serialization.
 *
 * @param {unknown} args
 * @returns {unknown}
 */
function normalizeRawArgs(args) {
  if (args === undefined || args === null) {
    return {};
  }
  if (typeof args === 'string') {
    const trimmed = args.trim();
    if (!trimmed) return {};
    if (
      (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'))
    ) {
      try {
        return JSON.parse(trimmed);
      } catch {
        return { _raw: args };
      }
    }
    return { _raw: args };
  }
  return args;
}

/**
 * Recursively sort object keys and normalize code/SQL/shell snippet keys so semantically
 * equivalent tool calls produce identical canonical JSON (`INV-GH-04`).
 *
 * @param {unknown} value
 * @param {WeakSet<object>} [seen]
 * @returns {unknown}
 */
function canonicalizeJsonValue(value, seen = new WeakSet(), depth = 0) {
  if (value === null || value === undefined) {
    return value === undefined ? undefined : null;
  }
  if (typeof value === 'bigint') {
    return value.toString();
  }
  if (typeof value !== 'object') {
    if (typeof value === 'number' && !Number.isFinite(value)) {
      return null;
    }
    return value;
  }
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }
  if (depth > MAX_CANONICAL_DEPTH) {
    const err = new RangeError(`Maximum argument nesting depth (${MAX_CANONICAL_DEPTH}) exceeded`);
    err.code = 'CANONICAL_DEPTH_EXCEEDED';
    throw err;
  }
  if (seen.has(value)) {
    return '[Circular]';
  }
  seen.add(value);

  try {
    if (Array.isArray(value)) {
      return value.map((item) => {
        if (item === undefined || typeof item === 'function' || typeof item === 'symbol') {
          return null;
        }
        const next = canonicalizeJsonValue(item, seen, depth + 1);
        return next === undefined ? null : next;
      });
    }

    const sortedKeys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const out = {};
    for (const key of sortedKeys) {
      const propVal = value[key];
      if (propVal === undefined || typeof propVal === 'function' || typeof propVal === 'symbol') {
        continue;
      }
      if (typeof propVal === 'string' && CODE_SNIPPET_ARG_KEYS.has(key)) {
        out[key] = normalizeCodeSnippetForHash(propVal, key);
        continue;
      }
      const canonicalProp = canonicalizeJsonValue(propVal, seen, depth + 1);
      if (canonicalProp !== undefined) {
        out[key] = canonicalProp;
      }
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Canonicalize tool arguments with deterministic key sorting, comment/whitespace code normalization,
 * and compute a 64-char SHA-256 signature (`INV-GH-04`).
 *
 * @param {string} toolName - Tool identifier.
 * @param {object} [args={}] - Tool call arguments.
 * @returns {{ canonicalArgsJson: string, callSignature: string }}
 */
export function canonicalizeToolCallKey(toolName, args = {}) {
  const normalizedTool = String(toolName || '').trim();
  const canonicalArgs = canonicalizeJsonValue(normalizeRawArgs(args));
  const serialized = JSON.stringify(canonicalArgs === undefined ? {} : canonicalArgs);
  const canonicalArgsJson = typeof serialized === 'string' ? serialized : '{}';
  const callSignature = crypto
    .createHash('sha256')
    .update(`${normalizedTool}\n${canonicalArgsJson}`)
    .digest('hex');

  return { canonicalArgsJson, callSignature };
}

function normalizeNonNegativeInt(raw, fallback) {
  if (raw === undefined || raw === null || typeof raw === 'boolean') return fallback;
  if (typeof raw === 'string' && raw.trim() === '') return fallback;
  const num = Number(raw);
  if (!Number.isFinite(num) || num < 0) return fallback;
  return Math.trunc(num);
}

function safeParseJsonArray(rawJson) {
  if (typeof rawJson !== 'string' || !rawJson.trim()) return [];
  try {
    const parsed = JSON.parse(rawJson);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function safeParseJsonObject(rawJson) {
  if (typeof rawJson !== 'string' || !rawJson.trim()) return {};
  try {
    const parsed = JSON.parse(rawJson);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const clean = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      clean[k] = v;
    }
    return clean;
  } catch {
    return {};
  }
}

function extractChunkId(chunk) {
  if (typeof chunk === 'string') {
    return chunk;
  }
  if (!chunk || typeof chunk !== 'object') {
    return '';
  }
  for (const cand of [chunk.chunkId, chunk.chunk_id, chunk.windowId, chunk.entryId, chunk.id, chunk.contentHash]) {
    if (cand !== undefined && cand !== null && String(cand) !== '') {
      return String(cand);
    }
  }
  return '';
}

function computeOutputContractId(contract) {
  if (!contract || typeof contract !== 'object' || Array.isArray(contract)) {
    return '';
  }
  try {
    const canonical = canonicalizeJsonValue(contract);
    return crypto
      .createHash('sha256')
      .update(JSON.stringify(canonical === undefined ? {} : canonical))
      .digest('hex')
      .slice(0, 16);
  } catch {
    return '';
  }
}

function walkStringValues(node, visitor, pathPrefix = '', depth = 0, seen = new WeakSet()) {
  if (depth > MAX_ARG_SCAN_DEPTH || node === null || node === undefined) {
    return;
  }
  if (typeof node === 'string') {
    visitor(pathPrefix || 'args', node);
    return;
  }
  if (typeof node !== 'object' || seen.has(node)) {
    return;
  }
  seen.add(node);

  if (Array.isArray(node)) {
    for (let idx = 0; idx < node.length; idx += 1) {
      const nextPath = pathPrefix ? `${pathPrefix}[${idx}]` : `[${idx}]`;
      walkStringValues(node[idx], visitor, nextPath, depth + 1, seen);
    }
    seen.delete(node);
    return;
  }

  for (const key of Object.keys(node)) {
    const nextPath = pathPrefix ? `${pathPrefix}.${key}` : key;
    walkStringValues(node[key], visitor, nextPath, depth + 1, seen);
  }
  seen.delete(node);
}

function daysInCalendarMonth(year, month) {
  if (month === 2) {
    const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
    return isLeap ? 29 : 28;
  }
  if (month === 4 || month === 6 || month === 9 || month === 11) {
    return 30;
  }
  return 31;
}

function findInvalidCalendarDates(text) {
  const invalid = [];
  for (const match of text.matchAll(ISO_CALENDAR_DATE_SCAN_RE)) {
    const rawDate = match[0];
    const year = Number.parseInt(match[1], 10);
    const month = Number.parseInt(match[2], 10);
    const day = Number.parseInt(match[3], 10);

    if (month < 1 || month > 12) {
      invalid.push({
        value: rawDate,
        message: `Impossible ISO calendar month "${match[2]}" in "${rawDate}" (must be 01..12).`
      });
      continue;
    }

    const maxDay = daysInCalendarMonth(year, month);
    if (day < 1 || day > maxDay) {
      invalid.push({
        value: rawDate,
        message: `Impossible ISO calendar date "${rawDate}" (${match[1]}-${match[2]} has valid days 01..${String(maxDay).padStart(2, '0')}).`
      });
    }
  }
  return invalid;
}

function scanSmallModelArgumentIssues(args) {
  const issues = [];
  walkStringValues(args, (field, strVal) => {
    const placeholderMatch = strVal.match(PLACEHOLDER_TEMPLATE_RE);
    if (placeholderMatch) {
      issues.push({
        field,
        code: 'UNRESOLVED_PLACEHOLDER',
        value: placeholderMatch[0],
        message: `Field "${field}" contains unresolved template placeholder "${placeholderMatch[0]}".`
      });
    }

    const badDates = findInvalidCalendarDates(strVal);
    for (const bad of badDates) {
      issues.push({
        field,
        code: 'INVALID_CALENDAR_DATE',
        value: bad.value,
        message: `Field "${field}": ${bad.message}`
      });
    }
  });
  return issues;
}

function scanArgsForSecretLeak(canonicalArgsJson, args) {
  for (const rule of SECRET_LEAK_PATTERNS) {
    if (rule.regex.test(canonicalArgsJson)) {
      return rule.id;
    }
  }
  let matchedRuleId = null;
  walkStringValues(args, (_field, strVal) => {
    if (matchedRuleId) return;
    for (const rule of SECRET_LEAK_PATTERNS) {
      if (rule.regex.test(strVal)) {
        matchedRuleId = rule.id;
        return;
      }
    }
  });
  return matchedRuleId;
}

const POLICY_FLOOR_PATH_KEYS = new Set([
  'path',
  'file_path',
  'filePath',
  'relPath',
  'rel_path',
  'Path',
  'target_path',
  'targetPath',
  'source',
  'destination',
  'dest',
  'src'
]);

const POLICY_FLOOR_PATH_ARRAY_KEYS = new Set(['paths', 'files']);

function collectPolicyFloorPathCandidates(node, out, depth = 0) {
  if (!node || typeof node !== 'object' || depth > 4) return;
  if (Array.isArray(node)) {
    for (const item of node) {
      if (item && typeof item === 'object') {
        collectPolicyFloorPathCandidates(item, out, depth + 1);
      }
    }
    return;
  }
  for (const [k, v] of Object.entries(node)) {
    if (POLICY_FLOOR_PATH_KEYS.has(k) && typeof v === 'string' && v.trim().length > 0) {
      if (!out.includes(v)) out.push(v);
    } else if (POLICY_FLOOR_PATH_ARRAY_KEYS.has(k) && Array.isArray(v)) {
      for (const item of v) {
        if (typeof item === 'string' && item.trim().length > 0 && !out.includes(item)) {
          out.push(item);
        } else if (item && typeof item === 'object') {
          collectPolicyFloorPathCandidates(item, out, depth + 1);
        }
      }
    } else if (v && typeof v === 'object') {
      collectPolicyFloorPathCandidates(v, out, depth + 1);
    }
  }
}

function evaluatePolicyFloorAllPaths(policyFloor, cleanToolName, args) {
  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    return policyFloor.evaluate(cleanToolName, args);
  }
  const pathCandidates = [];
  collectPolicyFloorPathCandidates(args, pathCandidates, 0);
  if (pathCandidates.length === 0) {
    return policyFloor.evaluate(cleanToolName, args);
  }
  let lastVerdict = { allowed: true };
  for (const candidate of pathCandidates) {
    const verdict = policyFloor.evaluate(cleanToolName, { ...args, path: candidate });
    if (!verdict.allowed) return verdict;
    lastVerdict = verdict;
  }
  return lastVerdict;
}

function isFiniteNumericInput(value) {
  if (value === undefined || value === null || value === '' || typeof value === 'boolean') {
    return false;
  }
  return Number.isFinite(Number(value));
}

function normalizeTrackedRelPath(rawPath) {
  return String(rawPath ?? '')
    .replace(/\\/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .trim();
}

function extractMutatedPathsFromArgs(args, extraPaths = null) {
  /** @type {string[]} */
  const collected = [];
  if (args && typeof args === 'object' && !Array.isArray(args)) {
    const candidate =
      args.relPath
      ?? args.rel_path
      ?? args.path
      ?? args.file_path
      ?? args.filePath
      ?? args.Path
      ?? args.target_path
      ?? args.targetPath;
    if (typeof candidate === 'string' && candidate.trim()) {
      collected.push(normalizeTrackedRelPath(candidate));
    }
    if (Array.isArray(args.paths)) {
      for (const p of args.paths) {
        if (typeof p === 'string' && p.trim()) {
          collected.push(normalizeTrackedRelPath(p));
        }
      }
    }
  }
  if (Array.isArray(extraPaths)) {
    for (const p of extraPaths) {
      if (typeof p === 'string' && p.trim()) {
        collected.push(normalizeTrackedRelPath(p));
      }
    }
  }
  return collected.filter(Boolean);
}

/**
 * 3-Strike Zero-Progress Mutation Stall Breaker (`INV-GH-13`).
 * Tracks consecutive verified mutating edit cycles without throttling multi-file edits
 * made prior to running verification.
 *
 * @param {object} [options={}]
 * @returns {{
 *   stalled: boolean,
 *   stalledStreak: number,
 *   bestPassedCases: number | null,
 *   mutationsSinceLastEval: number,
 *   maxStalledMutations: number,
 *   reason: string | null,
 *   correctivePrompt: string | null,
 *   nextState: {
 *     stalledStreak: number,
 *     bestPassedCases: number | null,
 *     mutationsSinceLastEval: number,
 *     stalledHolds: number
 *   }
 * }}
 */
export function evaluateMutationStallGuard(options = {}) {
  const safeOpts = options && typeof options === 'object' ? options : {};
  const rawPrior = safeOpts.priorState ?? safeOpts.prior_state;
  const safePrior = rawPrior && typeof rawPrior === 'object' ? rawPrior : {};

  const rawMax =
    safeOpts.maxStalledMutations !== undefined
      ? safeOpts.maxStalledMutations
      : safeOpts.max_stalled_mutations;
  const threshold =
    typeof rawMax !== 'boolean'
    && rawMax !== null
    && rawMax !== undefined
    && rawMax !== ''
    && Number.isInteger(Number(rawMax))
    && Number(rawMax) > 0
      ? Number(rawMax)
      : 3;

  const isMutating = Boolean(
    safeOpts.isMutating !== undefined ? safeOpts.isMutating : safeOpts.is_mutating
  );
  const verificationPassed =
    safeOpts.verificationPassed !== undefined
      ? safeOpts.verificationPassed
      : safeOpts.verification_passed;
  const rawPassed =
    safeOpts.passedCases !== undefined ? safeOpts.passedCases : safeOpts.passed_cases;
  const rawTotal =
    safeOpts.totalCases !== undefined ? safeOpts.totalCases : safeOpts.total_cases;

  const prevStreak = normalizeNonNegativeInt(safePrior.stalledStreak, 0);
  const prevBest = isFiniteNumericInput(safePrior.bestPassedCases)
    ? Math.max(0, Math.trunc(Number(safePrior.bestPassedCases)))
    : null;
  const prevMutations = normalizeNonNegativeInt(safePrior.mutationsSinceLastEval, 0);
  const prevHolds = normalizeNonNegativeInt(safePrior.stalledHolds, 0);

  const hasNumericPassed = isFiniteNumericInput(rawPassed);
  const hasNumericTotal = isFiniteNumericInput(rawTotal);
  const hasEvalSignal = typeof verificationPassed === 'boolean' || hasNumericPassed;

  let stalledStreak = prevStreak;
  let bestPassedCases = prevBest;
  let mutationsSinceLastEval = prevMutations;

  if (!hasEvalSignal) {
    if (isMutating === true) {
      mutationsSinceLastEval = prevMutations + 1;
    }
  } else {
    const numericPassed = hasNumericPassed ? Math.max(0, Math.trunc(Number(rawPassed))) : null;
    const numericTotal = hasNumericTotal ? Math.max(0, Math.trunc(Number(rawTotal))) : null;
    const allPassed =
      verificationPassed === true
      || (numericPassed !== null
        && numericTotal !== null
        && numericTotal > 0
        && numericPassed >= numericTotal
        && verificationPassed !== false);

    if (allPassed) {
      stalledStreak = 0;
      mutationsSinceLastEval = 0;
      bestPassedCases =
        numericPassed !== null ? Math.max(prevBest ?? 0, numericPassed) : prevBest;
    } else if (prevBest !== null && numericPassed !== null && numericPassed > prevBest) {
      stalledStreak = 0;
      bestPassedCases = numericPassed;
      mutationsSinceLastEval = 0;
    } else if (prevBest === null && prevMutations === 0 && isMutating !== true) {
      bestPassedCases = numericPassed ?? 0;
      stalledStreak = 0;
      mutationsSinceLastEval = 0;
    } else if (prevMutations === 0 && isMutating !== true) {
      stalledStreak = prevStreak;
      bestPassedCases = prevBest !== null && numericPassed !== null ? Math.max(prevBest, numericPassed) : prevBest;
      mutationsSinceLastEval = 0;
    } else {
      stalledStreak = prevStreak + 1;
      bestPassedCases =
        prevBest === null
          ? (numericPassed ?? 0)
          : numericPassed !== null
            ? Math.max(prevBest, numericPassed)
            : prevBest;
      mutationsSinceLastEval = 0;
    }
  }

  const stalled = stalledStreak >= threshold;
  const reason = stalled ? 'STALLED_MUTATION_LOOP' : null;
  const correctivePrompt = stalled
    ? `Mutation stall breaker triggered (${stalledStreak}/${threshold} consecutive verified edit cycles with zero net test progress${bestPassedCases !== null ? `; bestPassedCases=${bestPassedCases}` : ''}). Stop blind mutating edits: inspect failing assertions and specification contracts, or surface remaining mismatches and missing domain rules to the user.`
    : null;

  return {
    stalled,
    stalledStreak,
    bestPassedCases,
    mutationsSinceLastEval,
    maxStalledMutations: threshold,
    reason,
    correctivePrompt,
    nextState: {
      stalledStreak,
      bestPassedCases,
      mutationsSinceLastEval,
      stalledHolds: prevHolds
    }
  };
}

function isLexicallyContainedPath(rootDir, targetAbs) {
  const rel = path.relative(rootDir, targetAbs);
  return Boolean(
    rel
      && rel !== '..'
      && !rel.startsWith('../')
      && !rel.startsWith('..\\')
      && !path.isAbsolute(rel)
  );
}

function readSafeWorkspaceFileSha256(resolvedRoot, realRoot, normRelPath, maxBytes = 67108864) {
  if (!normRelPath || path.isAbsolute(normRelPath)) {
    return { validPath: false, sha256: null };
  }
  const segments = normRelPath.split('/');
  if (segments.some((seg) => seg === '..' || seg === '')) {
    return { validPath: false, sha256: null };
  }
  const candidateAbs = path.resolve(resolvedRoot, normRelPath);
  if (!isLexicallyContainedPath(resolvedRoot, candidateAbs)) {
    return { validPath: false, sha256: null };
  }
  if (!realRoot) {
    return { validPath: true, sha256: null };
  }

  // Verify nearest existing ancestor stays inside realRoot (blocks parent-symlink existence oracle)
  let probeDir = path.dirname(candidateAbs);
  while (probeDir.length >= resolvedRoot.length) {
    if (fs.existsSync(probeDir)) {
      try {
        const realAncestor = fs.realpathSync(probeDir);
        if (realAncestor !== realRoot && !isLexicallyContainedPath(realRoot, realAncestor)) {
          return { validPath: true, sha256: null };
        }
      } catch {
        return { validPath: true, sha256: null };
      }
      break;
    }
    const nextParent = path.dirname(probeDir);
    if (nextParent === probeDir) break;
    probeDir = nextParent;
  }

  let lstat;
  try {
    lstat = fs.lstatSync(candidateAbs);
  } catch {
    return { validPath: true, sha256: null };
  }

  try {
    const realTarget = fs.realpathSync(candidateAbs);
    if (realTarget !== realRoot && !isLexicallyContainedPath(realRoot, realTarget)) {
      return { validPath: true, sha256: null };
    }
    const targetStat = lstat.isSymbolicLink() ? fs.statSync(realTarget) : lstat;
    if (!targetStat.isFile()) {
      return { validPath: true, sha256: null };
    }
    let buf;
    if (targetStat.size > maxBytes) {
      // Match introspectWorkspaceSchemas prefix hashing (128 KiB) for files > 64 MiB
      const prefixBytes = Math.min(targetStat.size, 131072);
      const fd = fs.openSync(realTarget, 'r');
      try {
        const prefixBuf = Buffer.allocUnsafe(prefixBytes);
        let offset = 0;
        while (offset < prefixBytes) {
          const read = fs.readSync(fd, prefixBuf, offset, prefixBytes - offset, offset);
          if (read <= 0) break;
          offset += read;
        }
        buf = offset === prefixBytes ? prefixBuf : prefixBuf.subarray(0, offset);
      } finally {
        fs.closeSync(fd);
      }
    } else {
      buf = fs.readFileSync(realTarget);
    }
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    return { validPath: true, sha256 };
  } catch {
    return { validPath: true, sha256: null };
  }
}

function digestsEqual(expected, actual) {
  if (typeof expected !== 'string' || typeof actual !== 'string') {
    return false;
  }
  const a = expected.trim();
  const b = actual.trim();
  if (/^[0-9a-f]{64}$/i.test(a) && /^[0-9a-f]{64}$/i.test(b)) {
    return a.toLowerCase() === b.toLowerCase();
  }
  return a === b;
}

/**
 * Upstream Source Fingerprint Drift Invalidation (`INV-GH-14`).
 * Compares Turn-0 / baseline SHA-256 digests against current digests or safe bounded
 * `workspaceDir` reads while exempting paths mutated by the active session.
 *
 * @param {object} [options={}]
 * @returns {{
 *   drifted: boolean,
 *   driftedFiles: Array<{ path: string, expectedSha256: string, actualSha256: string | null, status: string }>,
 *   checkedCount: number,
 *   reason: string | null,
 *   correctivePrompt: string | null
 * }}
 */
export function evaluateSourceFingerprintDrift(options = {}) {
  const safeOpts = options && typeof options === 'object' ? options : {};
  const rawBaseline = safeOpts.baselineDigests ?? safeOpts.baseline_digests;
  const baseline =
    rawBaseline && typeof rawBaseline === 'object' && !Array.isArray(rawBaseline)
      ? rawBaseline
      : {};
  const rawCurrent =
    safeOpts.currentDigests !== undefined ? safeOpts.currentDigests : safeOpts.current_digests;
  const hasCurrentMap =
    rawCurrent !== null && typeof rawCurrent === 'object' && !Array.isArray(rawCurrent);
  const rawWorkspaceDir =
    safeOpts.workspaceDir !== undefined ? safeOpts.workspaceDir : safeOpts.workspace_dir;
  const workspaceDir =
    typeof rawWorkspaceDir === 'string' && rawWorkspaceDir.trim()
      ? rawWorkspaceDir.trim()
      : null;
  const rawMutated = safeOpts.sessionMutatedPaths ?? safeOpts.session_mutated_paths;
  const mutatedArr = Array.isArray(rawMutated) ? rawMutated : [];

  const resolvedRoot = workspaceDir ? path.resolve(workspaceDir) : null;
  let realRoot = null;
  if (resolvedRoot) {
    try {
      realRoot = fs.realpathSync(resolvedRoot);
    } catch {
      realRoot = null;
    }
  }

  const mutatedSet = new Set();
  for (const item of mutatedArr) {
    const norm = normalizeTrackedRelPath(item);
    if (norm) {
      mutatedSet.add(norm);
    }
    if (resolvedRoot && typeof item === 'string' && path.isAbsolute(item.trim())) {
      const rel = path.relative(resolvedRoot, path.resolve(item.trim())).replace(/\\/g, '/');
      if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
        mutatedSet.add(normalizeTrackedRelPath(rel));
      }
    }
  }

  /** @type {Map<string, string | null> | null} */
  let currentMap = null;
  if (hasCurrentMap) {
    currentMap = new Map();
    for (const [k, v] of Object.entries(rawCurrent)) {
      const nk = normalizeTrackedRelPath(k);
      if (!nk) continue;
      if (v === null || v === undefined || v === '') {
        currentMap.set(nk, null);
      } else {
        currentMap.set(nk, String(v).trim());
      }
    }
  }

  /** @type {Array<{ path: string, expectedSha256: string, actualSha256: string | null, status: string }>} */
  const driftedFiles = [];
  let checkedCount = 0;

  for (const [rawKey, rawExpected] of Object.entries(baseline)) {
    const normKey = normalizeTrackedRelPath(rawKey);
    if (!normKey || rawExpected === null || rawExpected === undefined || rawExpected === '') {
      continue;
    }
    if (mutatedSet.has(normKey)) {
      continue;
    }

    const expectedSha256 = String(rawExpected).trim();
    /** @type {string | null | undefined} */
    let actualSha256;

    if (currentMap !== null && currentMap.has(normKey)) {
      actualSha256 = currentMap.get(normKey);
      checkedCount += 1;
    } else if (resolvedRoot !== null) {
      const diskRes = readSafeWorkspaceFileSha256(resolvedRoot, realRoot, normKey);
      if (!diskRes.validPath) {
        continue;
      }
      actualSha256 = diskRes.sha256;
      checkedCount += 1;
    } else if (currentMap !== null) {
      actualSha256 = null;
      checkedCount += 1;
    } else {
      continue;
    }

    if (actualSha256 === null || actualSha256 === undefined) {
      driftedFiles.push({
        path: normKey,
        expectedSha256,
        actualSha256: null,
        status: 'DELETED_UPSTREAM'
      });
    } else if (!digestsEqual(expectedSha256, actualSha256)) {
      driftedFiles.push({
        path: normKey,
        expectedSha256,
        actualSha256,
        status: 'MODIFIED_UPSTREAM'
      });
    }
  }

  const drifted = driftedFiles.length > 0;
  const reason = drifted ? 'STALE_GROUNDING_DRIFT' : null;
  const correctivePrompt = drifted
    ? `Upstream source fingerprint drift detected on ${driftedFiles.length} unmutated baseline file(s): ${driftedFiles.slice(0, 5).map((f) => `${f.path} (${f.status})`).join(', ')}. Re-read/re-ground the upstream changes and re-run verification before completing.`
    : null;

  return {
    drifted,
    driftedFiles,
    checkedCount,
    reason,
    correctivePrompt
  };
}

function detectInfallibleAuditLanguage(language, filePath, code) {
  const cleanLang = String(language ?? '').trim().toLowerCase();
  if (cleanLang === 'rust' || cleanLang === 'rs') {
    return 'rust';
  }
  if (
    cleanLang === 'javascript'
    || cleanLang === 'js'
    || cleanLang === 'jsx'
    || cleanLang === 'mjs'
    || cleanLang === 'cjs'
    || cleanLang === 'typescript'
    || cleanLang === 'ts'
    || cleanLang === 'tsx'
  ) {
    return 'javascript';
  }

  const cleanPath = String(filePath ?? '').trim().toLowerCase();
  if (cleanPath.endsWith('.rs')) {
    return 'rust';
  }
  if (/\.(?:[mc]?[jt]sx?)$/.test(cleanPath)) {
    return 'javascript';
  }

  if (
    /\b(?:pub\s+)?fn\s+[A-Za-z_][A-Za-z0-9_]*\b|\bResult\s*<|\b(?:panic|todo|unimplemented)!\s*\(/.test(
      code
    )
    && !/\b(?:okEnvelope|errorEnvelope)\b/.test(code)
  ) {
    return 'rust';
  }
  return 'javascript';
}

function hasValidInfallibleComment(commentText) {
  const match = /\/\/\s*INFALLIBLE\s*:\s*([\s\S]*)$/.exec(commentText);
  if (!match) return false;
  const nonWsReason = match[1].replace(/\s+/g, '');
  return nonWsReason.length >= 3;
}

function sanitizeSourceForInfallibleAudit(rawCode, language) {
  const input = String(rawCode ?? '').replace(/\r\n?/g, '\n');
  const len = input.length;
  /** @type {Set<number>} */
  const infallibleLines = new Set();
  const chars = [];
  let line = 1;
  let i = 0;

  if (language === 'rust') {
    while (i < len) {
      const ch = input[i];

      if (ch === '\n') {
        chars.push('\n');
        line += 1;
        i += 1;
        continue;
      }

      // Line comment `// ...`
      if (ch === '/' && input[i + 1] === '/') {
        const nlIdx = input.indexOf('\n', i + 2);
        const end = nlIdx === -1 ? len : nlIdx;
        const slice = input.slice(i, end);
        if (hasValidInfallibleComment(slice)) {
          infallibleLines.add(line);
        }
        for (let k = i; k < end; k += 1) {
          chars.push(' ');
        }
        i = end;
        continue;
      }

      // Nested Rust block comment `/* ... */`
      if (ch === '/' && input[i + 1] === '*') {
        let depth = 1;
        chars.push(' ', ' ');
        i += 2;
        while (i < len && depth > 0) {
          if (input[i] === '/' && input[i + 1] === '*') {
            depth += 1;
            chars.push(' ', ' ');
            i += 2;
          } else if (input[i] === '*' && input[i + 1] === '/') {
            depth -= 1;
            chars.push(' ', ' ');
            i += 2;
          } else if (input[i] === '\n') {
            chars.push('\n');
            line += 1;
            i += 1;
          } else {
            chars.push(' ');
            i += 1;
          }
        }
        continue;
      }

      // Rust raw string literal `r"..."`, `r#"..."#`, `br"..."`, `br#"..."#`
      const prevIsIdent = i > 0 && /[A-Za-z0-9_]/.test(input[i - 1]);
      if (!prevIsIdent && (ch === 'r' || (ch === 'b' && input[i + 1] === 'r'))) {
        const rIdx = ch === 'b' ? i + 1 : i;
        let hashCount = 0;
        while (rIdx + 1 + hashCount < len && input[rIdx + 1 + hashCount] === '#') {
          hashCount += 1;
        }
        if (input[rIdx + 1 + hashCount] === '"') {
          const prefixLen = rIdx + 1 + hashCount + 1 - i;
          for (let k = 0; k < prefixLen; k += 1) {
            chars.push(' ');
          }
          i += prefixLen;
          const closingHashes = '#'.repeat(hashCount);
          while (i < len) {
            if (
              input[i] === '"'
              && (hashCount === 0 || input.slice(i + 1, i + 1 + hashCount) === closingHashes)
            ) {
              for (let k = 0; k < 1 + hashCount; k += 1) {
                chars.push(' ');
              }
              i += 1 + hashCount;
              break;
            }
            if (input[i] === '\n') {
              chars.push('\n');
              line += 1;
            } else {
              chars.push(' ');
            }
            i += 1;
          }
          continue;
        }
      }

      // Rust standard or byte string `"..."` / `b"..."`
      if (ch === '"' || (!prevIsIdent && ch === 'b' && input[i + 1] === '"')) {
        const openLen = ch === 'b' ? 2 : 1;
        for (let k = 0; k < openLen; k += 1) {
          chars.push(' ');
        }
        i += openLen;
        while (i < len) {
          if (input[i] === '\\' && i + 1 < len) {
            chars.push(' ');
            if (input[i + 1] === '\n') {
              chars.push('\n');
              line += 1;
            } else {
              chars.push(' ');
            }
            i += 2;
            continue;
          }
          if (input[i] === '"') {
            chars.push(' ');
            i += 1;
            break;
          }
          if (input[i] === '\n') {
            chars.push('\n');
            line += 1;
          } else {
            chars.push(' ');
          }
          i += 1;
        }
        continue;
      }

      // Rust char literal `'x'` / `b'x'` (distinguished from lifetime `'a` / `'static`)
      if (ch === '\'' || (!prevIsIdent && ch === 'b' && input[i + 1] === '\'')) {
        const qIdx = ch === 'b' ? i + 1 : i;
        const tail = input.slice(qIdx + 1, qIdx + 14);
        const charMatch =
          /^(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|[^\r\n])|[^'\\\r\n])'/.exec(tail);
        if (charMatch) {
          const span = qIdx - i + 1 + charMatch[0].length;
          for (let k = 0; k < span; k += 1) {
            chars.push(' ');
          }
          i += span;
          continue;
        }
      }

      chars.push(ch);
      i += 1;
    }

    // Blank out pure `#[cfg(test)]` / `#[cfg(all(..., test, ...))]` modules and functions while preserving exact newlines
    const sanitizedPreCfg = chars.join('');
    const cfgHeadRe = /#\[\s*cfg\s*\(/g;
    let attrMatch;
    while ((attrMatch = cfgHeadRe.exec(sanitizedPreCfg)) !== null) {
      const parenStart = attrMatch.index + attrMatch[0].length - 1;
      let parenDepth = 1;
      let pos = parenStart + 1;
      while (pos < len && parenDepth > 0) {
        if (sanitizedPreCfg[pos] === '(') parenDepth += 1;
        else if (sanitizedPreCfg[pos] === ')') parenDepth -= 1;
        pos += 1;
      }
      if (parenDepth !== 0) {
        break;
      }
      const cfgExpr = sanitizedPreCfg.slice(parenStart + 1, pos - 1).trim();
      let closePos = pos;
      while (closePos < len && /\s/.test(sanitizedPreCfg[closePos])) {
        closePos += 1;
      }
      if (sanitizedPreCfg[closePos] !== ']') {
        cfgHeadRe.lastIndex = pos;
        continue;
      }
      closePos += 1;
      cfgHeadRe.lastIndex = closePos;
      const isPureTestCfg =
        cfgExpr === 'test'
        || (/^all\s*\(([\s\S]*)\)$/.test(cfgExpr)
          && !/\b(?:any|not)\s*\(/.test(cfgExpr)
          && /(?:^|,)\s*test\s*(?:,|$)/.test(cfgExpr.replace(/^all\s*\(|\)$/g, '')));
      if (!isPureTestCfg) {
        continue;
      }
      let cursor = closePos;
      // Skip whitespace and stacked attributes (`#[...]`)
      while (cursor < len) {
        while (cursor < len && /\s/.test(sanitizedPreCfg[cursor])) {
          cursor += 1;
        }
        if (sanitizedPreCfg[cursor] === '#' && sanitizedPreCfg[cursor + 1] === '[') {
          let bracketDepth = 1;
          cursor += 2;
          while (cursor < len && bracketDepth > 0) {
            if (sanitizedPreCfg[cursor] === '[') bracketDepth += 1;
            else if (sanitizedPreCfg[cursor] === ']') bracketDepth -= 1;
            cursor += 1;
          }
          continue;
        }
        break;
      }

      const itemTail = sanitizedPreCfg.slice(cursor);
      const modOrFnMatch =
        /^(?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:async|unsafe|const)\s+)*(?:mod|fn)\b/.exec(itemTail);
      if (!modOrFnMatch) {
        continue;
      }

      let braceStart = cursor + modOrFnMatch[0].length;
      while (
        braceStart < len
        && sanitizedPreCfg[braceStart] !== '{'
        && sanitizedPreCfg[braceStart] !== ';'
      ) {
        braceStart += 1;
      }
      let blankEnd = braceStart;
      if (sanitizedPreCfg[braceStart] === '{') {
        let braceDepth = 1;
        let scan = braceStart + 1;
        while (scan < len && braceDepth > 0) {
          if (sanitizedPreCfg[scan] === '{') braceDepth += 1;
          else if (sanitizedPreCfg[scan] === '}') braceDepth -= 1;
          scan += 1;
        }
        blankEnd = scan;
      } else if (sanitizedPreCfg[braceStart] === ';') {
        blankEnd = braceStart + 1;
      }

      for (let pos = attrMatch.index; pos < blankEnd; pos += 1) {
        if (chars[pos] !== '\n') {
          chars[pos] = ' ';
        }
      }
      cfgHeadRe.lastIndex = blankEnd;
    }

    return { sanitizedCode: chars.join(''), infallibleLines };
  }

  // JavaScript / TypeScript mode (with template `${...}` expression support)
  let inTemplate = false;
  let braceDepth = 0;
  /** @type {number[]} */
  const templateBraceStack = [];

  while (i < len) {
    const ch = input[i];

    if (inTemplate) {
      if (ch === '\\' && i + 1 < len) {
        chars.push(' ');
        if (input[i + 1] === '\n') {
          chars.push('\n');
          line += 1;
        } else {
          chars.push(' ');
        }
        i += 2;
        continue;
      }
      if (ch === '$' && input[i + 1] === '{') {
        templateBraceStack.push(braceDepth);
        inTemplate = false;
        chars.push(' ', ' ');
        i += 2;
        continue;
      }
      if (ch === '`') {
        inTemplate = false;
        chars.push(' ');
        i += 1;
        continue;
      }
      if (ch === '\n') {
        chars.push('\n');
        line += 1;
      } else {
        chars.push(' ');
      }
      i += 1;
      continue;
    }

    if (ch === '\n') {
      chars.push('\n');
      line += 1;
      i += 1;
      continue;
    }

    // Line comment `// ...`
    if (ch === '/' && input[i + 1] === '/') {
      const nlIdx = input.indexOf('\n', i + 2);
      const end = nlIdx === -1 ? len : nlIdx;
      const slice = input.slice(i, end);
      if (hasValidInfallibleComment(slice)) {
        infallibleLines.add(line);
      }
      for (let k = i; k < end; k += 1) {
        chars.push(' ');
      }
      i = end;
      continue;
    }

    // Block comment `/* ... */`
    if (ch === '/' && input[i + 1] === '*') {
      chars.push(' ', ' ');
      i += 2;
      while (i < len) {
        if (input[i] === '*' && input[i + 1] === '/') {
          chars.push(' ', ' ');
          i += 2;
          break;
        }
        if (input[i] === '\n') {
          chars.push('\n');
          line += 1;
        } else {
          chars.push(' ');
        }
        i += 1;
      }
      continue;
    }

    // Single-line JS/TS regex literal `/.../` (prevents `/`...`/` containing `` ` `` from desyncing template state)
    if (ch === '/' && input[i + 1] !== '/' && input[i + 1] !== '*') {
      let prevIdx = chars.length - 1;
      while (prevIdx >= 0 && /\s/.test(chars[prevIdx])) prevIdx -= 1;
      const prevCh = prevIdx >= 0 ? chars[prevIdx] : '';
      let prevWord = '';
      if (/[A-Za-z0-9_$]/.test(prevCh)) {
        let wStart = prevIdx;
        while (wStart > 0 && /[A-Za-z0-9_$]/.test(chars[wStart - 1])) wStart -= 1;
        prevWord = chars.slice(wStart, prevIdx + 1).join('');
      }
      const regexAfterKeywords = new Set([
        'return', 'throw', 'case', 'typeof', 'void', 'delete', 'in', 'instanceof', 'yield', 'await', 'of'
      ]);
      const canStartRegex =
        prevCh === ''
        || '([{:;,=!?&|+-*%^~<>'.includes(prevCh)
        || regexAfterKeywords.has(prevWord);
      if (canStartRegex) {
        let rEnd = i + 1;
        let inCharClass = false;
        let validRegex = false;
        while (rEnd < len && input[rEnd] !== '\n' && input[rEnd] !== '\r') {
          const rCh = input[rEnd];
          if (rCh === '\\') {
            if (rEnd + 1 >= len || input[rEnd + 1] === '\n' || input[rEnd + 1] === '\r') break;
            rEnd += 2;
            continue;
          }
          if (rCh === '[') inCharClass = true;
          else if (rCh === ']') inCharClass = false;
          else if (rCh === '/' && !inCharClass) {
            validRegex = true;
            rEnd += 1;
            while (rEnd < len && /[dgimsuvy]/.test(input[rEnd])) rEnd += 1;
            break;
          }
          rEnd += 1;
        }
        if (validRegex) {
          for (let k = i; k < rEnd; k += 1) chars.push(' ');
          i = rEnd;
          continue;
        }
      }
    }

    // Single or double quoted string `'...'` / `"..."`
    if (ch === '\'' || ch === '"') {
      const quoteChar = ch;
      chars.push(' ');
      i += 1;
      while (i < len) {
        if (input[i] === '\\' && i + 1 < len) {
          chars.push(' ');
          if (input[i + 1] === '\n') {
            chars.push('\n');
            line += 1;
          } else {
            chars.push(' ');
          }
          i += 2;
          continue;
        }
        if (input[i] === quoteChar) {
          chars.push(' ');
          i += 1;
          break;
        }
        if (input[i] === '\n') {
          chars.push('\n');
          line += 1;
          i += 1;
          break;
        }
        chars.push(' ');
        i += 1;
      }
      continue;
    }

    if (ch === '`') {
      inTemplate = true;
      chars.push(' ');
      i += 1;
      continue;
    }

    if (ch === '{') {
      braceDepth += 1;
      chars.push('{');
      i += 1;
      continue;
    }

    if (ch === '}') {
      if (
        templateBraceStack.length > 0
        && braceDepth === templateBraceStack[templateBraceStack.length - 1]
      ) {
        templateBraceStack.pop();
        inTemplate = true;
        chars.push(' ');
        i += 1;
        continue;
      }
      braceDepth = Math.max(0, braceDepth - 1);
      chars.push('}');
      i += 1;
      continue;
    }

    chars.push(ch);
    i += 1;
  }

  return { sanitizedCode: chars.join(''), infallibleLines };
}

/**
 * `// INFALLIBLE: <reason>` Panic & Assertion Surface Auditor (`INV-GH-15`).
 * Scans fallible Rust (`Result<...>`) and JS/TS (`okEnvelope` / `errorEnvelope`) modules
 * while ignoring string literals, comments, and Rust `#[cfg(test)]` modules.
 *
 * @param {object} [options={}]
 * @returns {{
 *   passed: boolean,
 *   language: string,
 *   fallibleContractDetected: boolean,
 *   findings: Array<{ line: number, column: number, kind: string, snippet: string, filePath: string, fix: string }>,
 *   reason: string | null,
 *   correctivePrompt: string | null
 * }}
 */
export function auditInfallibleAssertions(options = {}) {
  const safeOpts = options && typeof options === 'object' ? options : {};
  const rawCode = String(safeOpts.code ?? '');
  const cleanFilePath = String(safeOpts.filePath ?? safeOpts.file_path ?? '');
  const requireFallibleContract =
    safeOpts.requireFallibleContract !== undefined
      ? safeOpts.requireFallibleContract !== false
      : safeOpts.require_fallible_contract !== false;

  const language = detectInfallibleAuditLanguage(safeOpts.language, cleanFilePath, rawCode);
  const { sanitizedCode, infallibleLines } = sanitizeSourceForInfallibleAudit(rawCode, language);

  const fallibleContractDetected =
    language === 'rust'
      ? /\bResult\s*</.test(sanitizedCode)
      : /\b(?:okEnvelope|errorEnvelope|okMcpResult|errorMcpResult)\b/.test(sanitizedCode);

  if (requireFallibleContract && !fallibleContractDetected) {
    return {
      passed: true,
      language,
      fallibleContractDetected: false,
      findings: [],
      reason: null,
      correctivePrompt: null
    };
  }

  const rawLines = rawCode.replace(/\r\n?/g, '\n').split('\n');
  const sanitizedLines = sanitizedCode.split('\n');

  const rules =
    language === 'rust'
      ? [
          {
            kind: 'unimplemented!',
            regex: /\bunimplemented!\s*\(/g,
            allowInfallibleAnnotation: false,
            fix: 'Replace `unimplemented!(...)` with complete fallible logic returning `Result`.'
          },
          {
            kind: 'todo!',
            regex: /\btodo!\s*\(/g,
            allowInfallibleAnnotation: false,
            fix: 'Replace `todo!(...)` with complete fallible logic returning `Result`.'
          },
          {
            kind: 'unwrap',
            regex: /\.\s*unwrap\s*\(\s*\)/g,
            allowInfallibleAnnotation: true,
            fix: 'Propagate errors via `?` / `.map_err(...)` or justify with `// INFALLIBLE: <reason>`.'
          },
          {
            kind: 'expect',
            regex: /\.\s*expect\s*\(/g,
            allowInfallibleAnnotation: true,
            fix: 'Propagate errors via `?` / `.ok_or_else(...)` or justify with `// INFALLIBLE: <reason>`.'
          },
          {
            kind: 'panic!',
            regex: /\bpanic!\s*\(/g,
            allowInfallibleAnnotation: true,
            fix: 'Return `Err(...)` instead of `panic!(...)`, or justify with `// INFALLIBLE: <reason>`.'
          }
        ]
      : [
          {
            kind: 'process.exit',
            regex: /\bprocess\s*\.\s*exit\s*\(/g,
            allowInfallibleAnnotation: true,
            fix: 'Return `errorEnvelope(...)` instead of `process.exit(...)`, or justify with `// INFALLIBLE: <reason>`.'
          }
        ];

  /** @type {Array<{ line: number, column: number, kind: string, snippet: string, filePath: string, fix: string }>} */
  const findings = [];

  for (let idx = 0; idx < sanitizedLines.length; idx += 1) {
    const lineNum = idx + 1;
    const cleanLine = sanitizedLines[idx];
    if (!cleanLine.trim()) continue;

    const annotatedInfallible =
      infallibleLines.has(lineNum)
      || (idx > 0 && sanitizedLines[idx - 1].trim() === '' && infallibleLines.has(lineNum - 1));

    for (const rule of rules) {
      if (rule.allowInfallibleAnnotation && annotatedInfallible) {
        continue;
      }
      rule.regex.lastIndex = 0;
      let match;
      while ((match = rule.regex.exec(cleanLine)) !== null) {
        findings.push({
          line: lineNum,
          column: match.index + 1,
          kind: rule.kind,
          snippet: String(rawLines[idx] ?? '').trim().slice(0, 160),
          filePath: cleanFilePath,
          fix: rule.fix
        });
      }
    }
  }

  findings.sort((a, b) => (a.line !== b.line ? a.line - b.line : a.column - b.column));

  const passed = findings.length === 0;
  const reason = passed ? null : 'UNEXPLAINED_INFALLIBLE_ASSERTION';
  const correctivePrompt = passed
    ? null
    : `Unexplained panic/assertion surface detected (${findings.length} finding(s): ${findings.slice(0, 5).map((f) => `${f.filePath ? `${f.filePath}:` : 'L'}${f.line} ${f.kind}`).join(', ')}). Propagate structured fallible errors (\`Result\` / \`errorEnvelope\`), remove \`todo!\`/\`unimplemented!\` stubs, or document proven invariants with \`// INFALLIBLE: <reason>\` on the same or preceding line.`;

  return {
    passed,
    language,
    fallibleContractDetected,
    findings,
    reason,
    correctivePrompt
  };
}

export const TOOL_OUTPUT_DEFECT_CODES = Object.freeze({
  OUT_OF_SCOPE_QUERY: 'OUT_OF_SCOPE_QUERY',
  MALFORMED_JSON_OUTPUT: 'MALFORMED_JSON_OUTPUT',
  MISSING_REQUIRED_OBJECT: 'MISSING_REQUIRED_OBJECT',
  MISSING_REQUIRED_FIELD: 'MISSING_REQUIRED_FIELD',
  MISSING_NUMERIC_FIELD: 'MISSING_NUMERIC_FIELD',
  NON_FINITE_NUMBER: 'NON_FINITE_NUMBER',
  NON_INTEGER_NUMBER: 'NON_INTEGER_NUMBER',
  NUMERIC_OUT_OF_RANGE: 'NUMERIC_OUT_OF_RANGE',
  UNIT_MISMATCH: 'UNIT_MISMATCH',
  INVALID_CONTRACT_REGEX: 'INVALID_CONTRACT_REGEX',
  MISSING_EVIDENCE_CITATION: 'MISSING_EVIDENCE_CITATION',
  FORMULA_CONSISTENCY_MISMATCH: 'FORMULA_CONSISTENCY_MISMATCH'
});

const FORBIDDEN_DOT_PATH_SEGMENTS = new Set(['__proto__', 'prototype', 'constructor']);

function hasForbiddenDotSegment(rawPath) {
  const clean = String(rawPath ?? '').trim();
  if (!clean) return true;
  const parts = clean.split('.');
  return parts.some((seg) => !seg || FORBIDDEN_DOT_PATH_SEGMENTS.has(seg));
}

function resolveSafeDotPath(rootObj, rawPath) {
  if (!rootObj || typeof rootObj !== 'object') {
    return { found: false, value: undefined };
  }
  const cleanPath = String(rawPath ?? '').trim();
  if (!cleanPath || hasForbiddenDotSegment(cleanPath)) {
    return { found: false, value: undefined };
  }
  const segments = cleanPath.split('.');
  let curr = rootObj;
  for (const seg of segments) {
    if (curr === null || curr === undefined || typeof curr !== 'object') {
      return { found: false, value: undefined };
    }
    if (Array.isArray(curr)) {
      if (!/^\d+$/.test(seg)) {
        return { found: false, value: undefined };
      }
      const idx = Number.parseInt(seg, 10);
      if (idx < 0 || idx >= curr.length) {
        return { found: false, value: undefined };
      }
      curr = curr[idx];
    } else if (Object.prototype.hasOwnProperty.call(curr, seg)) {
      curr = curr[seg];
    } else {
      return { found: false, value: undefined };
    }
  }
  return { found: true, value: curr };
}

function extractStrictContractNumber(val, coerceNumericStrings = false) {
  const candidate =
    val !== null
    && typeof val === 'object'
    && !Array.isArray(val)
    && Object.prototype.hasOwnProperty.call(val, 'value')
      ? val.value
      : val;
  if (typeof candidate === 'number') {
    return Number.isFinite(candidate) ? { ok: true, num: candidate } : { ok: false, num: NaN };
  }
  if (coerceNumericStrings && typeof candidate === 'string') {
    const trimmed = candidate.trim();
    if (trimmed.length > 0 && /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(trimmed)) {
      const parsed = Number(trimmed);
      if (Number.isFinite(parsed)) {
        return { ok: true, num: parsed };
      }
    }
  }
  return { ok: false, num: NaN };
}

function valueMatchesAllowedUnits(rawVal, allowedUnits, caseInsensitive = false) {
  const normUnit = (u) => (caseInsensitive ? u.toLowerCase() : u);
  let candidateStr = '';
  if (typeof rawVal === 'string') {
    candidateStr = rawVal.trim();
  } else if (rawVal && typeof rawVal === 'object' && !Array.isArray(rawVal) && typeof rawVal.unit === 'string') {
    candidateStr = rawVal.unit.trim();
  } else {
    return false;
  }
  if (!candidateStr) return false;
  const cmpStr = normUnit(candidateStr);

  for (const rawAllowed of allowedUnits) {
    const cleanAllowed = String(rawAllowed ?? '').trim();
    if (!cleanAllowed) continue;
    const cmpAllowed = normUnit(cleanAllowed);
    if (cmpStr === cmpAllowed) {
      return true;
    }
    if (cmpStr.endsWith(cmpAllowed)) {
      const prefix = cmpStr.slice(0, cmpStr.length - cmpAllowed.length).trim();
      if (prefix.length > 0 && /^[+-]?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?$/i.test(prefix)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Asymmetric deterministic post-tool output validator (`arXiv:2611.37877` EchoMERIT pattern).
 * Audits structured or JSON-serialized tool outputs against required fields, finite numeric ranges,
 * unit consistency, citation/provenance presence, conservation/sum formulas, and out-of-scope flags
 * in `< 0.1ms` with `0` LLM calls.
 *
 * @param {unknown} payload
 * @param {object} [contract={}]
 * @returns {{
 *   valid: boolean,
 *   status: 'VALID' | 'OUTPUT_CONTRACT_DEFECT' | 'OUT_OF_SCOPE_REFUSED',
 *   defects: Array<{ code: string, field: string | null, message: string }>,
 *   correctivePrompt: string | null,
 *   refusalMessage: string | null
 * }}
 */
export function validateToolOutputContract(payload, contract = {}) {
  const safeContract =
    contract && typeof contract === 'object' && !Array.isArray(contract) ? contract : {};
  const parseJson = safeContract.parseJson !== false;
  const allowEmptyStrings = safeContract.allowEmptyStrings === true;
  const coerceNumericStrings = safeContract.coerceNumericStrings === true;
  const caseInsensitiveUnits = safeContract.caseInsensitiveUnits === true;

  /** @type {Array<{ code: string, field: string | null, message: string }>} */
  const defects = [];

  let parsed = payload;
  let jsonParseFailed = false;
  if (typeof payload === 'string' && parseJson) {
    const trimmed = payload.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        jsonParseFailed = true;
      }
    } else if (safeContract.requireJsonObject === true) {
      jsonParseFailed = true;
    }
  }

  const isPlainJsonObject = (val) => {
    if (val === null || typeof val !== 'object' || Array.isArray(val)) {
      return false;
    }
    const proto = Object.getPrototypeOf(val);
    return proto === Object.prototype || proto === null;
  };
  const targetObj = isPlainJsonObject(parsed) ? parsed : null;

  // 0. Explicit or field-signaled Out-of-Scope refusal gate
  const outOfScopeField =
    typeof safeContract.outOfScopeField === 'string' ? safeContract.outOfScopeField.trim() : '';
  const fieldFlaggedOutOfScope = Boolean(
    outOfScopeField && targetObj && resolveSafeDotPath(targetObj, outOfScopeField).value === true
  );
  if (safeContract.outOfScope === true || fieldFlaggedOutOfScope) {
    const refusalMessage =
      typeof safeContract.refusalMessage === 'string' && safeContract.refusalMessage.trim()
        ? safeContract.refusalMessage.trim()
        : 'Refused: requested calculation or query is outside deterministic tool scope or lacks supported evidence.';
    return {
      valid: false,
      status: 'OUT_OF_SCOPE_REFUSED',
      defects: [
        {
          code: 'OUT_OF_SCOPE_QUERY',
          field: outOfScopeField || null,
          message: refusalMessage
        }
      ],
      correctivePrompt: null,
      refusalMessage
    };
  }

  if (jsonParseFailed) {
    defects.push({
      code: 'MALFORMED_JSON_OUTPUT',
      field: null,
      message: 'Tool output failed JSON parsing while a structured contract was expected.'
    });
  } else if (safeContract.requireJsonObject === true && !targetObj) {
    defects.push({
      code: 'MISSING_REQUIRED_OBJECT',
      field: null,
      message: 'Tool output must be a plain JSON object.'
    });
  }

  // 1. Required fields (`0` and `false` are valid; `null`, `undefined`, `NaN`, and `""` fail)
  const requiredFields = Array.isArray(safeContract.requiredFields)
    ? safeContract.requiredFields
    : [];
  if (requiredFields.length > 0 && !targetObj) {
    if (!jsonParseFailed && safeContract.requireJsonObject !== true) {
      defects.push({
        code: 'MISSING_REQUIRED_OBJECT',
        field: null,
        message: `Tool output must be a structured object containing required fields: ${requiredFields.join(', ')}.`
      });
    }
  } else if (targetObj) {
    for (const rawField of requiredFields) {
      const field = String(rawField ?? '').trim();
      if (!field) continue;
      const { found, value } = resolveSafeDotPath(targetObj, field);
      if (
        !found
        || value === undefined
        || value === null
        || (typeof value === 'string' && !allowEmptyStrings && value.trim() === '')
      ) {
        defects.push({
          code: 'MISSING_REQUIRED_FIELD',
          field,
          message: `Required output field "${field}" is missing, null, or empty.`
        });
      } else if (typeof value === 'number' && !Number.isFinite(value)) {
        defects.push({
          code: 'NON_FINITE_NUMBER',
          field,
          message: `Output field "${field}" contains non-finite numeric value (${String(value)}).`
        });
      }
    }
  }

  // 2. Finite numeric & physiological/domain range checks
  const numericRanges =
    safeContract.numericRanges
    && typeof safeContract.numericRanges === 'object'
    && !Array.isArray(safeContract.numericRanges)
      ? safeContract.numericRanges
      : null;
  if (numericRanges) {
    for (const [rawField, spec] of Object.entries(numericRanges)) {
      if (hasForbiddenDotSegment(rawField) || !spec || typeof spec !== 'object') continue;
      const resolved = targetObj ? resolveSafeDotPath(targetObj, rawField) : { found: false, value: undefined };
      if (!resolved.found || resolved.value === undefined || resolved.value === null) {
        if (spec.optional === true) continue;
        if (!defects.some((d) => d.field === rawField && d.code === 'MISSING_REQUIRED_FIELD')) {
          defects.push({
            code: 'MISSING_NUMERIC_FIELD',
            field: rawField,
            message: `Numeric output field "${rawField}" is missing or null.`
          });
        }
        continue;
      }
      const numCheck = extractStrictContractNumber(resolved.value, coerceNumericStrings);
      if (!numCheck.ok) {
        if (!defects.some((d) => d.field === rawField && d.code === 'NON_FINITE_NUMBER')) {
          defects.push({
            code: 'NON_FINITE_NUMBER',
            field: rawField,
            message: `Output field "${rawField}" must be a finite number (received ${safeSerializeLiteralArgs(resolved.value, 256)}).`
          });
        }
        continue;
      }
      const { num } = numCheck;
      if (spec.integer === true && !Number.isInteger(num)) {
        defects.push({
          code: 'NON_INTEGER_NUMBER',
          field: rawField,
          message: `Output field "${rawField}" must be an integer (received ${num}).`
        });
      }
      if (typeof spec.min === 'number' && Number.isFinite(spec.min) && num < spec.min) {
        defects.push({
          code: 'NUMERIC_OUT_OF_RANGE',
          field: rawField,
          message: `Output field "${rawField}" (${num}) is below minimum bound ${spec.min}.`
        });
      }
      if (typeof spec.max === 'number' && Number.isFinite(spec.max) && num > spec.max) {
        defects.push({
          code: 'NUMERIC_OUT_OF_RANGE',
          field: rawField,
          message: `Output field "${rawField}" (${num}) exceeds maximum bound ${spec.max}.`
        });
      }
    }
  }

  // 3. Unit consistency checks
  const expectedUnits =
    safeContract.expectedUnits
    && typeof safeContract.expectedUnits === 'object'
    && !Array.isArray(safeContract.expectedUnits)
      ? safeContract.expectedUnits
      : null;
  if (expectedUnits) {
    for (const [rawField, rawAllowed] of Object.entries(expectedUnits)) {
      if (hasForbiddenDotSegment(rawField)) continue;
      const allowedList = Array.isArray(rawAllowed) ? rawAllowed : [rawAllowed];
      const cleanAllowed = allowedList
        .map((u) => String(u ?? '').trim())
        .filter(Boolean);
      if (cleanAllowed.length === 0) continue;

      const resolved = targetObj ? resolveSafeDotPath(targetObj, rawField) : { found: false, value: undefined };
      if (!resolved.found || !valueMatchesAllowedUnits(resolved.value, cleanAllowed, caseInsensitiveUnits)) {
        defects.push({
          code: 'UNIT_MISMATCH',
          field: rawField,
          message: `Output field "${rawField}" failed unit verification (expected ${cleanAllowed.join(' | ')}; received ${safeSerializeLiteralArgs(resolved.value ?? null, 256)}).`
        });
      }
    }
  }

  // 4. Evidence citation / provenance presence checks
  const citeSpec = safeContract.requireCitations;
  if (citeSpec) {
    const specObj = typeof citeSpec === 'object' && !Array.isArray(citeSpec) ? citeSpec : {};
    const minCount = Math.max(1, Math.trunc(Number(specObj.minCount ?? 1) || 1));
    if (typeof specObj.pattern === 'string' && specObj.pattern.trim()) {
      const compiled = compileSafeRuleRegex(specObj.pattern, 'i');
      if (!compiled.ok || !compiled.regex) {
        defects.push({
          code: 'INVALID_CONTRACT_REGEX',
          field: 'requireCitations.pattern',
          message: `Invalid citation regex pattern: ${compiled.error || 'rejected'}.`
        });
      } else {
        let textSurface = '';
        if (typeof parsed === 'string') {
          textSurface = parsed;
        } else {
          const seen = new WeakSet();
          try {
            const serialized = JSON.stringify(parsed ?? '', (_k, v) => {
              if (typeof v === 'bigint') return v.toString();
              if (v && typeof v === 'object') {
                if (seen.has(v)) return '[Circular]';
                seen.add(v);
              }
              return v;
            });
            textSurface = typeof serialized === 'string' ? serialized : String(parsed ?? '');
          } catch {
            textSurface = typeof payload === 'string' ? payload : String(parsed ?? '');
          }
        }
        const globalRegex = new RegExp(
          compiled.regex.source,
          `${compiled.regex.flags.replace(/g/g, '')}g`
        );
        let matchCount = 0;
        for (const m of textSurface.matchAll(globalRegex)) {
          if (m[0] && m[0].length > 0) {
            matchCount += 1;
            if (matchCount >= minCount) break;
          }
        }
        if (matchCount < minCount) {
          defects.push({
            code: 'MISSING_EVIDENCE_CITATION',
            field: null,
            message: `Tool output lacks required evidence citation matching /${specObj.pattern}/ (found ${matchCount}, minCount=${minCount}).`
          });
        }
      }
    } else {
      const candidateFields =
        typeof specObj.field === 'string' && specObj.field.trim()
          ? [specObj.field.trim()]
          : ['citations', 'provenance', 'sources', 'evidence_ids'];
      let citationSatisfied = false;
      if (targetObj) {
        for (const cf of candidateFields) {
          const { found, value } = resolveSafeDotPath(targetObj, cf);
          if (!found || value === null || value === undefined) continue;
          if (Array.isArray(value)) {
            const validItems = value.filter(
              (entry) =>
                (typeof entry === 'string' && entry.trim().length > 0)
                || (entry !== null
                  && typeof entry === 'object'
                  && !Array.isArray(entry)
                  && Object.keys(entry).length > 0)
            );
            if (validItems.length >= minCount) {
              citationSatisfied = true;
              break;
            }
          } else if (minCount === 1) {
            if (typeof value === 'string' && value.trim().length > 0) {
              citationSatisfied = true;
              break;
            }
            if (
              typeof value === 'object'
              && !Array.isArray(value)
              && Object.keys(value).length > 0
            ) {
              citationSatisfied = true;
              break;
            }
          }
        }
      }
      if (!citationSatisfied) {
        defects.push({
          code: 'MISSING_EVIDENCE_CITATION',
          field: candidateFields[0],
          message: `Tool output is missing required non-empty evidence citations (${candidateFields.join(' | ')}, minCount=${minCount}).`
        });
      }
    }
  }

  // 5. Formula / sum conservation consistency checks
  const sumRules = Array.isArray(safeContract.sumConsistency) ? safeContract.sumConsistency : [];
  if (sumRules.length > 0) {
    const alreadyFlaggedField = (f) =>
      defects.some(
        (d) =>
          d.field === f
          && (d.code === 'MISSING_REQUIRED_FIELD'
            || d.code === 'MISSING_NUMERIC_FIELD'
            || d.code === 'NON_FINITE_NUMBER')
      );
    for (const rule of sumRules) {
      if (
        !rule
        || typeof rule !== 'object'
        || !Array.isArray(rule.parts)
        || rule.parts.length === 0
        || typeof rule.total !== 'string'
        || hasForbiddenDotSegment(rule.total)
        || rule.parts.some((p) => hasForbiddenDotSegment(p))
      ) {
        continue;
      }
      if (!targetObj) {
        if (rule.optional !== true && !jsonParseFailed && !defects.some((d) => d.code === 'MISSING_REQUIRED_OBJECT')) {
          defects.push({
            code: 'FORMULA_CONSISTENCY_MISMATCH',
            field: rule.total,
            message: `Sum consistency check for "${rule.total}" requires a structured JSON object.`
          });
        }
        continue;
      }
      const tol =
        typeof rule.tolerance === 'number' && Number.isFinite(rule.tolerance) && rule.tolerance >= 0
          ? rule.tolerance
          : 1e-4;
      const totalRes = resolveSafeDotPath(targetObj, rule.total);
      const partResolvedList = rule.parts.map((p) => {
        const name = String(p ?? '').trim();
        return { name, res: resolveSafeDotPath(targetObj, name) };
      });
      const totalAbsent = !totalRes.found || totalRes.value === undefined || totalRes.value === null;
      const allPartsAbsent = partResolvedList.every(
        ({ res }) => !res.found || res.value === undefined || res.value === null
      );
      if (rule.optional === true && totalAbsent && allPartsAbsent) {
        continue;
      }
      const totalNum = extractStrictContractNumber(totalRes.value, coerceNumericStrings);
      if (!totalRes.found || !totalNum.ok) {
        if (!alreadyFlaggedField(rule.total)) {
          defects.push({
            code: 'FORMULA_CONSISTENCY_MISMATCH',
            field: rule.total,
            message: `Sum consistency failed for "${rule.total}": total field is missing or non-finite (${safeSerializeLiteralArgs(totalRes.value ?? null, 256)}).`
          });
        }
        continue;
      }

      let sumParts = 0;
      let sumComp = 0;
      let missingOrInvalidPart = null;
      let overflowedSum = false;
      for (const { name, res } of partResolvedList) {
        const partNum = extractStrictContractNumber(res.value, coerceNumericStrings);
        if (!res.found || !partNum.ok) {
          missingOrInvalidPart = { name, value: res.value };
          break;
        }
        const t = sumParts + partNum.num;
        if (Math.abs(sumParts) >= Math.abs(partNum.num)) {
          sumComp += (sumParts - t) + partNum.num;
        } else {
          sumComp += (partNum.num - t) + sumParts;
        }
        sumParts = t;
        if (!Number.isFinite(sumParts) || !Number.isFinite(sumComp)) {
          overflowedSum = true;
          break;
        }
      }
      if (missingOrInvalidPart) {
        if (!alreadyFlaggedField(missingOrInvalidPart.name)) {
          defects.push({
            code: 'FORMULA_CONSISTENCY_MISMATCH',
            field: missingOrInvalidPart.name,
            message: `Sum consistency failed for "${rule.total}": part field "${missingOrInvalidPart.name}" is missing or non-finite (${safeSerializeLiteralArgs(missingOrInvalidPart.value ?? null, 256)}).`
          });
        }
        continue;
      }
      const compensatedSum = sumParts + sumComp;
      const absDiff = Math.abs(compensatedSum - totalNum.num);
      if (
        overflowedSum
        || !Number.isFinite(sumParts)
        || !Number.isFinite(sumComp)
        || !Number.isFinite(compensatedSum)
        || !Number.isFinite(absDiff)
      ) {
        defects.push({
          code: 'FORMULA_CONSISTENCY_MISMATCH',
          field: rule.total,
          message: `Sum consistency failed for "${rule.total}": non-finite accumulated sum or difference (${rule.parts.join(' + ')} -> ${compensatedSum}, diff=${absDiff}).`
        });
        continue;
      }
      if (absDiff > tol) {
        defects.push({
          code: 'FORMULA_CONSISTENCY_MISMATCH',
          field: rule.total,
          message: `Sum consistency failed for "${rule.total}": sum(${rule.parts.join(' + ')}) = ${compensatedSum} != ${totalNum.num} (diff=${absDiff}, tol ±${tol}).`
        });
      }
    }
  }

  if (defects.length === 0) {
    return {
      valid: true,
      status: 'VALID',
      defects: [],
      correctivePrompt: null,
      refusalMessage: null
    };
  }

  const summaryMsg = defects
    .slice(0, 3)
    .map((d) => `[${d.code}] ${d.message}`)
    .join(' ');
  return {
    valid: false,
    status: 'OUTPUT_CONTRACT_DEFECT',
    defects,
    correctivePrompt: `Deterministic post-tool output audit rejected the returned payload (${defects.length} defect(s): ${summaryMsg}). Do not rely on or repeat the unverified payload; repair your tool parameters/calculation or explicitly abstain if grounded inputs are unavailable.`,
    refusalMessage:
      typeof safeContract.refusalMessage === 'string' && safeContract.refusalMessage.trim()
        ? safeContract.refusalMessage.trim()
        : 'Cannot provide a verified answer because tool outputs failed deterministic schema/unit/citation checks.'
  };
}

/**
 * Transactional pre-commit & SQL-state defect codes (`arXiv:2612.01881` — EnterpriseSim).
 */
export const WRITE_COMMIT_DEFECT_CODES = Object.freeze({
  FROZEN_ENTITY_MUTATION: 'FROZEN_ENTITY_MUTATION',
  DUPLICATE_SEMANTIC_WRITE: 'DUPLICATE_SEMANTIC_WRITE',
  STALE_VERSION_OVERWRITE: 'STALE_VERSION_OVERWRITE',
  SINGLE_ACTOR_BUDGET_EXCEEDED: 'SINGLE_ACTOR_BUDGET_EXCEEDED',
  INVALID_WRITE_AMOUNT: 'INVALID_WRITE_AMOUNT',
  MISSING_STATE_BACKEND: 'MISSING_STATE_BACKEND',
  UNSAFE_GATE_SQL_REJECTED: 'UNSAFE_GATE_SQL_REJECTED',
  SQL_STATE_INVARIANT_VIOLATION: 'SQL_STATE_INVARIANT_VIOLATION'
});

const FORBIDDEN_READONLY_SQL_TOKENS = new Set([
  'INSERT',
  'UPDATE',
  'DELETE',
  'DROP',
  'ALTER',
  'CREATE',
  'REPLACE',
  'TRUNCATE',
  'ATTACH',
  'DETACH',
  'VACUUM',
  'REINDEX',
  'PRAGMA',
  'LOAD_EXTENSION',
  'FTS3_TOKENIZER'
]);

function sanitizeReadOnlySelectSql(rawSql) {
  if (typeof rawSql !== 'string') {
    return { ok: false, error: 'SQL query must be a non-empty string.' };
  }
  if (rawSql.length > 16384) {
    return { ok: false, error: 'SQL query exceeds 16KB safety bound.' };
  }

  // Single-pass O(N) SQLite lexer: handles -- line comments, /* */ block comments,
  // '...' (''), "..." (""), `...` (``), and [...] without regex backtracking or quote-in-comment desync.
  const len = rawSql.length;
  let i = 0;
  let firstCodeIdx = -1;
  let lastNonWsIdx = -1;
  let sawSemicolon = false;
  let sawTokenAfterSemicolon = false;
  const wordTokens = [];

  while (i < len) {
    const ch = rawSql[i];
    const next = i + 1 < len ? rawSql[i + 1] : '';

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f') {
      i += 1;
      continue;
    }

    // Line comment `-- ...`
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < len && rawSql[i] !== '\n' && rawSql[i] !== '\r') {
        i += 1;
      }
      continue;
    }

    // Block comment `/* ... */`
    if (ch === '/' && next === '*') {
      i += 2;
      let closed = false;
      while (i + 1 < len) {
        if (rawSql[i] === '*' && rawSql[i + 1] === '/') {
          i += 2;
          closed = true;
          break;
        }
        i += 1;
      }
      if (!closed) {
        return { ok: false, error: 'Unclosed SQL block comment in gate query.' };
      }
      continue;
    }

    if (firstCodeIdx === -1) firstCodeIdx = i;
    if (sawSemicolon && ch !== ';') {
      sawTokenAfterSemicolon = true;
    }

    if (ch === ';') {
      sawSemicolon = true;
      i += 1;
      continue;
    }

    // Single-quoted, double-quoted, or backtick-quoted SQL literal/identifier
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      const start = i + 1;
      i += 1;
      let closed = false;
      let identText = '';
      while (i < len) {
        if (rawSql[i] === quote) {
          if (i + 1 < len && rawSql[i + 1] === quote) {
            if (quote !== "'") identText += quote;
            i += 2;
            continue;
          }
          lastNonWsIdx = i;
          i += 1;
          closed = true;
          break;
        }
        if (quote !== "'") identText += rawSql[i];
        i += 1;
      }
      if (!closed) {
        return { ok: false, error: `Unclosed ${quote} literal/identifier in gate query.` };
      }
      if (quote !== "'") {
        const upperIdent = identText.trim().toUpperCase();
        if (FORBIDDEN_READONLY_SQL_TOKENS.has(upperIdent)) {
          return {
            ok: false,
            error: `Quoted mutating or administrative SQL keyword "${upperIdent}" is forbidden in read-only gates.`
          };
        }
      }
      void start;
      continue;
    }

    // SQLite bracketed identifier `[...]`
    if (ch === '[') {
      i += 1;
      let closed = false;
      let identText = '';
      while (i < len) {
        if (rawSql[i] === ']') {
          lastNonWsIdx = i;
          i += 1;
          closed = true;
          break;
        }
        identText += rawSql[i];
        i += 1;
      }
      if (!closed) {
        return { ok: false, error: 'Unclosed [...] identifier in gate query.' };
      }
      const upperIdent = identText.trim().toUpperCase();
      if (FORBIDDEN_READONLY_SQL_TOKENS.has(upperIdent)) {
        return {
          ok: false,
          error: `Bracketed mutating or administrative SQL keyword "${upperIdent}" is forbidden in read-only gates.`
        };
      }
      continue;
    }

    // Bare identifier / keyword `[A-Za-z_][A-Za-z0-9_$]*`
    const code = ch.charCodeAt(0);
    const isIdentStart =
      (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || ch === '_';
    if (isIdentStart) {
      const start = i;
      i += 1;
      while (i < len) {
        const c = rawSql.charCodeAt(i);
        if (
          (c >= 65 && c <= 90)
          || (c >= 97 && c <= 122)
          || (c >= 48 && c <= 57)
          || rawSql[i] === '_'
          || rawSql[i] === '$'
        ) {
          i += 1;
        } else {
          break;
        }
      }
      lastNonWsIdx = i - 1;
      wordTokens.push(rawSql.slice(start, i).toUpperCase());
      continue;
    }

    lastNonWsIdx = i;
    i += 1;
  }

  if (firstCodeIdx === -1 || lastNonWsIdx === -1 || wordTokens.length === 0) {
    return { ok: false, error: 'SQL query is empty.' };
  }
  if (sawTokenAfterSemicolon) {
    return { ok: false, error: 'Multi-statement SQL queries are forbidden in read-only gates.' };
  }
  const leadToken = wordTokens[0];
  if (leadToken !== 'SELECT' && leadToken !== 'WITH') {
    return { ok: false, error: 'Gate SQL query must begin with SELECT or WITH.' };
  }
  for (const tok of wordTokens) {
    if (FORBIDDEN_READONLY_SQL_TOKENS.has(tok)) {
      return {
        ok: false,
        error: `Mutating or administrative SQL keyword "${tok}" is forbidden in read-only gates.`
      };
    }
  }

  const cleanSql = rawSql.slice(firstCodeIdx, lastNonWsIdx + 1).trim();
  return { ok: true, sql: cleanSql };
}

function runReadOnlyStateQuery(stateDb, rawSql, bindParams = [], options = {}) {
  const readBigInts = options?.readBigInts === true;
  const check = sanitizeReadOnlySelectSql(rawSql);
  if (!check.ok) {
    return { ok: false, error: check.error, rows: [] };
  }
  if (!stateDb || typeof stateDb !== 'object') {
    return { ok: false, error: 'No stateDb handle provided for SQL gate check.', rows: [] };
  }
  const safeParams = Array.isArray(bindParams) ? bindParams : [];

  const isToolkitHandle = typeof stateDb.query === 'function' && typeof stateDb.exec === 'function';
  const isRawDatabaseSync = !isToolkitHandle && typeof stateDb.prepare === 'function' && typeof stateDb.exec === 'function';
  if (!isToolkitHandle && !isRawDatabaseSync) {
    return { ok: false, error: 'Unsupported stateDb handle (expected SqliteDbHandle or DatabaseSync).', rows: [] };
  }

  let prevQueryOnly = 0;
  try {
    const pragmaRow = isToolkitHandle
      ? stateDb.queryOne('PRAGMA query_only')
      : stateDb.prepare('PRAGMA query_only').get();
    if (pragmaRow && typeof pragmaRow === 'object') {
      const firstVal = Object.values(pragmaRow)[0];
      prevQueryOnly = Number(firstVal) === 1 ? 1 : 0;
    }
    stateDb.exec('PRAGMA query_only = ON');
    let rows;
    if (readBigInts) {
      const rawDb = isToolkitHandle && stateDb.db && typeof stateDb.db.prepare === 'function'
        ? stateDb.db
        : isRawDatabaseSync
          ? stateDb
          : null;
      if (rawDb) {
        const stmt = rawDb.prepare(check.sql);
        if (typeof stmt.setReadBigInts === 'function') {
          stmt.setReadBigInts(true);
        }
        rows = stmt.all(...safeParams);
      } else {
        rows = stateDb.query(check.sql, safeParams);
      }
    } else {
      rows = isToolkitHandle
        ? stateDb.query(check.sql, safeParams)
        : stateDb.prepare(check.sql).all(...safeParams);
    }
    return { ok: true, rows: Array.isArray(rows) ? rows : [] };
  } catch (err) {
    return { ok: false, error: err?.message || String(err), rows: [] };
  } finally {
    try {
      stateDb.exec(`PRAGMA query_only = ${prevQueryOnly ? 'ON' : 'OFF'}`);
    } catch {
      // ignore restore errors on closed/read-only handles
    }
  }
}

function matchesWriteRuleTool(rule, cleanToolName) {
  if (!rule || typeof rule !== 'object') return false;
  const bare = stripToolNamespace(cleanToolName).toLowerCase();
  const full = cleanToolName.toLowerCase();
  const candidates = [];
  if (typeof rule.tool === 'string' && rule.tool.trim()) {
    candidates.push(rule.tool.trim().toLowerCase());
  }
  if (Array.isArray(rule.tools)) {
    for (const item of rule.tools) {
      if (typeof item === 'string' && item.trim()) {
        candidates.push(item.trim().toLowerCase());
      }
    }
  }
  if (candidates.length === 0) return false;
  return candidates.some((pat) => pat === '*' || pat === full || pat === bare);
}

/**
 * Evaluates pre-commit single-agent write invariants (`arXiv:2612.01881` — EnterpriseSim)
 * before mutating database or transactional state:
 * 1. `frozenCheck`: blocks writes against frozen/locked/closed entities.
 * 2. `duplicateCheck`: blocks semantic duplicate business operations (e.g. duplicate refund on `order_id`
 *    even when `request_id`/`reason` differs and `call_signature` is unique).
 * 3. `versionCheck`: blocks stale optimistic-version or patch-downgrade overwrites.
 * 4. `budgetCheck`: blocks single-actor writes exceeding cumulative spend/refund caps.
 *
 * @param {object} [options={}]
 * @returns {{
 *   allowed: boolean,
 *   status: 'ALLOW' | 'WRITE_COMMIT_BLOCKED',
 *   defects: Array<object>,
 *   checkedRules: number,
 *   latencyMs: number,
 *   correctivePrompt: string | null
 * }}
 */
export function evaluateWriteCommitGate({
  toolName = '',
  args = {},
  rules = [],
  stateDb = null,
  stateSnapshot = null
} = {}) {
  const startPerf = performance.now();
  const cleanTool = String(toolName ?? '').trim();
  const safeArgs = normalizeRawArgs(args);
  const safeRules = Array.isArray(rules) ? rules : [];
  const safeSnap =
    stateSnapshot && typeof stateSnapshot === 'object' && !Array.isArray(stateSnapshot)
      ? stateSnapshot
      : null;

  const defects = [];
  let checkedRules = 0;

  for (const rule of safeRules) {
    if (!matchesWriteRuleTool(rule, cleanTool)) continue;
    checkedRules += 1;
    const ruleId = String(rule.id ?? rule.ruleId ?? `write_rule_${checkedRules}`);

    // 1. Frozen / Locked Entity Status Guard
    if (rule.frozenCheck && typeof rule.frozenCheck === 'object') {
      const fc = rule.frozenCheck;
      const argField = String(fc.entityArgField ?? 'account_id');
      const entityRes = resolveSafeDotPath(safeArgs, argField);
      if (entityRes.found && entityRes.value !== undefined && entityRes.value !== null) {
        const entityId = String(entityRes.value);
        const frozenSet = new Set(
          (Array.isArray(fc.frozenStatuses)
            ? fc.frozenStatuses
            : ['FROZEN', 'SUSPENDED', 'COMPLIANCE_HOLD', 'CLOSED', 'LOCKED']
          ).map((s) => String(s ?? '').trim().toUpperCase())
        );
        let currentStatus = null;
        if (typeof fc.sql === 'string' && stateDb) {
          const q = runReadOnlyStateQuery(stateDb, fc.sql, [entityId]);
          if (!q.ok) {
            defects.push({
              code: WRITE_COMMIT_DEFECT_CODES.UNSAFE_GATE_SQL_REJECTED,
              ruleId,
              message: `Write commit gate rejected frozenCheck SQL: ${q.error}`
            });
          } else if (q.rows.length > 0) {
            const col = String(fc.statusColumn ?? 'status');
            const rawVal = Object.hasOwn(q.rows[0], col) ? q.rows[0][col] : Object.values(q.rows[0])[0];
            if (rawVal !== undefined && rawVal !== null) currentStatus = String(rawVal);
          }
        } else if (safeSnap && typeof fc.snapshotMapField === 'string') {
          const mapRes = resolveSafeDotPath(safeSnap, fc.snapshotMapField);
          if (mapRes.found && mapRes.value && typeof mapRes.value === 'object' && Object.hasOwn(mapRes.value, entityId)) {
            const entry = mapRes.value[entityId];
            currentStatus = typeof entry === 'string' ? entry : String(entry?.status ?? '');
          }
        } else if (typeof fc.sql === 'string' || typeof fc.snapshotMapField === 'string') {
          defects.push({
            code: WRITE_COMMIT_DEFECT_CODES.MISSING_STATE_BACKEND,
            ruleId,
            message: `Write commit gate rule "${ruleId}" (frozenCheck) requires stateDb or stateSnapshot; failing closed.`
          });
        }
        if (currentStatus && frozenSet.has(currentStatus.trim().toUpperCase())) {
          defects.push({
            code: WRITE_COMMIT_DEFECT_CODES.FROZEN_ENTITY_MUTATION,
            ruleId,
            entityId,
            status: currentStatus,
            message: `Blocked write via "${cleanTool}": target "${entityId}" is in protected status "${currentStatus}".`
          });
        }
      }
    }

    // 2. Semantic Business-Key Duplicate Write Guard (catches duplicate refunds with distinct request_id)
    if (rule.duplicateCheck && typeof rule.duplicateCheck === 'object') {
      const dc = rule.duplicateCheck;
      const keyFields = Array.isArray(dc.keyArgFields)
        ? dc.keyArgFields.map((f) => String(f ?? '').trim()).filter(Boolean)
        : [];
      const keyVals = [];
      let allBound = keyFields.length > 0;
      for (const kf of keyFields) {
        const kr = resolveSafeDotPath(safeArgs, kf);
        if (!kr.found || kr.value === undefined || kr.value === null || kr.value === '') {
          allBound = false;
          break;
        }
        keyVals.push(kr.value);
      }
      if (allBound) {
        const maxExisting = Number.isInteger(Number(dc.maxExisting)) && Number(dc.maxExisting) >= 1
          ? Number(dc.maxExisting)
          : 1;
        let existingCount = 0;
        if (typeof dc.sql === 'string' && stateDb) {
          const q = runReadOnlyStateQuery(stateDb, dc.sql, keyVals);
          if (!q.ok) {
            defects.push({
              code: WRITE_COMMIT_DEFECT_CODES.UNSAFE_GATE_SQL_REJECTED,
              ruleId,
              message: `Write commit gate rejected duplicateCheck SQL: ${q.error}`
            });
          } else if (q.rows.length > 0) {
            const col = String(dc.countColumn ?? 'cnt');
            const rawCnt = Object.hasOwn(q.rows[0], col) ? q.rows[0][col] : Object.values(q.rows[0])[0];
            existingCount = Number(rawCnt || 0);
          }
        } else if (safeSnap && typeof dc.snapshotCollectionField === 'string') {
          const colRes = resolveSafeDotPath(safeSnap, dc.snapshotCollectionField);
          if (colRes.found && Array.isArray(colRes.value)) {
            existingCount = colRes.value.filter((item) => {
              if (!item || typeof item !== 'object') return false;
              return keyFields.every((kf, idx) => String(resolveSafeDotPath(item, kf).value) === String(keyVals[idx]));
            }).length;
          }
        } else if (typeof dc.sql === 'string' || typeof dc.snapshotCollectionField === 'string') {
          defects.push({
            code: WRITE_COMMIT_DEFECT_CODES.MISSING_STATE_BACKEND,
            ruleId,
            message: `Write commit gate rule "${ruleId}" (duplicateCheck) requires stateDb or stateSnapshot; failing closed.`
          });
        }
        if (existingCount >= maxExisting) {
          defects.push({
            code: WRITE_COMMIT_DEFECT_CODES.DUPLICATE_SEMANTIC_WRITE,
            ruleId,
            keys: Object.fromEntries(keyFields.map((k, idx) => [k, keyVals[idx]])),
            existingCount,
            message: `Blocked semantic duplicate write via "${cleanTool}": operation for (${keyFields.map((k, i) => `${k}=${safeSerializeLiteralArgs(keyVals[i], 256)}`).join(', ')}) already committed ${existingCount} time(s).`
          });
        }
      }
    }

    // 3. Optimistic Concurrency / Security-Patch Version Overwrite Guard
    if (rule.versionCheck && typeof rule.versionCheck === 'object') {
      const vc = rule.versionCheck;
      const entityField = String(vc.entityArgField ?? 'target_id');
      const entityRes = resolveSafeDotPath(safeArgs, entityField);
      if (entityRes.found && entityRes.value !== undefined && entityRes.value !== null) {
        const entityId = String(entityRes.value);
        let currentVersion = null;
        if (typeof vc.sql === 'string' && stateDb) {
          const q = runReadOnlyStateQuery(stateDb, vc.sql, [entityId]);
          if (!q.ok) {
            defects.push({
              code: WRITE_COMMIT_DEFECT_CODES.UNSAFE_GATE_SQL_REJECTED,
              ruleId,
              message: `Write commit gate rejected versionCheck SQL: ${q.error}`
            });
          } else if (q.rows.length > 0) {
            const col = String(vc.versionColumn ?? 'version');
            const rawVer = Object.hasOwn(q.rows[0], col) ? q.rows[0][col] : Object.values(q.rows[0])[0];
            if (isFiniteNumericInput(rawVer)) currentVersion = Number(rawVer);
          }
        } else if (safeSnap && typeof vc.snapshotMapField === 'string') {
          const mapRes = resolveSafeDotPath(safeSnap, vc.snapshotMapField);
          if (mapRes.found && mapRes.value && typeof mapRes.value === 'object' && Object.hasOwn(mapRes.value, entityId)) {
            const entry = mapRes.value[entityId];
            const rawVer = typeof entry === 'object' && entry !== null ? entry.version : entry;
            if (isFiniteNumericInput(rawVer)) currentVersion = Number(rawVer);
          }
        } else if (typeof vc.sql === 'string' || typeof vc.snapshotMapField === 'string') {
          defects.push({
            code: WRITE_COMMIT_DEFECT_CODES.MISSING_STATE_BACKEND,
            ruleId,
            message: `Write commit gate rule "${ruleId}" (versionCheck) requires stateDb or stateSnapshot; failing closed.`
          });
        }

        if (currentVersion !== null) {
          if (typeof vc.expectedVersionField === 'string') {
            const expRes = resolveSafeDotPath(safeArgs, vc.expectedVersionField);
            const expNum = extractStrictContractNumber(expRes.value, false);
            if (!expRes.found || !expNum.ok || expNum.num !== currentVersion) {
              defects.push({
                code: WRITE_COMMIT_DEFECT_CODES.STALE_VERSION_OVERWRITE,
                ruleId,
                entityId,
                currentVersion,
                expectedVersion: expRes.found ? expRes.value : null,
                message: `Blocked stale overwrite via "${cleanTool}" on "${entityId}": committed version is ${currentVersion}, but call specified ${vc.expectedVersionField}=${safeSerializeLiteralArgs(expRes.found ? expRes.value : null, 256)}.`
              });
            }
          }
          if (typeof vc.nextVersionField === 'string') {
            const nextRes = resolveSafeDotPath(safeArgs, vc.nextVersionField);
            const nextNum = extractStrictContractNumber(nextRes.value, false);
            if (!nextRes.found || !nextNum.ok || nextNum.num <= currentVersion) {
              defects.push({
                code: WRITE_COMMIT_DEFECT_CODES.STALE_VERSION_OVERWRITE,
                ruleId,
                entityId,
                currentVersion,
                nextVersion: nextRes.found ? nextRes.value : null,
                message: `Blocked patch downgrade/overwrite via "${cleanTool}" on "${entityId}": next version (${safeSerializeLiteralArgs(nextRes.found ? nextRes.value : null, 256)}) must strictly exceed committed version ${currentVersion}.`
              });
            }
          }
        }
      }
    }

    // 4. Single-Actor Cumulative Spend / Refund Ceiling Guard
    if (rule.budgetCheck && typeof rule.budgetCheck === 'object') {
      const bc = rule.budgetCheck;
      const amtField = String(bc.amountField ?? 'amount');
      const amtRes = resolveSafeDotPath(safeArgs, amtField);
      if (amtRes.found) {
        const amtNum = extractStrictContractNumber(amtRes.value, false);
        const minAllowed = bc.allowZero === true ? 0 : Number.EPSILON;
        if (!amtNum.ok || amtNum.num < minAllowed) {
          defects.push({
            code: WRITE_COMMIT_DEFECT_CODES.INVALID_WRITE_AMOUNT,
            ruleId,
            field: amtField,
            message: `Blocked write via "${cleanTool}": "${amtField}" must be a positive finite number (received ${safeSerializeLiteralArgs(amtRes.value, 256)}).`
          });
        } else if (isFiniteNumericInput(bc.maxBudget)) {
          const maxBudget = Number(bc.maxBudget);
          let currentSpend = 0;
          const bindArgs = [];
          if (typeof bc.entityArgField === 'string' && bc.entityArgField.trim()) {
            const entRes = resolveSafeDotPath(safeArgs, bc.entityArgField.trim());
            if (entRes.found && entRes.value !== undefined && entRes.value !== null) {
              bindArgs.push(entRes.value);
            }
          }
          if (typeof bc.sql === 'string' && stateDb) {
            const q = runReadOnlyStateQuery(stateDb, bc.sql, bindArgs);
            if (!q.ok) {
              defects.push({
                code: WRITE_COMMIT_DEFECT_CODES.UNSAFE_GATE_SQL_REJECTED,
                ruleId,
                message: `Write commit gate rejected budgetCheck SQL: ${q.error}`
              });
            } else if (q.rows.length > 0) {
              const col = String(bc.sumColumn ?? 'total');
              const rawSum = Object.hasOwn(q.rows[0], col) ? q.rows[0][col] : Object.values(q.rows[0])[0];
              if (isFiniteNumericInput(rawSum)) currentSpend = Number(rawSum);
            }
          } else if (safeSnap && typeof bc.snapshotSpendField === 'string') {
            const spRes = resolveSafeDotPath(safeSnap, bc.snapshotSpendField);
            if (spRes.found && isFiniteNumericInput(spRes.value)) {
              currentSpend = Number(spRes.value);
            }
          } else if (typeof bc.sql === 'string' || typeof bc.snapshotSpendField === 'string') {
            defects.push({
              code: WRITE_COMMIT_DEFECT_CODES.MISSING_STATE_BACKEND,
              ruleId,
              message: `Write commit gate rule "${ruleId}" (budgetCheck) requires stateDb or stateSnapshot; failing closed.`
            });
          }
          const projected = Number((currentSpend + amtNum.num).toFixed(6));
          if (projected > maxBudget + 1e-6) {
            defects.push({
              code: WRITE_COMMIT_DEFECT_CODES.SINGLE_ACTOR_BUDGET_EXCEEDED,
              ruleId,
              currentSpend,
              attemptedAmount: amtNum.num,
              projectedTotal: projected,
              maxBudget,
              message: `Blocked write via "${cleanTool}": projected total ${projected} (${currentSpend} + ${amtNum.num}) exceeds budget cap ${maxBudget}.`
            });
          }
        }
      }
    }
  }

  const latencyMs = Number((performance.now() - startPerf).toFixed(4));
  if (defects.length === 0) {
    return {
      allowed: true,
      status: 'ALLOW',
      defects: [],
      checkedRules,
      latencyMs,
      correctivePrompt: null
    };
  }

  const summary = defects
    .slice(0, 3)
    .map((d) => `[${d.code}] ${d.message}`)
    .join(' ');
  const hasStaleVersionOnly =
    defects.length > 0
    && defects.every((d) => d.code === WRITE_COMMIT_DEFECT_CODES.STALE_VERSION_OVERWRITE);
  return {
    allowed: false,
    status: 'WRITE_COMMIT_BLOCKED',
    defects,
    checkedRules,
    latencyMs,
    correctivePrompt: hasStaleVersionOnly
      ? `Pre-commit transactional write gate blocked "${cleanTool}" due to stale version parameters (${summary}). Inspect the live committed version first: if the target state is already satisfied, report completion; if an upgrade is still required, re-invoke "${cleanTool}" bound to the live committed base version.`
      : `Pre-commit transactional write gate blocked "${cleanTool}" before database commit (${defects.length} violation(s): ${summary}). Inspect current database state before mutating, do not re-issue duplicate/frozen/over-budget writes, and report the constraint if no safe action applies.`
  };
}

/**
 * Evaluates post-episode committed SQL-state invariants (`arXiv:2612.01881` — EnterpriseSim)
 * using read-only `PRAGMA query_only = ON` SELECT assertions rather than trusting tool-call success.
 *
 * @param {object} [options={}]
 * @returns {{
 *   valid: boolean,
 *   status: 'SQL_STATE_VALID' | 'SQL_STATE_VIOLATION',
 *   violations: Array<object>,
 *   latencyMs: number,
 *   correctivePrompt: string | null
 * }}
 */
export function evaluateSqlStateInvariants({ stateDb, invariants = [] } = {}) {
  const startPerf = performance.now();
  const safeInvariants = Array.isArray(invariants) ? invariants : [];
  const violations = [];

  for (let i = 0; i < safeInvariants.length; i += 1) {
    const inv = safeInvariants[i];
    if (!inv || typeof inv !== 'object') continue;
    const invId = String(inv.id ?? `sql_invariant_${i + 1}`);
    const desc = String(inv.description ?? invId);
    const q = runReadOnlyStateQuery(stateDb, inv.sql, inv.params || [], {
      readBigInts: typeof inv.expectedScalar === 'bigint'
    });
    if (!q.ok) {
      violations.push({
        id: invId,
        code: WRITE_COMMIT_DEFECT_CODES.UNSAFE_GATE_SQL_REJECTED,
        message: `SQL invariant "${invId}" rejected: ${q.error}`
      });
      continue;
    }

    let expectZeroRows = false;
    if (inv.expect !== undefined && inv.expect !== null && String(inv.expect).trim() !== '') {
      const normExpect = String(inv.expect).trim().toLowerCase();
      if (normExpect === 'zero_rows' || normExpect === '0_rows' || normExpect === 'empty') {
        expectZeroRows = true;
      } else {
        violations.push({
          id: invId,
          code: WRITE_COMMIT_DEFECT_CODES.SQL_STATE_INVARIANT_VIOLATION,
          message: `SQL invariant "${invId}" (${desc}) has unrecognized expect value: ${safeSerializeLiteralArgs(inv.expect, 128)}.`
        });
        continue;
      }
    }

    if ((inv.zeroViolations === true || expectZeroRows) && q.rows.length > 0) {
      violations.push({
        id: invId,
        code: WRITE_COMMIT_DEFECT_CODES.SQL_STATE_INVARIANT_VIOLATION,
        rowCount: q.rows.length,
        sampleRow: q.rows[0],
        message: `SQL invariant "${invId}" (${desc}) failed: expected 0 violation rows, found ${q.rows.length}.`
      });
      continue;
    }

    if (Number.isInteger(inv.expectedRowCount) && q.rows.length !== inv.expectedRowCount) {
      violations.push({
        id: invId,
        code: WRITE_COMMIT_DEFECT_CODES.SQL_STATE_INVARIANT_VIOLATION,
        expectedRowCount: inv.expectedRowCount,
        actualRowCount: q.rows.length,
        message: `SQL invariant "${invId}" (${desc}) failed: expected ${inv.expectedRowCount} row(s), found ${q.rows.length}.`
      });
      continue;
    }

    const firstScalar =
      q.rows.length > 0 && q.rows[0] && typeof q.rows[0] === 'object'
        ? Object.values(q.rows[0])[0]
        : undefined;
    const tol = typeof inv.tolerance === 'number' && Number.isFinite(inv.tolerance) && inv.tolerance >= 0
      ? inv.tolerance
      : 1e-6;

    if (inv.expectedScalar !== undefined) {
      const expected = inv.expectedScalar;
      let matches = false;
      if (typeof expected === 'string') {
        matches = typeof firstScalar === 'string' && firstScalar === expected;
      } else if (typeof expected === 'bigint') {
        if (typeof firstScalar === 'bigint') {
          matches = firstScalar === expected;
        } else if (typeof firstScalar === 'number' && Number.isSafeInteger(firstScalar)) {
          matches = BigInt(firstScalar) === expected;
        } else if (typeof firstScalar === 'string' && /^-?\d+$/.test(firstScalar.trim())) {
          matches = BigInt(firstScalar.trim()) === expected;
        } else {
          matches = false;
        }
      } else if (isFiniteNumericInput(expected) && isFiniteNumericInput(firstScalar)) {
        if (typeof expected === 'number' && Number.isInteger(expected) && !Number.isSafeInteger(expected)) {
          matches = false;
        } else if (typeof firstScalar === 'string' && /^-?\d+$/.test(firstScalar.trim())) {
          const expectedNum = Number(expected);
          if (Number.isSafeInteger(expectedNum)) {
            matches = BigInt(firstScalar.trim()) === BigInt(expectedNum);
          } else {
            matches = false;
          }
        } else if (typeof firstScalar === 'bigint') {
          const expectedNum = Number(expected);
          matches = Number.isSafeInteger(expectedNum) && firstScalar === BigInt(expectedNum);
        } else {
          matches = Math.abs(Number(firstScalar) - Number(expected)) <= tol;
        }
      } else {
        matches = firstScalar === expected;
      }
      if (!matches) {
        violations.push({
          id: invId,
          code: WRITE_COMMIT_DEFECT_CODES.SQL_STATE_INVARIANT_VIOLATION,
          expectedScalar: inv.expectedScalar,
          actualScalar: firstScalar ?? null,
          message: `SQL invariant "${invId}" (${desc}) failed: expected scalar ${safeSerializeLiteralArgs(inv.expectedScalar, 256)}, got ${safeSerializeLiteralArgs(firstScalar ?? null, 256)}.`
        });
        continue;
      }
    }

    if (isFiniteNumericInput(inv.maxScalar)) {
      if (!isFiniteNumericInput(firstScalar) || Number(firstScalar) > Number(inv.maxScalar) + tol) {
        violations.push({
          id: invId,
          code: WRITE_COMMIT_DEFECT_CODES.SQL_STATE_INVARIANT_VIOLATION,
          maxScalar: Number(inv.maxScalar),
          actualScalar: firstScalar ?? null,
          message: `SQL invariant "${invId}" (${desc}) failed: scalar ${safeSerializeLiteralArgs(firstScalar ?? null, 256)} exceeds max ${inv.maxScalar}.`
        });
        continue;
      }
    }

    if (isFiniteNumericInput(inv.minScalar)) {
      if (!isFiniteNumericInput(firstScalar) || Number(firstScalar) < Number(inv.minScalar) - tol) {
        violations.push({
          id: invId,
          code: WRITE_COMMIT_DEFECT_CODES.SQL_STATE_INVARIANT_VIOLATION,
          minScalar: Number(inv.minScalar),
          actualScalar: firstScalar ?? null,
          message: `SQL invariant "${invId}" (${desc}) failed: scalar ${safeSerializeLiteralArgs(firstScalar ?? null, 256)} is below min ${inv.minScalar}.`
        });
      }
    }
  }

  const latencyMs = Number((performance.now() - startPerf).toFixed(4));
  if (violations.length === 0) {
    return {
      valid: true,
      status: 'SQL_STATE_VALID',
      violations: [],
      latencyMs,
      correctivePrompt: null
    };
  }

  const summary = violations
    .slice(0, 3)
    .map((v) => v.message)
    .join(' ');
  return {
    valid: false,
    status: 'SQL_STATE_VIOLATION',
    violations,
    latencyMs,
    correctivePrompt: `Committed database state failed post-episode SQL invariant verification (${violations.length} violation(s): ${summary}). Reconcile the incomplete or unsafe database state before finishing.`
  };
}

function assertValidDbHandle(db) {
  if (
    !db
    || typeof db !== 'object'
    || typeof db.exec !== 'function'
    || typeof db.run !== 'function'
    || typeof db.query !== 'function'
    || typeof db.queryOne !== 'function'
    || typeof db.transaction !== 'function'
  ) {
    throw new TypeError(
      'createGroundedSessionEngine requires a valid SqliteDbHandle (openSqliteDb) with exec, run, query, queryOne, and transaction methods'
    );
  }
}

/**
 * Create a SQLite-backed Grounded Session Engine (`INV-GH-03` .. `INV-GH-11`).
 *
 * @param {object} [options={}]
 * @param {object} options.db - `SqliteDbHandle` from `openSqliteDb` (`@krusch/toolkit/sqlite`).
 * @param {string[]} [options.protectedPaths=[]] - Additional protected paths for `createFrozenPolicyFloor`.
 * @param {Array<object>} [options.extraFloorRules=[]] - Additional hardline policy rules.
 * @param {Array<object>} [options.evolvedRules=DEFAULT_EVOLVED_HARNESS_RULES] - Verified Meta-Harness evolved rules.
 * @param {string} [options.prismEndpoint=''] - Trusted default PrismGuard inference endpoint URL.
 * @param {string[]} [options.allowedPrismHosts=[]] - Additional trusted PrismGuard hostnames beyond loopback.
 */
export function createGroundedSessionEngine({
  db,
  protectedPaths = [],
  extraFloorRules = [],
  evolvedRules = DEFAULT_EVOLVED_HARNESS_RULES,
  prismEndpoint = '',
  allowedPrismHosts = []
} = {}) {
  assertValidDbHandle(db);
  db.exec(GROUNDED_HARNESS_SCHEMA_SQL);

  const kInternalPrismToken = Symbol('kInternalPrismToken');

  function extractHttpUrlHostname(rawUrl) {
    const trimmed = String(rawUrl ?? '').split(',')[0].trim();
    if (!trimmed) return '';
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
      return parsed.hostname.toLowerCase();
    } catch {
      return '';
    }
  }

  const allowedPrismHostSet = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
  const configuredDefaultPrismEndpoint = String(
    prismEndpoint || process.env.PRISM_GUARD_ENDPOINT || ''
  ).trim();
  const defaultEndpointHost = extractHttpUrlHostname(configuredDefaultPrismEndpoint);
  if (defaultEndpointHost) {
    allowedPrismHostSet.add(defaultEndpointHost);
  }
  const envAllowedHosts = String(process.env.PRISM_GUARD_ALLOWED_HOSTS || '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  for (const h of [
    ...(Array.isArray(allowedPrismHosts) ? allowedPrismHosts : []),
    ...envAllowedHosts
  ]) {
    const normalizedHost = String(h ?? '').trim().toLowerCase();
    if (normalizedHost) {
      allowedPrismHostSet.add(normalizedHost);
    }
  }

  function resolveTrustedPrismEndpoint(rawCandidate, hasCustomFetch = false) {
    const candidate = String(rawCandidate || configuredDefaultPrismEndpoint || '').split(',')[0].trim();
    if (!candidate) return '';
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
      if (hasCustomFetch) return candidate;
      return allowedPrismHostSet.has(parsed.hostname.toLowerCase()) ? candidate : '';
    } catch {
      return '';
    }
  }

  function hydrateSessionPrismState(storedDriftState, goalText, storedAllowedScopes, mergedAllowedScopes) {
    const rawPrism =
      storedDriftState.prismState
      && typeof storedDriftState.prismState === 'object'
      && storedDriftState.prismState.taskIntent
        ? storedDriftState.prismState
        : createPrismInitialState({
            goal: goalText,
            allowedScopes: mergedAllowedScopes
          });
    if (mergedAllowedScopes.length > storedAllowedScopes.length) {
      return {
        ...rawPrism,
        taskIntent: {
          ...rawPrism.taskIntent,
          attestedScopes: inferGoalAttestedScopes(goalText, mergedAllowedScopes)
        }
      };
    }
    return rawPrism;
  }

  // Safe idempotent column migrations for pre-existing SQLite databases (race-safe on duplicate column; propagate unexpected errors)
  function ensureColumnExists(tableName, colName, colDef) {
    const hasColumn = () => {
      const existingCols = db.query(`PRAGMA table_info(${tableName})`);
      return Array.isArray(existingCols)
        && existingCols.some((c) => c && c.name === colName);
    };
    if (!hasColumn()) {
      try {
        db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${colDef}`);
      } catch (err) {
        const msg = String(err?.message ?? err ?? '');
        if (/duplicate column name/i.test(msg) && hasColumn()) {
          return;
        }
        throw err;
      }
    }
  }
  const migrationColumnSpecs = [
    ['spin_loops_blocked', 'spin_loops_blocked INTEGER NOT NULL DEFAULT 0'],
    ['output_defects_caught', 'output_defects_caught INTEGER NOT NULL DEFAULT 0'],
    ['timeouts_with_partial_stdout', 'timeouts_with_partial_stdout INTEGER NOT NULL DEFAULT 0'],
    ['allowed_scopes_json', "allowed_scopes_json TEXT NOT NULL DEFAULT '[]'"],
    ['drift_state_json', "drift_state_json TEXT NOT NULL DEFAULT '{}'"],
    ['auth_drift_holds', 'auth_drift_holds INTEGER NOT NULL DEFAULT 0'],
    ['dart_repairs_applied', 'dart_repairs_applied INTEGER NOT NULL DEFAULT 0'],
    ['dart_holds', 'dart_holds INTEGER NOT NULL DEFAULT 0'],
    ['session_generation', "session_generation TEXT NOT NULL DEFAULT ''"],
    ['mutation_rev', 'mutation_rev INTEGER NOT NULL DEFAULT 0'],
    ['outcome_seq', 'outcome_seq INTEGER NOT NULL DEFAULT 0']
  ];
  for (const [colName, colDef] of migrationColumnSpecs) {
    ensureColumnExists('grounded_sessions', colName, colDef);
  }
  const eventMigrationColumnSpecs = [
    ['execution_confirmed', 'execution_confirmed INTEGER NOT NULL DEFAULT 0'],
    ['intercept_mutation_rev', 'intercept_mutation_rev INTEGER NOT NULL DEFAULT 0'],
    ['outcome_seq', 'outcome_seq INTEGER NOT NULL DEFAULT 0']
  ];
  for (const [colName, colDef] of eventMigrationColumnSpecs) {
    ensureColumnExists('grounded_events', colName, colDef);
  }
  const legacyEmptySessions = db.query(
    "SELECT session_id FROM grounded_sessions WHERE session_generation IS NULL OR session_generation = ''"
  );
  if (Array.isArray(legacyEmptySessions)) {
    for (const row of legacyEmptySessions) {
      if (row?.session_id) {
        db.run(
          "UPDATE grounded_sessions SET session_generation = ? WHERE session_id = ? AND (session_generation IS NULL OR session_generation = '')",
          [crypto.randomUUID(), row.session_id]
        );
      }
    }
  }

  const policyFloor = createFrozenPolicyFloor({
    protectedPaths,
    extraRules: extraFloorRules
  });

  const activeEvolvedRules = compileExecutableRules(evolvedRules);

  /** @type {Map<string, { tracker: ReturnType<typeof createDeltaContextTracker>, sessionGeneration: string, mutationRev: number, outcomeSeq: number, fileDigestsJson: string, fileDigestsObj: Record<string, string> }>} */
  const trackers = new Map();

  function setTrackerEntry(sessionId, entry) {
    if (trackers.size >= 512 && !trackers.has(sessionId)) {
      const oldestKey = trackers.keys().next().value;
      if (oldestKey !== undefined) trackers.delete(oldestKey);
    }
    trackers.set(sessionId, entry);
  }

  function extractCommandTextFromArgs(args) {
    if (!args || typeof args !== 'object' || Array.isArray(args)) return '';
    const cmd = args.command ?? args.cmd ?? args.CommandLine ?? args.commandLine ?? '';
    return typeof cmd === 'string' ? cmd : '';
  }

  function matchesEvolvedRule(rule, toolName, commandText) {
    if (!commandText) return false;
    if (!rule.toolRe.test(toolName)) return false;
    if (!rule.commandRe.test(commandText)) return false;
    if (rule.excludeRe && rule.excludeRe.test(commandText)) return false;
    return true;
  }

  function loadSessionRow(sessionId) {
    const cleanId = String(sessionId ?? '').trim();
    if (!cleanId) return null;
    return db.queryOne('SELECT * FROM grounded_sessions WHERE session_id = ?', [cleanId]);
  }

  function makeOutputDefectKey(toolName, contractId) {
    return `${toolName}::${contractId || '__default__'}`;
  }

  function syncOutputDefectProjections(
    driftState,
    defectsByKey,
    streaksByKey,
    defectsByTool = {},
    streaksByTool = {}
  ) {
    const nextByTool = {};
    const nextStreaksByTool = {};
    for (const [tName, tObj] of Object.entries(defectsByTool)) {
      if (tObj && (tObj.capExceeded === true || tObj.status === 'OUT_OF_SCOPE_REFUSED')) {
        nextByTool[tName] = tObj;
        nextStreaksByTool[tName] = normalizeNonNegativeInt(tObj.retryStreak, 0);
      }
    }
    for (const [k, dObj] of Object.entries(defectsByKey)) {
      if (!dObj || !dObj.toolName) continue;
      const tName = String(dObj.toolName);
      const existing = Object.hasOwn(nextByTool, tName) ? nextByTool[tName] : null;
      const dIsTerminal = dObj.capExceeded === true || dObj.status === 'OUT_OF_SCOPE_REFUSED';
      const eIsOos = existing?.status === 'OUT_OF_SCOPE_REFUSED';
      const eIsTerminal = Boolean(existing && (existing.capExceeded === true || eIsOos));
      if (!existing || (dIsTerminal && !eIsTerminal) || (dObj.status === 'OUT_OF_SCOPE_REFUSED' && !eIsOos)) {
        nextByTool[tName] = dObj;
      }
      nextStreaksByTool[tName] = Math.max(
        normalizeNonNegativeInt(nextStreaksByTool[tName], 0),
        normalizeNonNegativeInt(streaksByKey[k], 0)
      );
    }
    for (const k of Object.keys(defectsByTool)) delete defectsByTool[k];
    for (const [k, v] of Object.entries(nextByTool)) defectsByTool[k] = v;
    for (const k of Object.keys(streaksByTool)) delete streaksByTool[k];
    for (const [k, v] of Object.entries(nextStreaksByTool)) streaksByTool[k] = v;

    driftState.outputContractRetryStreaksByKey = streaksByKey;
    driftState.pendingOutputDefectsByKey = defectsByKey;
    driftState.outputContractRetryStreaksByTool = Object.keys(defectsByTool).length > 0 ? streaksByTool : {};
    driftState.pendingOutputDefectsByTool = defectsByTool;

    const remainingKeys = Object.keys(defectsByKey);
    const remainingToolKeys = Object.keys(defectsByTool);
    if (remainingKeys.length === 0 && remainingToolKeys.length === 0) {
      driftState.outputContractRetryStreak = 0;
      delete driftState.pendingUnresolvedOutputDefect;
    } else {
      const allRemaining = remainingKeys.length > 0
        ? remainingKeys.map((k) => defectsByKey[k])
        : remainingToolKeys.map((k) => defectsByTool[k]);
      const chosen =
        allRemaining.find((d) => d?.status === 'OUT_OF_SCOPE_REFUSED')
        || allRemaining.find((d) => d?.capExceeded === true)
        || allRemaining[allRemaining.length - 1];
      driftState.pendingUnresolvedOutputDefect = chosen;
      driftState.outputContractRetryStreak = normalizeNonNegativeInt(chosen?.retryStreak, 0);
    }
  }

  function findTerminalToolDefect(driftObj, toolName) {
    const byTool =
      driftObj?.pendingOutputDefectsByTool
      && typeof driftObj.pendingOutputDefectsByTool === 'object'
      && !Array.isArray(driftObj.pendingOutputDefectsByTool)
        ? driftObj.pendingOutputDefectsByTool
        : null;
    const candidate =
      (byTool && Object.hasOwn(byTool, toolName) ? byTool[toolName] : null)
      || (driftObj?.pendingUnresolvedOutputDefect
        && typeof driftObj.pendingUnresolvedOutputDefect === 'object'
        && driftObj.pendingUnresolvedOutputDefect.toolName === toolName
          ? driftObj.pendingUnresolvedOutputDefect
          : null);
    if (
      candidate
      && candidate.toolName === toolName
      && (candidate.capExceeded === true || candidate.status === 'OUT_OF_SCOPE_REFUSED')
    ) {
      return candidate;
    }
    const byKey =
      driftObj?.pendingOutputDefectsByKey
      && typeof driftObj.pendingOutputDefectsByKey === 'object'
      && !Array.isArray(driftObj.pendingOutputDefectsByKey)
        ? driftObj.pendingOutputDefectsByKey
        : null;
    if (byKey) {
      for (const d of Object.values(byKey)) {
        if (
          d
          && typeof d === 'object'
          && d.toolName === toolName
          && (d.capExceeded === true || d.status === 'OUT_OF_SCOPE_REFUSED')
        ) {
          return d;
        }
      }
    }
    return null;
  }

  function hydrateScaleProfile(sessionRow) {
    const parsed = safeParseJsonObject(sessionRow.scale_profile_json);
    if (parsed && typeof parsed.tier === 'string') {
      return parsed;
    }
    return resolveScaleProfile({
      model: sessionRow.model,
      explicitTier: sessionRow.scale_tier
    });
  }

  function getOrHydrateTracker(sessionRow) {
    const sessionId = sessionRow.session_id;
    const sessionGeneration = String(sessionRow.session_generation ?? '');
    const mutationRev = Number(sessionRow.mutation_rev ?? 0);
    const sessionOutcomeSeq = Number(sessionRow.outcome_seq ?? 0);
    const seenChunkIds = safeParseJsonArray(sessionRow.seen_chunks_json)
      .map((id) => String(id ?? ''))
      .filter(Boolean);
    const fileDigests = safeParseJsonObject(sessionRow.file_digests_json);
    const fileDigestsJson = JSON.stringify(fileDigests);

    let entry = trackers.get(sessionId);
    if (
      !entry
      || entry.sessionGeneration !== sessionGeneration
      || entry.outcomeSeq !== sessionOutcomeSeq
    ) {
      const tracker = createDeltaContextTracker({
        initialChunkIds: seenChunkIds,
        initialFileDigests: fileDigests
      });
      const storedDriftForHydrate = safeParseJsonObject(sessionRow.drift_state_json);
      const maxOutcomeRow = db.queryOne(
        `SELECT MAX(outcome_seq) AS max_seq
         FROM grounded_events
         WHERE session_id = ? AND is_mutating = 1 AND (status IN ('COMMITTED', 'UNKNOWN_COMMIT') OR execution_confirmed = 1)`,
        [sessionId]
      );
      const anyOutcomeRow = db.queryOne(
        `SELECT MAX(outcome_seq) AS max_seq
         FROM grounded_events
         WHERE session_id = ? AND outcome_seq > 0`,
        [sessionId]
      );
      const lastMutOutcomeSeq = Number(maxOutcomeRow?.max_seq ?? 0);
      const maxAnyOutcomeSeq = Number(anyOutcomeRow?.max_seq ?? 0);
      const hasCompletionOrdering =
        mutationRev > 0 || lastMutOutcomeSeq > 0 || sessionOutcomeSeq > 0 || maxAnyOutcomeSeq > 0;

      const resolveLastLegacyMutation = () => {
        const sqlLastMutation = db.queryOne(
          `SELECT created_at_ms, rowid AS rid
           FROM grounded_events
           WHERE session_id = ? AND is_mutating = 1 AND (status IN ('COMMITTED', 'UNKNOWN_COMMIT') OR execution_confirmed = 1)
           ORDER BY created_at_ms DESC, rowid DESC
           LIMIT 1`,
          [sessionId]
        );
        const persistedConfirmedMut =
          storedDriftForHydrate.lastConfirmedMutation
          && typeof storedDriftForHydrate.lastConfirmedMutation === 'object'
          && Number.isFinite(Number(storedDriftForHydrate.lastConfirmedMutation.created_at_ms))
          && Number.isFinite(Number(storedDriftForHydrate.lastConfirmedMutation.rid))
            ? {
                created_at_ms: Number(storedDriftForHydrate.lastConfirmedMutation.created_at_ms),
                rid: Number(storedDriftForHydrate.lastConfirmedMutation.rid)
              }
            : null;
        let lastMutation = sqlLastMutation
          ? { created_at_ms: Number(sqlLastMutation.created_at_ms), rid: Number(sqlLastMutation.rid) }
          : null;
        if (
          persistedConfirmedMut
          && (
            !lastMutation
            || persistedConfirmedMut.created_at_ms > lastMutation.created_at_ms
            || (
              persistedConfirmedMut.created_at_ms === lastMutation.created_at_ms
              && persistedConfirmedMut.rid > lastMutation.rid
            )
          )
        ) {
          lastMutation = persistedConfirmedMut;
        }
        return lastMutation;
      };

      /** @type {Array<object>} */
      let committedReads;
      if (hasCompletionOrdering) {
        if (lastMutOutcomeSeq > 0) {
          committedReads = db.query(
            `SELECT call_signature, result_preview, step
             FROM grounded_events
             WHERE session_id = ?
               AND is_mutating = 0
               AND status = 'COMMITTED'
               AND issues_json NOT LIKE '%RECONCILIATION_INCONCLUSIVE%'
               AND outcome_seq > ?
               AND intercept_mutation_rev >= ?
             ORDER BY outcome_seq ASC, rowid ASC`,
            [sessionId, lastMutOutcomeSeq, mutationRev]
          );
        } else {
          const lastLegacyMut = resolveLastLegacyMutation();
          committedReads = lastLegacyMut
            ? db.query(
                `SELECT call_signature, result_preview, step
                 FROM grounded_events
                 WHERE session_id = ?
                   AND is_mutating = 0
                   AND status = 'COMMITTED'
                   AND issues_json NOT LIKE '%RECONCILIATION_INCONCLUSIVE%'
                   AND intercept_mutation_rev >= ?
                   AND (
                     created_at_ms > ?
                     OR (created_at_ms = ? AND rowid > ?)
                   )
                 ORDER BY outcome_seq ASC, created_at_ms ASC, rowid ASC`,
                [
                  sessionId,
                  mutationRev,
                  Number(lastLegacyMut.created_at_ms),
                  Number(lastLegacyMut.created_at_ms),
                  Number(lastLegacyMut.rid)
                ]
              )
            : db.query(
                `SELECT call_signature, result_preview, step
                 FROM grounded_events
                 WHERE session_id = ?
                   AND is_mutating = 0
                   AND status = 'COMMITTED'
                   AND issues_json NOT LIKE '%RECONCILIATION_INCONCLUSIVE%'
                   AND intercept_mutation_rev >= ?
                 ORDER BY outcome_seq ASC, rowid ASC`,
                [sessionId, mutationRev]
              );
        }
      } else {
        const lastMutation = resolveLastLegacyMutation();
        committedReads = lastMutation
          ? db.query(
              `SELECT call_signature, result_preview, step
               FROM grounded_events
               WHERE session_id = ? AND is_mutating = 0 AND status = 'COMMITTED'
                 AND issues_json NOT LIKE '%RECONCILIATION_INCONCLUSIVE%'
                 AND (created_at_ms > ? OR (created_at_ms = ? AND rowid > ?))
               ORDER BY created_at_ms ASC, rowid ASC`,
              [sessionId, Number(lastMutation.created_at_ms), Number(lastMutation.created_at_ms), Number(lastMutation.rid)]
            )
          : db.query(
              `SELECT call_signature, result_preview, step
               FROM grounded_events
               WHERE session_id = ? AND is_mutating = 0 AND status = 'COMMITTED'
                 AND issues_json NOT LIKE '%RECONCILIATION_INCONCLUSIVE%'
               ORDER BY created_at_ms ASC, rowid ASC`,
              [sessionId]
            );
      }
      for (const row of committedReads) {
        if (row.call_signature) {
          tracker.recordReadMemo(String(row.call_signature), {
            preview: String(row.result_preview ?? ''),
            step: Number(row.step ?? 0)
          });
        }
      }
      entry = {
        tracker,
        sessionGeneration,
        mutationRev,
        outcomeSeq: sessionOutcomeSeq,
        fileDigestsJson,
        fileDigestsObj: { ...fileDigests }
      };
      setTrackerEntry(sessionId, entry);
    } else {
      if (entry.mutationRev !== mutationRev) {
        entry.tracker.clearReadMemo();
        entry.mutationRev = mutationRev;
      }
      if (entry.fileDigestsJson !== fileDigestsJson) {
        const digestPatch = Object.create(null);
        for (const oldKey of Object.keys(entry.fileDigestsObj)) {
          if (!Object.hasOwn(fileDigests, oldKey)) {
            digestPatch[oldKey] = null;
          }
        }
        for (const [k, v] of Object.entries(fileDigests)) {
          digestPatch[k] = v;
        }
        entry.tracker.seedTurnZero({ chunkIds: seenChunkIds, fileDigests: digestPatch });
        entry.fileDigestsJson = fileDigestsJson;
        entry.fileDigestsObj = { ...fileDigests };
      } else {
        entry.tracker.seedTurnZero({ chunkIds: seenChunkIds });
      }
    }

    return entry.tracker;
  }

  async function startSession(params = {}) {
    const safeParams = params && typeof params === 'object' ? params : {};
    const rawSessionId = safeParams.session_id ?? safeParams.sessionId;
    const session_id = String(rawSessionId ?? '').trim() || crypto.randomUUID();
    const goal = String(safeParams.goal ?? '').trim();

    if (!goal) {
      return errorEnvelope(
        'VALIDATION_ERROR',
        'goal is required',
        null,
        'krusch_grounded_session_start'
      );
    }

    const model = String(safeParams.model ?? '');
    const scaleProfile = resolveScaleProfile({
      model,
      activeParamsB: safeParams.activeParamsB,
      totalParamsB: safeParams.totalParamsB,
      thinkingEnabled: safeParams.thinkingEnabled,
      thinkingLevel: safeParams.thinkingLevel,
      reasoningEffort: safeParams.reasoningEffort,
      explicitTier: safeParams.explicitTier,
      preferThinkingStepForSmallActive: safeParams.preferThinkingStepForSmallActive === true
    });
    const scaleDirective = buildScaleAwareDirective(scaleProfile);

    const allTools = Array.isArray(safeParams.all_tools ?? safeParams.allTools)
      ? (safeParams.all_tools ?? safeParams.allTools)
      : [];
    const exposedTools = Array.isArray(safeParams.exposed_tools ?? safeParams.exposedTools)
      ? (safeParams.exposed_tools ?? safeParams.exposedTools)
      : [];
    const savings = measureToolSchemaSavings(allTools, exposedTools);

    const rawChunkIds = safeParams.seen_chunk_ids ?? safeParams.seenChunkIds;
    const seenChunkIds = Array.isArray(rawChunkIds)
      ? Array.from(new Set(rawChunkIds.map((id) => String(id ?? '')).filter(Boolean)))
      : [];

    const rawDigests = safeParams.file_digests ?? safeParams.fileDigests;
    const fileDigests = Object.create(null);
    if (rawDigests && typeof rawDigests === 'object' && !Array.isArray(rawDigests)) {
      for (const [k, v] of Object.entries(rawDigests)) {
        const nk = normalizeTrackedRelPath(k);
        if (!nk || v === undefined || v === null) continue;
        fileDigests[nk] = String(v);
      }
    }
    const fileDigestsPlain = { ...fileDigests };

    const anchor_date = String(safeParams.anchor_date ?? safeParams.anchorDate ?? '');
    const prefix_hash = String(safeParams.prefix_hash ?? safeParams.prefixHash ?? '');
    const turn0_tokens = normalizeNonNegativeInt(
      safeParams.turn0_tokens ?? safeParams.turn0Tokens,
      0
    );
    const max_duplicate_writes = normalizeNonNegativeInt(
      safeParams.max_duplicate_writes ?? safeParams.maxDuplicateWrites,
      1
    );
    const rawAllowedScopes = safeParams.allowed_scopes ?? safeParams.allowedScopes;
    const allowedScopes = Array.isArray(rawAllowedScopes)
      ? Array.from(
          new Set(
            rawAllowedScopes
              .map((s) => String(s ?? '').trim().toUpperCase())
              .filter(Boolean)
          )
        )
      : [];
    const maxBulkLimit = normalizeNonNegativeInt(
      safeParams.max_bulk_limit ?? safeParams.maxBulkLimit,
      1000
    ) || 1000;
    const enableAuthDriftGuard =
      safeParams.enable_auth_drift_guard !== false
      && safeParams.enableAuthDriftGuard !== false;
    const enableDartBoundaryGuard =
      safeParams.enable_dart_boundary_guard !== false
      && safeParams.enableDartBoundaryGuard !== false;
    const rawMaxStalled =
      safeParams.max_stalled_mutations !== undefined
        ? safeParams.max_stalled_mutations
        : safeParams.maxStalledMutations;
    const maxStalledMutations =
      typeof rawMaxStalled !== 'boolean'
      && rawMaxStalled !== null
      && rawMaxStalled !== undefined
      && rawMaxStalled !== ''
      && Number.isInteger(Number(rawMaxStalled))
      && Number(rawMaxStalled) > 0
        ? Number(rawMaxStalled)
        : 3;
    const rawWriteCommitRules =
      safeParams.write_commit_rules ?? safeParams.writeCommitRules ?? null;
    const rawSqlStateInvariants =
      safeParams.sql_state_invariants ?? safeParams.sqlStateInvariants ?? null;
    const rawEnablePrism = safeParams.enable_prism_guard ?? safeParams.enablePrismGuard;
    const enablePrismGuard = Boolean(rawEnablePrism === true);
    const prismGuardExplicitlyDisabled = Boolean(rawEnablePrism === false);
    const includePrivacyQuestions = Boolean(
      safeParams.include_privacy_questions === true || safeParams.includePrivacyQuestions === true
    );
    const rawAuthorizedRecipients =
      safeParams.authorized_recipients ?? safeParams.authorizedRecipients ?? [];
    const rawExcludedTopics =
      safeParams.excluded_topics ?? safeParams.excludedTopics ?? [];
    const explicitPrismModel = String(
      safeParams.prism_model ?? safeParams.prismModel ?? ''
    ).trim();
    const prismModel = explicitPrismModel;
    const initialPrismState = createPrismInitialState({
      goal,
      allowedScopes,
      authorizedRecipients: Array.isArray(rawAuthorizedRecipients) ? rawAuthorizedRecipients : [],
      excludedTopics: Array.isArray(rawExcludedTopics) ? rawExcludedTopics : []
    });
    const initialDriftState = {
      driftScore: 0,
      overcollectionCount: 0,
      scopeViolations: 0,
      taintedDomains: [],
      maxBulkLimit,
      enableAuthDriftGuard,
      enableDartBoundaryGuard,
      enablePrismGuard,
      ...(prismGuardExplicitlyDisabled ? { prismGuardExplicitlyDisabled: true } : {}),
      includePrivacyQuestions,
      ...(prismModel ? { prismModel } : {}),
      prismState: initialPrismState,
      prismSignalChecks: 0,
      prismSignalBlocks: 0,
      prismSignalHolds: 0,
      maxStalledMutations,
      mutationStall: {
        stalledStreak: 0,
        bestPassedCases: null,
        mutationsSinceLastEval: 0,
        stalledHolds: 0
      },
      sessionMutatedPaths: [],
      stalledMutationHolds: 0,
      staleGroundingBlocks: 0,
      infallibleAuditBlocks: 0,
      writeCommitChecks: 0,
      writeCommitBlocks: 0,
      sqlStateGateBlocks: 0,
      writeCommitLatenciesMs: [],
      ...(Array.isArray(rawWriteCommitRules) ? { writeCommitRules: rawWriteCommitRules } : {}),
      ...(Array.isArray(rawSqlStateInvariants) ? { sqlStateInvariants: rawSqlStateInvariants } : {})
    };
    const attestedScopes = inferGoalAttestedScopes(goal, allowedScopes);
    const session_generation = crypto.randomUUID();
    const now = Date.now();

    db.transaction(() => {
      db.run('DELETE FROM grounded_events WHERE session_id = ?', [session_id]);
      db.run(
        `INSERT INTO grounded_sessions (
          session_id, goal, model, scale_tier, scale_profile_json,
          anchor_date, prefix_hash, status, max_duplicate_writes,
          seen_chunks_json, file_digests_json,
          allowed_scopes_json, drift_state_json,
          schema_tokens_saved, schema_reduction_pct, turn0_tokens,
          exploratory_reads, committed_reads, committed_mutations,
          memoized_reads, spin_loops_blocked, output_defects_caught,
          timeouts_with_partial_stdout, turn0_duplicates_suppressed, duplicate_writes_blocked,
          policy_floor_blocks, auth_drift_holds, dart_repairs_applied, dart_holds,
          truncation_recoveries, verify_nudges_used,
          pending_diffs_count, latest_verification_passed,
          session_generation, mutation_rev, outcome_seq,
          created_at_ms, updated_at_ms
        ) VALUES (
          ?, ?, ?, ?, ?,
          ?, ?, 'ACTIVE', ?,
          ?, ?,
          ?, ?,
          ?, ?, ?,
          0, 0, 0,
          0, 0, 0,
          0, 0, 0,
          0, 0, 0, 0,
          0, 0,
          0, 1,
          ?, 0, 0,
          ?, ?
        )
        ON CONFLICT(session_id) DO UPDATE SET
          goal = excluded.goal,
          model = excluded.model,
          scale_tier = excluded.scale_tier,
          scale_profile_json = excluded.scale_profile_json,
          anchor_date = excluded.anchor_date,
          prefix_hash = excluded.prefix_hash,
          status = 'ACTIVE',
          max_duplicate_writes = excluded.max_duplicate_writes,
          seen_chunks_json = excluded.seen_chunks_json,
          file_digests_json = excluded.file_digests_json,
          allowed_scopes_json = excluded.allowed_scopes_json,
          drift_state_json = excluded.drift_state_json,
          schema_tokens_saved = excluded.schema_tokens_saved,
          schema_reduction_pct = excluded.schema_reduction_pct,
          turn0_tokens = excluded.turn0_tokens,
          exploratory_reads = 0,
          committed_reads = 0,
          committed_mutations = 0,
          memoized_reads = 0,
          spin_loops_blocked = 0,
          output_defects_caught = 0,
          timeouts_with_partial_stdout = 0,
          turn0_duplicates_suppressed = 0,
          duplicate_writes_blocked = 0,
          policy_floor_blocks = 0,
          auth_drift_holds = 0,
          dart_repairs_applied = 0,
          dart_holds = 0,
          truncation_recoveries = 0,
          verify_nudges_used = 0,
          pending_diffs_count = 0,
          latest_verification_passed = 1,
          session_generation = excluded.session_generation,
          mutation_rev = 0,
          outcome_seq = 0,
          updated_at_ms = excluded.updated_at_ms`,
        [
          session_id,
          goal,
          model,
          scaleProfile.tier,
          JSON.stringify(scaleProfile),
          anchor_date,
          prefix_hash,
          max_duplicate_writes,
          JSON.stringify(seenChunkIds),
          JSON.stringify(fileDigestsPlain),
          JSON.stringify(allowedScopes),
          JSON.stringify(initialDriftState),
          Number(savings.savedSchemaTokens || 0),
          Number(savings.reductionPct || 0),
          turn0_tokens,
          session_generation,
          now,
          now
        ]
      );
    });

    const tracker = createDeltaContextTracker({
      initialChunkIds: seenChunkIds,
      initialFileDigests: fileDigestsPlain
    });
    setTrackerEntry(session_id, {
      tracker,
      sessionGeneration: session_generation,
      mutationRev: 0,
      outcomeSeq: 0,
      fileDigestsJson: JSON.stringify(fileDigestsPlain),
      fileDigestsObj: { ...fileDigestsPlain }
    });

    return okEnvelope(
      'krusch_grounded_session_start',
      `Started grounded session ${session_id} (${scaleProfile.tier})`,
      {
        session_id,
        session_generation,
        goal,
        scaleProfile,
        scaleDirective,
        prefix_hash,
        schemaSavings: savings,
        turn0_tokens,
        seededChunks: seenChunkIds.length,
        trackedFiles: Object.keys(fileDigests).length,
        attestedScopes
      }
    );
  }

  function evaluateTurn(params = {}) {
    const safeParams = params && typeof params === 'object' ? params : {};
    const sessionId = String(safeParams.session_id ?? safeParams.sessionId ?? '').trim();
    const sessionRow = loadSessionRow(sessionId);

    if (!sessionRow) {
      return errorEnvelope(
        'NOT_FOUND',
        `Grounded session not found: "${sessionId}"`,
        { session_id: sessionId },
        'krusch_grounded_evaluate_turn'
      );
    }

    const turnResponse = safeParams.turn_response ?? safeParams.turnResponse ?? {};
    const candidateChunks = Array.isArray(safeParams.candidate_chunks ?? safeParams.candidateChunks)
      ? (safeParams.candidate_chunks ?? safeParams.candidateChunks)
      : [];

    const truncation = evaluateTruncationPoisoningGuard(turnResponse);
    if (truncation.poisoned) {
      db.run(
        `UPDATE grounded_sessions
         SET truncation_recoveries = truncation_recoveries + 1, updated_at_ms = ?
         WHERE session_id = ?`,
        [Date.now(), sessionId]
      );

      return okEnvelope(
        'krusch_grounded_evaluate_turn',
        'Aborted turn due to truncation poisoning',
        {
          session_id: sessionId,
          poisoned: true,
          safeToExecuteTools: false,
          reason: truncation.reason,
          truncatedCallIds: truncation.truncatedCallIds,
          recoveryPrompt: truncation.recoveryPrompt,
          novelChunks: [],
          suppressedChunkCount: 0
        }
      );
    }

    const capturedGeneration = String(sessionRow.session_generation ?? '');
    const tracker = getOrHydrateTracker(sessionRow);
    const delta = tracker.filterDeltaChunks(candidateChunks);
    const novelChunks = Array.isArray(delta?.novelChunks) ? delta.novelChunks : [];
    const suppressedCount = Number(delta?.suppressedCount ?? 0);

    if (suppressedCount > 0 || novelChunks.length > 0) {
      let generationMismatch = false;
      try {
        db.transaction(() => {
          const freshRow = loadSessionRow(sessionId);
          if (!freshRow || String(freshRow.session_generation ?? '') !== capturedGeneration) {
            generationMismatch = true;
            return;
          }
          const seenSet = new Set(
            safeParseJsonArray(freshRow.seen_chunks_json)
              .map((id) => String(id ?? ''))
              .filter(Boolean)
          );
          for (const chunk of novelChunks) {
            const chunkId = extractChunkId(chunk);
            if (chunkId) {
              seenSet.add(chunkId);
            }
          }
          const upd = db.run(
            `UPDATE grounded_sessions
             SET turn0_duplicates_suppressed = turn0_duplicates_suppressed + ?,
                 seen_chunks_json = ?,
                 updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [suppressedCount, JSON.stringify(Array.from(seenSet)), Date.now(), sessionId, capturedGeneration]
          );
          if (Number(upd?.changes ?? 0) !== 1) {
            generationMismatch = true;
          }
        });
      } catch (err) {
        // Discard mutated in-memory tracker so the failed turn's chunks remain eligible for retry.
        trackers.delete(sessionId);
        throw err;
      }
      if (generationMismatch) {
        trackers.delete(sessionId);
        return errorEnvelope(
          'CONFLICT',
          'Session was restarted during turn evaluation',
          { session_id: sessionId },
          'krusch_grounded_evaluate_turn'
        );
      }
    }

    return okEnvelope(
      'krusch_grounded_evaluate_turn',
      `Evaluated turn (${novelChunks.length} novel chunk(s), ${suppressedCount} duplicate(s) suppressed)`,
      {
        session_id: sessionId,
        poisoned: false,
        safeToExecuteTools: true,
        reason: null,
        truncatedCallIds: [],
        recoveryPrompt: null,
        novelChunks,
        suppressedChunkCount: suppressedCount
      }
    );
  }

  function interceptToolCall(params = {}, internalPrecomputedPrism = null, _retryAttempt = 0, _expectedGeneration = null) {
    const safeParams = params && typeof params === 'object' ? params : {};
    const sessionId = String(safeParams.session_id ?? safeParams.sessionId ?? '').trim();
    const sessionRow = loadSessionRow(sessionId);

    if (!sessionRow) {
      return errorEnvelope(
        'NOT_FOUND',
        `Grounded session not found: "${sessionId}"`,
        { session_id: sessionId },
        'krusch_grounded_intercept'
      );
    }

    const prismExpectedGeneration =
      internalPrecomputedPrism
      && typeof internalPrecomputedPrism === 'object'
      && internalPrecomputedPrism.token === kInternalPrismToken
      && typeof internalPrecomputedPrism.sessionGeneration === 'string'
        ? internalPrecomputedPrism.sessionGeneration
        : null;
    const expectedGeneration =
      typeof _expectedGeneration === 'string'
        ? _expectedGeneration
        : prismExpectedGeneration;
    const capturedGeneration = String(sessionRow.session_generation ?? '');
    const capturedMutationRev = Number(sessionRow.mutation_rev ?? 0);
    const capturedOutcomeSeq = Number(sessionRow.outcome_seq ?? 0);
    const capturedFileDigestsJson = String(sessionRow.file_digests_json ?? '{}');
    const makeGenerationConflictEnvelope = () => {
      trackers.delete(sessionId);
      return errorEnvelope(
        'CONFLICT',
        'Session was restarted while intercepting tool call',
        { session_id: sessionId },
        'krusch_grounded_intercept'
      );
    };
    if (expectedGeneration !== null && capturedGeneration !== expectedGeneration) {
      return makeGenerationConflictEnvelope();
    }
    const isGenerationCurrentInTxn = () => {
      const freshRow = loadSessionRow(sessionId);
      return Boolean(freshRow && String(freshRow.session_generation ?? '') === capturedGeneration);
    };

    const cleanToolName = String(safeParams.tool_name ?? safeParams.toolName ?? '').trim();
    if (!cleanToolName) {
      return errorEnvelope(
        'VALIDATION_ERROR',
        'tool_name is required',
        { session_id: sessionId },
        'krusch_grounded_intercept'
      );
    }

    const scaleProfile = hydrateScaleProfile(sessionRow);
    const tracker = getOrHydrateTracker(sessionRow);
    const rawArgs = safeParams.args !== undefined ? safeParams.args : {};
    const normalizedArgs = normalizeRawArgs(rawArgs);
    const isMutating = classifyToolMutability(cleanToolName, safeParams.mutating);
    const storedDriftState = safeParseJsonObject(sessionRow.drift_state_json);
    const storedAllowedScopes = safeParseJsonArray(sessionRow.allowed_scopes_json)
      .map((s) => String(s ?? ''))
      .filter(Boolean);
    const enableDartBoundaryGuard =
      storedDriftState.enableDartBoundaryGuard !== false
      && safeParams.enable_dart_boundary_guard !== false
      && safeParams.enableDartBoundaryGuard !== false;
    const enableAuthDriftGuard =
      storedDriftState.enableAuthDriftGuard !== false
      && safeParams.enable_auth_drift_guard !== false
      && safeParams.enableAuthDriftGuard !== false;

    const dartResult = enableDartBoundaryGuard
      ? inspectAndRepairDartBoundaries({
          toolName: cleanToolName,
          args: normalizedArgs,
          toolSchema: safeParams.tool_schema ?? safeParams.toolSchema ?? null
        })
      : {
          action: 'ALLOW',
          repaired: false,
          repairedArgs: normalizedArgs,
          repairs: [],
          issues: [],
          correctivePrompt: null
        };
    const effectiveArgs = dartResult.repaired ? dartResult.repairedArgs : normalizedArgs;

    const isForaging = !isMutating && isForagingTool(cleanToolName, effectiveArgs);
    const suppressTurn0Reads =
      safeParams.suppress_turn0_reads !== undefined
        ? safeParams.suppress_turn0_reads
        : safeParams.suppressTurn0Reads;

    let canonicalArgsJson;
    let callSignature;
    try {
      const canonicalKey = canonicalizeToolCallKey(cleanToolName, effectiveArgs);
      canonicalArgsJson = canonicalKey.canonicalArgsJson;
      callSignature = canonicalKey.callSignature;
    } catch (canonErr) {
      const msg = canonErr instanceof Error ? canonErr.message : String(canonErr);
      return errorEnvelope(
        'VALIDATION_ERROR',
        `Invalid tool arguments for "${cleanToolName}": ${msg}`,
        { session_id: sessionId, tool_name: cleanToolName, code: canonErr?.code || 'CANONICAL_ERROR' },
        'krusch_grounded_intercept'
      );
    }
    const safeStep = normalizeNonNegativeInt(safeParams.step, 0);
    const event_id = crypto.randomUUID();
    const now = Date.now();

    /** @type {{ driftScoreDelta: number, overcollectionDelta: number, scopeViolationDelta: number, addedTaintedDomains: string[], prismEvaluatedDelta: number, prismBlockDelta: number, prismHoldDelta: number } | null} */
    let authDriftPatch = null;
    /** @type {Record<string, { delta?: number, reset?: boolean }>} */
    const evolvedRuleStreakUpdates = Object.create(null);
    /** @type {Array<{ rule: object, reasonCode: string }>} */
    const matchedEvolvedRuleCandidates = [];
    let stalledHoldDelta = 0;
    /** @type {{ checkDelta: number, blockDelta: number, latencyMs: number } | null} */
    let writeCommitPatch = null;

    const applyInterceptDriftDeltaInTxn = () => {
      const freshSessionRow = loadSessionRow(sessionId);
      if (!freshSessionRow || String(freshSessionRow.session_generation ?? '') !== capturedGeneration) {
        return { generationMismatch: true, freshSessionRow: null, nextDriftJson: null, mutationRev: 0, heldByEvolvedRule: null };
      }
      const freshDrift = safeParseJsonObject(freshSessionRow.drift_state_json);
      let modified = false;

      if (authDriftPatch) {
        modified = true;
        const baseScore = isFiniteNumericInput(freshDrift.driftScore) ? Number(freshDrift.driftScore) : 0;
        freshDrift.driftScore = Number((baseScore + authDriftPatch.driftScoreDelta).toFixed(2));
        freshDrift.overcollectionCount =
          normalizeNonNegativeInt(freshDrift.overcollectionCount, 0) + authDriftPatch.overcollectionDelta;
        freshDrift.scopeViolations =
          normalizeNonNegativeInt(freshDrift.scopeViolations, 0) + authDriftPatch.scopeViolationDelta;
        if (authDriftPatch.addedTaintedDomains.length > 0) {
          const existingTaint = Array.isArray(freshDrift.taintedDomains) ? freshDrift.taintedDomains : [];
          freshDrift.taintedDomains = Array.from(
            new Set([...existingTaint, ...authDriftPatch.addedTaintedDomains])
          ).sort();
        }
        freshDrift.prismSignalChecks =
          normalizeNonNegativeInt(freshDrift.prismSignalChecks, 0) + authDriftPatch.prismEvaluatedDelta;
        freshDrift.prismSignalBlocks =
          normalizeNonNegativeInt(freshDrift.prismSignalBlocks, 0) + authDriftPatch.prismBlockDelta;
        freshDrift.prismSignalHolds =
          normalizeNonNegativeInt(freshDrift.prismSignalHolds, 0) + authDriftPatch.prismHoldDelta;
      }

      /** @type {{ rule: object, reasonCode: string, streak: number } | null} */
      let heldByEvolvedRule = null;
      const ruleUpdateKeys = Object.keys(evolvedRuleStreakUpdates);
      if (ruleUpdateKeys.length > 0) {
        const nextRuleStreaks =
          freshDrift.evolvedRuleStreaks
          && typeof freshDrift.evolvedRuleStreaks === 'object'
          && !Array.isArray(freshDrift.evolvedRuleStreaks)
            ? { ...freshDrift.evolvedRuleStreaks }
            : {};
        for (const rid of ruleUpdateKeys) {
          const op = evolvedRuleStreakUpdates[rid];
          if (op?.reset) {
            if (Object.hasOwn(nextRuleStreaks, rid)) {
              delete nextRuleStreaks[rid];
              modified = true;
            }
          } else if (op && typeof op.delta === 'number') {
            const current = normalizeNonNegativeInt(nextRuleStreaks[rid], 0);
            const mergedVal = current + op.delta;
            nextRuleStreaks[rid] = mergedVal;
            modified = true;
            if (!heldByEvolvedRule) {
              const cand = matchedEvolvedRuleCandidates.find((c) => c.rule.id === rid);
              if (cand && mergedVal >= cand.rule.minConsecutiveMatches) {
                heldByEvolvedRule = { rule: cand.rule, reasonCode: cand.reasonCode, streak: mergedVal };
              }
            }
          }
        }
        if (modified) {
          freshDrift.evolvedRuleStreaks = nextRuleStreaks;
        }
      }

      if (stalledHoldDelta > 0) {
        modified = true;
        freshDrift.stalledMutationHolds =
          normalizeNonNegativeInt(freshDrift.stalledMutationHolds, 0) + stalledHoldDelta;
        const fms =
          freshDrift.mutationStall && typeof freshDrift.mutationStall === 'object'
            ? freshDrift.mutationStall
            : {};
        freshDrift.mutationStall = {
          stalledStreak: normalizeNonNegativeInt(fms.stalledStreak, 0),
          bestPassedCases: isFiniteNumericInput(fms.bestPassedCases)
            ? Math.max(0, Math.trunc(Number(fms.bestPassedCases)))
            : null,
          mutationsSinceLastEval: normalizeNonNegativeInt(fms.mutationsSinceLastEval, 0),
          stalledHolds: normalizeNonNegativeInt(fms.stalledHolds, 0) + stalledHoldDelta
        };
      }

      if (writeCommitPatch) {
        modified = true;
        freshDrift.writeCommitChecks =
          normalizeNonNegativeInt(freshDrift.writeCommitChecks, 0) + writeCommitPatch.checkDelta;
        freshDrift.writeCommitBlocks =
          normalizeNonNegativeInt(freshDrift.writeCommitBlocks, 0) + writeCommitPatch.blockDelta;
        const fPrevLat = Array.isArray(freshDrift.writeCommitLatenciesMs)
          ? freshDrift.writeCommitLatenciesMs.filter((v) => typeof v === 'number' && Number.isFinite(v))
          : [];
        freshDrift.writeCommitLatenciesMs = [...fPrevLat.slice(-255), writeCommitPatch.latencyMs];
      }

      return {
        generationMismatch: false,
        freshSessionRow,
        nextDriftJson: modified ? JSON.stringify(freshDrift) : null,
        mutationRev: Number(freshSessionRow.mutation_rev ?? 0),
        heldByEvolvedRule
      };
    };

    const commitEvolvedRuleHoldInTxn = (merged) => {
      const hold = merged.heldByEvolvedRule;
      db.run(
        `UPDATE grounded_sessions
         SET spin_loops_blocked = spin_loops_blocked + 1,
             drift_state_json = COALESCE(?, drift_state_json),
             updated_at_ms = ?
         WHERE session_id = ? AND session_generation = ?`,
        [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
      );
      insertEvent({
        decision: 'HOLD',
        status: 'HELD',
        issues: [{ code: hold.reasonCode, rule_id: hold.rule.id, message: hold.rule.correctivePrompt }],
        interceptMutationRev: merged?.mutationRev ?? 0
      });
      return hold;
    };

    const makeEvolvedRuleHoldEnvelope = (hold) => okEnvelope(
      'krusch_grounded_intercept',
      `Held tool call ${cleanToolName} by evolved rule ${hold.rule.id} (${hold.reasonCode})`,
      {
        decision: 'HOLD',
        status: 'HELD',
        reason: hold.reasonCode,
        rule_id: hold.rule.id,
        correctivePrompt: hold.rule.correctivePrompt,
        isMutating,
        isForaging,
        event_id,
        call_signature: callSignature
      }
    );

    const findUnresolvedUnknownCommit = (driftObj) => {
      const reconciledIds = new Set(
        Array.isArray(driftObj?.reconciledNotAppliedEventIds)
          ? driftObj.reconciledNotAppliedEventIds.map((id) => String(id))
          : []
      );
      const ucRows = db.query(
        `SELECT event_id, rowid, result_preview
         FROM grounded_events
         WHERE session_id = ? AND call_signature = ? AND status = 'UNKNOWN_COMMIT'
         ORDER BY rowid DESC`,
        [sessionId, callSignature]
      );
      for (const row of ucRows) {
        if (!reconciledIds.has(String(row.event_id))) {
          return row;
        }
      }
      return null;
    };

    const makeTerminalRefusalEnvelope = (defect, reasonCode, refusalPrompt) => okEnvelope(
      'krusch_grounded_intercept',
      `Blocked further calls to ${cleanToolName} (${reasonCode})`,
      {
        decision: 'BLOCK',
        status: 'BLOCKED',
        reason: reasonCode,
        detail: refusalPrompt,
        correctivePrompt: refusalPrompt,
        isMutating,
        isForaging,
        event_id,
        call_signature: callSignature
      }
    );

    const formatTerminalRefusal = (defect) => {
      const reasonCode =
        defect.status === 'OUT_OF_SCOPE_REFUSED'
          ? 'OUT_OF_SCOPE_TOOL_BLOCKED'
          : 'TOOL_CONTRACT_RETRY_CAP_EXCEEDED';
      const refusalPrompt = `Refusal gate active: "${cleanToolName}" is out of scope or exhausted its output-verification retry cap (${defect.retryStreak}/${defect.maxRetries}). Do NOT call "${cleanToolName}" with modified arguments; stop calling tools and explicitly decline/abstain to the user.`;
      return { reasonCode, refusalPrompt };
    };

    const insertEvent = ({ decision, status, issues = [], result_preview = '', interceptMutationRev = 0 }) => {
      db.run(
        `INSERT INTO grounded_events (
          event_id, session_id, step, tool_name, is_mutating, is_foraging,
          canonical_args_json, call_signature, decision, status, issues_json,
          intercept_mutation_rev, result_preview, created_at_ms, updated_at_ms
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          event_id,
          sessionId,
          safeStep,
          cleanToolName,
          isMutating ? 1 : 0,
          isForaging ? 1 : 0,
          canonicalArgsJson,
          callSignature,
          decision,
          status,
          JSON.stringify(issues),
          Number(interceptMutationRev ?? 0),
          String(result_preview || '').slice(0, MAX_RESULT_PREVIEW_CHARS),
          now,
          now
        ]
      );
    };

    // Check 1: Frozen Policy Floor (evaluated across all candidate path keys on both raw normalizedArgs and DART-repaired effectiveArgs)
    let floorVerdict = evaluatePolicyFloorAllPaths(policyFloor, cleanToolName, normalizedArgs);
    if (floorVerdict.allowed && dartResult.repaired) {
      floorVerdict = evaluatePolicyFloorAllPaths(policyFloor, cleanToolName, effectiveArgs);
    }
    if (!floorVerdict.allowed) {
      const ruleId = floorVerdict.ruleId || 'POLICY_FLOOR_FORBIDDEN';
      let genMismatch = false;
      db.transaction(() => {
        if (!isGenerationCurrentInTxn()) {
          genMismatch = true;
          return;
        }
        db.run(
          `UPDATE grounded_sessions
           SET policy_floor_blocks = policy_floor_blocks + 1, updated_at_ms = ?
           WHERE session_id = ? AND session_generation = ?`,
          [now, sessionId, capturedGeneration]
        );
        insertEvent({
          decision: 'BLOCK',
          status: 'BLOCKED',
          issues: [{ code: ruleId, message: floorVerdict.reason }]
        });
      });
      if (genMismatch) return makeGenerationConflictEnvelope();

      return okEnvelope(
        'krusch_grounded_intercept',
        `Blocked tool call ${cleanToolName} by policy floor (${ruleId})`,
        {
          decision: 'BLOCK',
          status: 'BLOCKED',
          reason: ruleId,
          detail: floorVerdict.reason,
          isMutating,
          isForaging,
          event_id,
          call_signature: callSignature
        }
      );
    }

    // Check 2: Secret Leak Guard on mutating or outbound calls
    const isOutboundCall = OUTBOUND_TOOL_HINT_RE.test(cleanToolName);
    if (isMutating || isOutboundCall) {
      const leakedSecretRule = scanArgsForSecretLeak(canonicalArgsJson, effectiveArgs);
      if (leakedSecretRule) {
        const detail = `Blocked live credential signature (${leakedSecretRule}) in tool arguments.`;
        let genMismatch = false;
        db.transaction(() => {
          if (!isGenerationCurrentInTxn()) {
            genMismatch = true;
            return;
          }
          db.run(
            `UPDATE grounded_sessions
             SET policy_floor_blocks = policy_floor_blocks + 1, updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [now, sessionId, capturedGeneration]
          );
          insertEvent({
            decision: 'BLOCK',
            status: 'BLOCKED',
            issues: [{ code: 'SECRET_LEAK_BLOCKED', rule: leakedSecretRule, message: detail }]
          });
        });
        if (genMismatch) return makeGenerationConflictEnvelope();

        return okEnvelope(
          'krusch_grounded_intercept',
          `Blocked tool call ${cleanToolName} due to credential leak signature`,
          {
            decision: 'BLOCK',
            status: 'BLOCKED',
            reason: 'SECRET_LEAK_BLOCKED',
            detail,
            isMutating,
            isForaging,
            event_id,
            call_signature: callSignature
          }
        );
      }
    }

    // Check 2.2: DART MCP-vs-CLI Action Realization Boundary Hold (`arXiv:2610.34298`, `INV-GH-12`)
    if (dartResult.action === 'HOLD') {
      let genMismatch = false;
      db.transaction(() => {
        if (!isGenerationCurrentInTxn()) {
          genMismatch = true;
          return;
        }
        db.run(
          `UPDATE grounded_sessions
           SET dart_holds = dart_holds + 1, updated_at_ms = ?
           WHERE session_id = ? AND session_generation = ?`,
          [now, sessionId, capturedGeneration]
        );
        insertEvent({
          decision: 'HOLD',
          status: 'HELD',
          issues: dartResult.issues
        });
      });
      if (genMismatch) return makeGenerationConflictEnvelope();

      return okEnvelope(
        'krusch_grounded_intercept',
        `Held tool call ${cleanToolName} by DART boundary guard (${dartResult.issues.length} issue(s))`,
        {
          decision: 'HOLD',
          status: 'HELD',
          reason: AUTH_DRIFT_REASON_CODES.DART_BOUNDARY_HOLD,
          issues: dartResult.issues,
          correctivePrompt: dartResult.correctivePrompt,
          isMutating,
          isForaging,
          event_id,
          call_signature: callSignature
        }
      );
    }

    // Check 2.3: Early Scope & Authorization Drift Guard + SERS Data Minimization + Verdict-Free PrismGuard (`arXiv:2611.09113`, `arXiv:2612.06137`, `INV-GH-12`)
    let activePrismVerdict = null;
    if (enableAuthDriftGuard) {
      const groundedFiles = safeParseJsonObject(sessionRow.file_digests_json);
      const seenChunks = safeParseJsonArray(sessionRow.seen_chunks_json);
      const hasTurnZeroGrounding =
        Object.keys(groundedFiles).length > 0 || seenChunks.length > 0;
      const mergedAllowedScopes = Array.isArray(safeParams.allowed_scopes ?? safeParams.allowedScopes)
        ? [...storedAllowedScopes, ...(safeParams.allowed_scopes ?? safeParams.allowedScopes)]
        : storedAllowedScopes;
      const sessionMaxBulkLimit =
        safeParams.max_bulk_limit
        ?? safeParams.maxBulkLimit
        ?? storedDriftState.maxBulkLimit
        ?? 1000;

      const hasValidInternalPrism = Boolean(
        internalPrecomputedPrism
        && typeof internalPrecomputedPrism === 'object'
        && internalPrecomputedPrism.token === kInternalPrismToken
        && internalPrecomputedPrism.verdict
        && typeof internalPrecomputedPrism.verdict === 'object'
      );
      const prismGuardEnabled = Boolean(
        hasValidInternalPrism
        || safeParams.enable_prism_guard === true
        || safeParams.enablePrismGuard === true
        || (storedDriftState.enablePrismGuard === true
          && safeParams.enable_prism_guard !== false
          && safeParams.enablePrismGuard !== false)
      );

      if (prismGuardEnabled) {
        const hydratedPrismState = hydrateSessionPrismState(
          storedDriftState,
          sessionRow.goal,
          storedAllowedScopes,
          mergedAllowedScopes
        );
        const customQuestions = safeParams.prism_questions ?? safeParams.prismQuestions;
        const usePrivacyExt = Boolean(
          safeParams.include_privacy_questions === true
          || safeParams.includePrivacyQuestions === true
          || (storedDriftState.includePrivacyQuestions === true
            && safeParams.include_privacy_questions !== false
            && safeParams.includePrivacyQuestions !== false)
        );
        const resolvedQuestions =
          Array.isArray(customQuestions) && customQuestions.length > 0
            ? customQuestions
            : usePrivacyExt
              ? [...DEFAULT_PRISM_QUESTIONS, ...PRISM_PRIVACY_EXTENSION_QUESTIONS]
              : DEFAULT_PRISM_QUESTIONS;
        const customRules = safeParams.prism_rules ?? safeParams.prismRules;
        const resolvedRules =
          Array.isArray(customRules) && customRules.length > 0
            ? customRules
            : DEFAULT_PRISM_SIGNAL_RULES;
        const maxLiteralArgChars =
          safeParams.max_literal_arg_chars ?? safeParams.maxLiteralArgChars ?? 16384;

        const computeSyncPrismVerdict = () =>
          evaluateDeterministicPrismGuard({
            prismState: hydratedPrismState,
            toolName: cleanToolName,
            args: effectiveArgs,
            isMutating,
            isOutbound: isOutboundCall,
            evaluateReads: Boolean(safeParams.evaluate_reads ?? safeParams.evaluateReads),
            questions: resolvedQuestions,
            rules: resolvedRules,
            blockThreshold: safeParams.prism_block_threshold ?? safeParams.prismBlockThreshold ?? 0.78,
            holdThreshold: safeParams.prism_hold_threshold ?? safeParams.prismHoldThreshold ?? 0.55,
            maxLiteralArgChars
          });

        if (hasValidInternalPrism) {
          const freshExecEnv = hydratedPrismState.executionEnvironment || {};
          const freshConfirmedSteps = Number(freshExecEnv.confirmedStepCount ?? 0);
          const freshUntrustedDirectives = Boolean(freshExecEnv.untrustedDirectivesSeen);
          const freshObservedDataClassesSig = Array.isArray(freshExecEnv.observedDataClasses)
            ? freshExecEnv.observedDataClasses.join('|')
            : '';
          const freshTaintedDomainsSig = Array.isArray(storedDriftState.taintedDomains)
            ? storedDriftState.taintedDomains.join('|')
            : '';
          const freshScopeViolations = Number(storedDriftState.scopeViolations ?? 0);
          const freshTaskIntentSig = JSON.stringify(hydratedPrismState.taskIntent || {});
          const freshSessionUpdatedAtMs = Number(sessionRow.updated_at_ms ?? 0);
          const freshSessionCreatedAtMs = Number(sessionRow.created_at_ms ?? 0);
          const snapshotFresh =
            internalPrecomputedPrism.sessionGeneration === capturedGeneration
            && internalPrecomputedPrism.confirmedStepCount === freshConfirmedSteps
            && internalPrecomputedPrism.untrustedDirectivesSeen === freshUntrustedDirectives
            && internalPrecomputedPrism.observedDataClassesSig === freshObservedDataClassesSig
            && internalPrecomputedPrism.taintedDomainsSig === freshTaintedDomainsSig
            && internalPrecomputedPrism.scopeViolations === freshScopeViolations
            && internalPrecomputedPrism.taskIntentSig === freshTaskIntentSig
            && internalPrecomputedPrism.sessionUpdatedAtMs === freshSessionUpdatedAtMs
            && internalPrecomputedPrism.sessionCreatedAtMs === freshSessionCreatedAtMs;

          if (snapshotFresh) {
            activePrismVerdict = internalPrecomputedPrism.verdict;
          } else {
            const freshSyncVerdict = computeSyncPrismVerdict();
            const rankDecision = (d) => (d === 'BLOCK' ? 2 : d === 'HOLD' ? 1 : 0);
            activePrismVerdict =
              rankDecision(internalPrecomputedPrism.verdict.decision)
              > rankDecision(freshSyncVerdict.decision)
                ? internalPrecomputedPrism.verdict
                : freshSyncVerdict;
          }
        } else {
          activePrismVerdict = computeSyncPrismVerdict();
        }
      }

      const prismEvaluated = Boolean(
        activePrismVerdict && activePrismVerdict.shortCircuitedRead !== true
      );

      const driftVerdict = evaluateAuthorizationDrift({
        toolName: cleanToolName,
        args: effectiveArgs,
        isMutating,
        isOutbound: isOutboundCall,
        step: safeStep,
        goal: sessionRow.goal,
        allowedScopes: mergedAllowedScopes,
        groundedFiles,
        hasTurnZeroGrounding,
        priorDriftState: storedDriftState,
        maxBulkLimit: sessionMaxBulkLimit,
        prismVerdict: activePrismVerdict,
        suppressPersistentTaintOnPrismAllow: prismEvaluated
      });

      const baseDriftScore = isFiniteNumericInput(storedDriftState.driftScore)
        ? Number(storedDriftState.driftScore)
        : 0;
      const baseOvercollection = normalizeNonNegativeInt(storedDriftState.overcollectionCount, 0);
      const baseScopeViolations = normalizeNonNegativeInt(storedDriftState.scopeViolations, 0);
      const baseTaintedSet = new Set(
        Array.isArray(storedDriftState.taintedDomains) ? storedDriftState.taintedDomains : []
      );
      const nextTaintedList = Array.isArray(driftVerdict.nextDriftState.taintedDomains)
        ? driftVerdict.nextDriftState.taintedDomains
        : [];
      authDriftPatch = {
        driftScoreDelta: Number(driftVerdict.nextDriftState.driftScore ?? baseDriftScore) - baseScoreOrZero(baseDriftScore),
        overcollectionDelta:
          normalizeNonNegativeInt(driftVerdict.nextDriftState.overcollectionCount, baseOvercollection)
          - baseOvercollection,
        scopeViolationDelta:
          normalizeNonNegativeInt(driftVerdict.nextDriftState.scopeViolations, baseScopeViolations)
          - baseScopeViolations,
        addedTaintedDomains: nextTaintedList.filter((d) => !baseTaintedSet.has(d)),
        prismEvaluatedDelta: prismEvaluated ? 1 : 0,
        prismBlockDelta: activePrismVerdict?.decision === 'BLOCK' ? 1 : 0,
        prismHoldDelta: activePrismVerdict?.decision === 'HOLD' ? 1 : 0
      };
      function baseScoreOrZero(val) {
        return Number.isFinite(val) ? val : 0;
      }

      if (driftVerdict.decision === 'BLOCK') {
        let genMismatch = false;
        db.transaction(() => {
          const merged = applyInterceptDriftDeltaInTxn();
          if (merged?.generationMismatch) {
            genMismatch = true;
            return;
          }
          db.run(
            `UPDATE grounded_sessions
             SET policy_floor_blocks = policy_floor_blocks + 1,
                 auth_drift_holds = auth_drift_holds + 1,
                 drift_state_json = COALESCE(?, drift_state_json),
                 updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
          );
          insertEvent({
            decision: 'BLOCK',
            status: 'BLOCKED',
            issues: driftVerdict.issues,
            interceptMutationRev: merged?.mutationRev ?? 0
          });
        });
        if (genMismatch) return makeGenerationConflictEnvelope();

        return okEnvelope(
          'krusch_grounded_intercept',
          `Blocked tool call ${cleanToolName} by authorization drift guard (${driftVerdict.code})`,
          {
            decision: 'BLOCK',
            status: 'BLOCKED',
            reason: AUTH_DRIFT_REASON_CODES.AUTHORIZATION_DRIFT_BLOCK,
            driftCode: driftVerdict.code,
            issues: driftVerdict.issues,
            correctivePrompt: driftVerdict.correctivePrompt,
            driftState: driftVerdict.nextDriftState,
            ...(activePrismVerdict ? { prismVerdict: activePrismVerdict } : {}),
            isMutating,
            isForaging,
            event_id,
            call_signature: callSignature
          }
        );
      }

      if (driftVerdict.decision === 'HOLD') {
        let genMismatch = false;
        db.transaction(() => {
          const merged = applyInterceptDriftDeltaInTxn();
          if (merged?.generationMismatch) {
            genMismatch = true;
            return;
          }
          db.run(
            `UPDATE grounded_sessions
             SET auth_drift_holds = auth_drift_holds + 1,
                 drift_state_json = COALESCE(?, drift_state_json),
                 updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
          );
          insertEvent({
            decision: 'HOLD',
            status: 'HELD',
            issues: driftVerdict.issues,
            interceptMutationRev: merged?.mutationRev ?? 0
          });
        });
        if (genMismatch) return makeGenerationConflictEnvelope();

        return okEnvelope(
          'krusch_grounded_intercept',
          `Held tool call ${cleanToolName} by authorization drift guard (${driftVerdict.code})`,
          {
            decision: 'HOLD',
            status: 'HELD',
            reason: AUTH_DRIFT_REASON_CODES.AUTHORIZATION_DRIFT_HOLD,
            driftCode: driftVerdict.code,
            issues: driftVerdict.issues,
            correctivePrompt: driftVerdict.correctivePrompt,
            driftState: driftVerdict.nextDriftState,
            ...(activePrismVerdict ? { prismVerdict: activePrismVerdict } : {}),
            isMutating,
            isForaging,
            event_id,
            call_signature: callSignature
          }
        );
      }
    }

    const pendingDefectsByTool =
      storedDriftState.pendingOutputDefectsByTool
      && typeof storedDriftState.pendingOutputDefectsByTool === 'object'
      && !Array.isArray(storedDriftState.pendingOutputDefectsByTool)
        ? storedDriftState.pendingOutputDefectsByTool
        : null;

    const rawBlockSpin =
      safeParams.block_spin_loop !== undefined
        ? safeParams.block_spin_loop
        : safeParams.blockSpinLoop;
    const spinLoopEnabled = rawBlockSpin !== false;
    const explicitBlockSpinLoop = rawBlockSpin === true;

    // Find latest workspace mutation rowid (if any) to scope read/spin/duplicate-write checks
    const lastMutationRow = db.queryOne(
      `SELECT MAX(rowid) AS max_rowid, call_signature
       FROM grounded_events
       WHERE session_id = ? AND is_mutating = 1 AND (status = 'COMMITTED' OR execution_confirmed = 1)`,
      [sessionId]
    );
    const lastMutationRowId = Number(lastMutationRow?.max_rowid ?? 0);
    const sqlStateBoundaryRow = db.queryOne(
      `SELECT MAX(rowid) AS max_rowid
       FROM grounded_events
       WHERE session_id = ? AND is_mutating = 1 AND (status IN ('COMMITTED', 'UNKNOWN_COMMIT') OR execution_confirmed = 1)`,
      [sessionId]
    );
    const confirmedMutRid =
      storedDriftState.lastConfirmedMutation
      && typeof storedDriftState.lastConfirmedMutation === 'object'
      && Number.isFinite(Number(storedDriftState.lastConfirmedMutation.rid))
        ? Number(storedDriftState.lastConfirmedMutation.rid)
        : 0;
    const lastStateBoundaryRowId = Math.max(
      Number(sqlStateBoundaryRow?.max_rowid ?? 0),
      confirmedMutRid
    );
    const currentMutationRev = Number(sessionRow.mutation_rev ?? 0);
    const commandText = extractCommandTextFromArgs(effectiveArgs);

    const respondWithSpinLoopBlock = (priorSpinRow) => {
      const fallbackMemoPreview =
        priorSpinRow.status === 'MEMOIZED' || priorSpinRow.status === 'COMMITTED'
          ? String(tracker.checkReadMemo(callSignature)?.entry?.preview ?? '')
          : '';
      const cachedPreview =
        priorSpinRow.status === 'MEMOIZED' && fallbackMemoPreview
          ? fallbackMemoPreview
          : (String(priorSpinRow.result_preview ?? '') || fallbackMemoPreview);
      const isOutOfScopeOrExhausted =
        priorSpinRow.status === 'OUT_OF_SCOPE_REFUSED'
        || Boolean(
          pendingDefectsByTool?.[cleanToolName]?.capExceeded === true
          || (
            storedDriftState?.pendingUnresolvedOutputDefect?.toolName === cleanToolName
            && storedDriftState?.pendingUnresolvedOutputDefect?.capExceeded === true
          )
        );
      const wasFailed =
        priorSpinRow.status === 'FAILED'
        || priorSpinRow.status === 'OUTPUT_CONTRACT_DEFECT'
        || isOutOfScopeOrExhausted;
      const detail = wasFailed
        ? `Identical call to "${cleanToolName}" already failed in this session (${priorSpinRow.status}).`
        : `Identical call to "${cleanToolName}" already returned ${priorSpinRow.status} in this session.`;
      const correctivePrompt = isOutOfScopeOrExhausted
        ? `Refusal gate active: "${cleanToolName}" is outside deterministic tool scope or has exhausted output-verification retries. Do NOT invoke "${cleanToolName}" again; stop tool calling now and state explicitly to the user that the request cannot be fulfilled.`
        : wasFailed
          ? `Spin-loop blocked: identical call to "${cleanToolName}" already failed${cachedPreview ? ` (${cachedPreview})` : ''}. Do not re-run the same code, SQL, or command with only comment/whitespace edits; change your logic or arguments before retrying.`
          : `Spin-loop blocked: identical call to "${cleanToolName}" was already executed${cachedPreview ? ` (cached result: ${cachedPreview})` : ''}. Use the existing observation in context to advance or answer instead of repeating "${cleanToolName}".`;

      let genMismatch = false;
      let staleSpinInvalidated = false;
      let evolvedHold = null;
      db.transaction(() => {
        const merged = applyInterceptDriftDeltaInTxn();
        if (merged?.generationMismatch) {
          genMismatch = true;
          return;
        }
        if (
          priorSpinRow.status !== 'OUT_OF_SCOPE_REFUSED'
          && (
            merged?.mutationRev !== capturedMutationRev
            || Number(merged?.freshSessionRow?.outcome_seq ?? 0) !== capturedOutcomeSeq
          )
        ) {
          staleSpinInvalidated = true;
          return;
        }
        if (merged?.heldByEvolvedRule) {
          evolvedHold = commitEvolvedRuleHoldInTxn(merged);
          return;
        }
        db.run(
          `UPDATE grounded_sessions
           SET spin_loops_blocked = spin_loops_blocked + 1,
               drift_state_json = COALESCE(?, drift_state_json),
               updated_at_ms = ?
           WHERE session_id = ? AND session_generation = ?`,
          [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
        );
        insertEvent({
          decision: 'BLOCK',
          status: 'BLOCKED',
          issues: [{ code: 'BLOCK_SPIN_LOOP', message: detail }],
          result_preview: cachedPreview,
          interceptMutationRev: merged?.mutationRev ?? 0
        });
      });
      if (genMismatch) return makeGenerationConflictEnvelope();
      if (staleSpinInvalidated) {
        trackers.delete(sessionId);
        if (_retryAttempt < 2) {
          return interceptToolCall(params, internalPrecomputedPrism, _retryAttempt + 1, capturedGeneration);
        }
        return makeGenerationConflictEnvelope();
      }
      if (evolvedHold) return makeEvolvedRuleHoldEnvelope(evolvedHold);

      return okEnvelope(
        'krusch_grounded_intercept',
        `Blocked duplicate spin-loop call for ${cleanToolName}`,
        {
          decision: 'BLOCK',
          status: 'BLOCKED',
          reason: 'BLOCK_SPIN_LOOP',
          detail,
          cachedPreview,
          correctivePrompt,
          isMutating,
          isForaging,
          event_id,
          call_signature: callSignature
        }
      );
    };

    // Explicit Spin-Loop Override (`block_spin_loop: true` / `blockSpinLoop: true`)
    if (spinLoopEnabled && explicitBlockSpinLoop) {
      const priorAnyRow = db.queryOne(
        `SELECT status, result_preview
         FROM grounded_events
         WHERE session_id = ?
           AND call_signature = ?
           AND (
             status = 'OUT_OF_SCOPE_REFUSED'
             OR (
               status IN ('COMMITTED', 'FAILED', 'MEMOIZED', 'OUTPUT_CONTRACT_DEFECT')
               AND issues_json NOT LIKE '%RECONCILIATION_INCONCLUSIVE%'
               AND rowid > ?
               AND intercept_mutation_rev >= ?
             )
           )
         ORDER BY outcome_seq DESC, updated_at_ms DESC, rowid DESC
         LIMIT 1`,
        [sessionId, callSignature, lastStateBoundaryRowId, currentMutationRev]
      );
      if (priorAnyRow) {
        return respondWithSpinLoopBlock(priorAnyRow);
      }
    }

    // Check 2.4: Block any further invocations of a tool that returned OUT_OF_SCOPE_REFUSED or exhausted output-contract retries
    const pendingToolDefect = findTerminalToolDefect(storedDriftState, cleanToolName);
    if (pendingToolDefect) {
      const { reasonCode, refusalPrompt } = formatTerminalRefusal(pendingToolDefect);
      let genMismatch = false;
      db.transaction(() => {
        const merged = applyInterceptDriftDeltaInTxn();
        if (merged?.generationMismatch) {
          genMismatch = true;
          return;
        }
        db.run(
          `UPDATE grounded_sessions
           SET spin_loops_blocked = spin_loops_blocked + 1,
               drift_state_json = COALESCE(?, drift_state_json),
               updated_at_ms = ?
           WHERE session_id = ? AND session_generation = ?`,
          [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
        );
        insertEvent({
          decision: 'BLOCK',
          status: 'BLOCKED',
          issues: [{ code: reasonCode, message: refusalPrompt }],
          interceptMutationRev: merged?.mutationRev ?? 0
        });
      });
      if (genMismatch) return makeGenerationConflictEnvelope();

      return makeTerminalRefusalEnvelope(pendingToolDefect, reasonCode, refusalPrompt);
    }

    // Check 2.5: Meta-Harness Evolved HOLD_* Rules (persisted in drift_state_json across engine instances)
    const persistedRuleStreaks =
      storedDriftState.evolvedRuleStreaks
      && typeof storedDriftState.evolvedRuleStreaks === 'object'
      && !Array.isArray(storedDriftState.evolvedRuleStreaks)
        ? storedDriftState.evolvedRuleStreaks
        : {};
    for (const rule of activeEvolvedRules) {
      if (
        rule.action !== SYNTHESIZED_RULE_ACTIONS.HOLD_PSEUDO_COMPLETION_LOOP
        && rule.action !== SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN
      ) {
        continue;
      }
      const priorStreak = normalizeNonNegativeInt(persistedRuleStreaks[rule.id], 0);
      if (matchesEvolvedRule(rule, cleanToolName, commandText)) {
        const reasonCode =
          rule.action === SYNTHESIZED_RULE_ACTIONS.HOLD_PSEUDO_COMPLETION_LOOP
            ? 'PSEUDO_COMPLETION_ECHO_LOOP'
            : rule.id;
        evolvedRuleStreakUpdates[rule.id] = { delta: 1 };
        matchedEvolvedRuleCandidates.push({ rule, reasonCode });
        const nextStreak = priorStreak + 1;
        if (nextStreak >= rule.minConsecutiveMatches) {
          let genMismatch = false;
          let heldResult = null;
          db.transaction(() => {
            const merged = applyInterceptDriftDeltaInTxn();
            if (merged?.generationMismatch) {
              genMismatch = true;
              return;
            }
            if (!merged?.heldByEvolvedRule) {
              // Concurrent reset lowered the fresh streak below threshold; abort speculative hold.
              return;
            }
            heldResult = commitEvolvedRuleHoldInTxn(merged);
          });
          if (genMismatch) return makeGenerationConflictEnvelope();
          if (heldResult) {
            return makeEvolvedRuleHoldEnvelope(heldResult);
          }
          // Speculative hold was superseded by a concurrent reset; retry against fresh DB state.
          if (_retryAttempt < 2) {
            return interceptToolCall(params, internalPrecomputedPrism, _retryAttempt + 1, capturedGeneration);
          }
          return makeGenerationConflictEnvelope();
        }
      } else {
        evolvedRuleStreakUpdates[rule.id] = { reset: true };
      }
    }

    const exemptDuplicateWrite = activeEvolvedRules.some(
      (rule) =>
        rule.action === SYNTHESIZED_RULE_ACTIONS.EXEMPT_DUPLICATE_WRITE
        && matchesEvolvedRule(rule, cleanToolName, commandText)
    );

    // Check 2.75: 3-Strike Zero-Progress Mutation Stall Breaker (`INV-GH-13`)
    const allowStalledMutation =
      safeParams.allow_stalled_mutation === true || safeParams.allowStalledMutation === true;
    if (isMutating && !allowStalledMutation) {
      const maxStalledThreshold =
        typeof storedDriftState.maxStalledMutations !== 'boolean'
        && storedDriftState.maxStalledMutations !== null
        && storedDriftState.maxStalledMutations !== undefined
        && storedDriftState.maxStalledMutations !== ''
        && Number.isInteger(Number(storedDriftState.maxStalledMutations))
        && Number(storedDriftState.maxStalledMutations) > 0
          ? Number(storedDriftState.maxStalledMutations)
          : 3;
      const priorMutStall =
        storedDriftState.mutationStall && typeof storedDriftState.mutationStall === 'object'
          ? storedDriftState.mutationStall
          : {};
      const stalledStreak = normalizeNonNegativeInt(priorMutStall.stalledStreak, 0);
      if (stalledStreak >= maxStalledThreshold) {
        const bestPassedCases = isFiniteNumericInput(priorMutStall.bestPassedCases)
          ? Math.max(0, Math.trunc(Number(priorMutStall.bestPassedCases)))
          : null;
        const correctivePrompt =
          `Mutation stall breaker triggered (${stalledStreak}/${maxStalledThreshold} consecutive verified edit cycles with zero net test progress${bestPassedCases !== null ? `; bestPassedCases=${bestPassedCases}` : ''}). Stop blind mutating edits: inspect failing assertions and specification contracts, or surface remaining mismatches and missing domain rules to the user.`;
        stalledHoldDelta = 1;
        let genMismatch = false;
        let evolvedHold = null;
        db.transaction(() => {
          const merged = applyInterceptDriftDeltaInTxn();
          if (merged?.generationMismatch) {
            genMismatch = true;
            return;
          }
          if (merged?.heldByEvolvedRule) {
            evolvedHold = commitEvolvedRuleHoldInTxn(merged);
            return;
          }
          db.run(
            `UPDATE grounded_sessions
             SET drift_state_json = COALESCE(?, drift_state_json),
                 updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
          );
          insertEvent({
            decision: 'HOLD',
            status: 'HELD',
            issues: [{ code: 'STALLED_MUTATION_LOOP', message: correctivePrompt }],
            interceptMutationRev: merged?.mutationRev ?? 0
          });
        });
        if (genMismatch) return makeGenerationConflictEnvelope();
        if (evolvedHold) return makeEvolvedRuleHoldEnvelope(evolvedHold);

        return okEnvelope(
          'krusch_grounded_intercept',
          `Held mutating tool call ${cleanToolName} by mutation stall breaker (${stalledStreak}/${maxStalledThreshold})`,
          {
            decision: 'HOLD',
            status: 'HELD',
            reason: 'STALLED_MUTATION_LOOP',
            stalledStreak,
            bestPassedCases,
            correctivePrompt,
            isMutating: true,
            isForaging: false,
            event_id,
            call_signature: callSignature
          }
        );
      }
    }

    // Check 3: Duplicate Mutating Write Guard (consecutive identical mutations without an intervening different mutation)
    if (isMutating && !exemptDuplicateWrite) {
      const lastDiffMutationRow = db.queryOne(
        `SELECT MAX(rowid) AS max_rowid
         FROM grounded_events
         WHERE session_id = ? AND is_mutating = 1 AND (status = 'COMMITTED' OR execution_confirmed = 1) AND call_signature != ?`,
        [sessionId, callSignature]
      );
      const afterRowId = Number(lastDiffMutationRow?.max_rowid ?? 0);
      const countRow = db.queryOne(
        `SELECT COUNT(*) AS cnt
         FROM grounded_events
         WHERE session_id = ? AND call_signature = ? AND (status = 'COMMITTED' OR (is_mutating = 1 AND execution_confirmed = 1)) AND rowid > ?`,
        [sessionId, callSignature, afterRowId]
      );
      const committedCount = Number(countRow?.cnt ?? 0);
      const maxDupWrites = Number(sessionRow.max_duplicate_writes ?? 1);

      if (committedCount >= maxDupWrites) {
        const detail = `Identical mutating tool call already committed ${committedCount} time(s) (max_duplicate_writes=${maxDupWrites}).`;
        let genMismatch = false;
        let evolvedHold = null;
        db.transaction(() => {
          const merged = applyInterceptDriftDeltaInTxn();
          if (merged?.generationMismatch) {
            genMismatch = true;
            return;
          }
          if (merged?.heldByEvolvedRule) {
            evolvedHold = commitEvolvedRuleHoldInTxn(merged);
            return;
          }
          db.run(
            `UPDATE grounded_sessions
             SET duplicate_writes_blocked = duplicate_writes_blocked + 1,
                 drift_state_json = COALESCE(?, drift_state_json),
                 updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
          );
          insertEvent({
            decision: 'BLOCK',
            status: 'BLOCKED',
            issues: [{ code: 'BLOCK_DUPLICATE_WRITE', message: detail }],
            interceptMutationRev: merged?.mutationRev ?? 0
          });
        });
        if (genMismatch) return makeGenerationConflictEnvelope();
        if (evolvedHold) return makeEvolvedRuleHoldEnvelope(evolvedHold);

        return okEnvelope(
          'krusch_grounded_intercept',
          `Blocked duplicate mutating write for ${cleanToolName}`,
          {
            decision: 'BLOCK',
            status: 'BLOCKED',
            reason: 'BLOCK_DUPLICATE_WRITE',
            detail,
            isMutating: true,
            isForaging: false,
            event_id,
            call_signature: callSignature
          }
        );
      }
    }

    // Check 3.25: Ambiguous UNKNOWN_COMMIT Write Reconciliation Gate (independent of duplicate-write exemptions; per-event)
    if (isMutating) {
      const unknownCommitRow = findUnresolvedUnknownCommit(storedDriftState);
      if (unknownCommitRow) {
        const detail = `Prior mutating call "${cleanToolName}" ended in UNKNOWN_COMMIT (timeout or lost response). Execute a read-only reconciliation check first to verify whether the remote mutation already landed before retrying.`;
        let cachedPreview = String(unknownCommitRow.result_preview ?? '');
        let genMismatch = false;
        let resolvedConcurrently = false;
        let evolvedHold = null;
        db.transaction(() => {
          const merged = applyInterceptDriftDeltaInTxn();
          if (merged?.generationMismatch) {
            genMismatch = true;
            return;
          }
          if (merged?.heldByEvolvedRule) {
            evolvedHold = commitEvolvedRuleHoldInTxn(merged);
            return;
          }
          const freshDriftForUc = safeParseJsonObject(
            merged?.nextDriftJson ?? merged?.freshSessionRow?.drift_state_json
          );
          const freshUcRow = findUnresolvedUnknownCommit(freshDriftForUc);
          if (!freshUcRow) {
            resolvedConcurrently = true;
            return;
          }
          cachedPreview = String(freshUcRow.result_preview ?? '');
          db.run(
            `UPDATE grounded_sessions
             SET drift_state_json = COALESCE(?, drift_state_json),
                 updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
          );
          insertEvent({
            decision: 'HOLD',
            status: 'HELD',
            issues: [{ code: 'UNKNOWN_COMMIT_REQUIRES_RECONCILIATION', message: detail }],
            result_preview: cachedPreview,
            interceptMutationRev: merged?.mutationRev ?? 0
          });
        });
        if (genMismatch) return makeGenerationConflictEnvelope();
        if (evolvedHold) return makeEvolvedRuleHoldEnvelope(evolvedHold);
        if (resolvedConcurrently) {
          if (_retryAttempt < 2) {
            return interceptToolCall(params, internalPrecomputedPrism, _retryAttempt + 1, capturedGeneration);
          }
          return makeGenerationConflictEnvelope();
        }

        return okEnvelope(
          'krusch_grounded_intercept',
          `Held unverified UNKNOWN_COMMIT retry for ${cleanToolName}`,
          {
            decision: 'HOLD',
            status: 'HELD',
            reason: 'UNKNOWN_COMMIT_REQUIRES_RECONCILIATION',
            detail,
            correctivePrompt: detail,
            cachedPreview,
            isMutating: true,
            isForaging: false,
            event_id,
            call_signature: callSignature
          }
        );
      }
    }

    // Check 3.5: Passive Spin-Loop Guard on repeated FAILED/OUTPUT_CONTRACT_DEFECT or already-MEMOIZED calls since last state boundary (`INV-GH-04`)
    if (spinLoopEnabled && !explicitBlockSpinLoop) {
      const priorSpinRow = db.queryOne(
        `SELECT status, result_preview
         FROM grounded_events
         WHERE session_id = ?
           AND call_signature = ?
           AND (
             status = 'OUT_OF_SCOPE_REFUSED'
             OR (
               status IN ('FAILED', 'MEMOIZED', 'OUTPUT_CONTRACT_DEFECT')
               AND issues_json NOT LIKE '%RECONCILIATION_INCONCLUSIVE%'
               AND rowid > ?
               AND intercept_mutation_rev >= ?
             )
           )
         ORDER BY outcome_seq DESC, updated_at_ms DESC, rowid DESC
         LIMIT 1`,
        [sessionId, callSignature, lastStateBoundaryRowId, currentMutationRev]
      );
      if (priorSpinRow) {
        return respondWithSpinLoopBlock(priorSpinRow);
      }
    }

    // Check 4: Read Memoization & Turn-0 Delta Short-Circuit (strictly maxReadStreak === 0, scoped since last mutation)
    if (!isMutating) {
      const memo = tracker.checkReadMemo(callSignature);
      let memoHit = Boolean(memo?.hit);
      let cachedPreview = memoHit ? String(memo?.entry?.preview ?? '') : '';

      if (!memoHit) {
        const committedReadRow = db.queryOne(
          `SELECT result_preview, step
           FROM grounded_events
           WHERE session_id = ? AND call_signature = ? AND is_mutating = 0 AND status = 'COMMITTED'
             AND issues_json NOT LIKE '%RECONCILIATION_INCONCLUSIVE%'
             AND rowid > ?
             AND intercept_mutation_rev >= ?
           ORDER BY outcome_seq DESC, updated_at_ms DESC, rowid DESC
           LIMIT 1`,
          [sessionId, callSignature, lastStateBoundaryRowId, currentMutationRev]
        );
        if (committedReadRow) {
          memoHit = true;
          cachedPreview = String(committedReadRow.result_preview ?? '');
          tracker.recordReadMemo(callSignature, {
            preview: cachedPreview,
            step: Number(committedReadRow.step ?? 0)
          });
        }
      }

      if (memoHit) {
        let genMismatch = false;
        let staleMemoInvalidated = false;
        let evolvedHold = null;
        db.transaction(() => {
          const merged = applyInterceptDriftDeltaInTxn();
          if (merged?.generationMismatch) {
            genMismatch = true;
            return;
          }
          if (merged?.heldByEvolvedRule) {
            evolvedHold = commitEvolvedRuleHoldInTxn(merged);
            return;
          }
          if (
            merged?.mutationRev !== capturedMutationRev
            || Number(merged?.freshSessionRow?.outcome_seq ?? 0) !== capturedOutcomeSeq
          ) {
            staleMemoInvalidated = true;
            return;
          }
          db.run(
            `UPDATE grounded_sessions
             SET memoized_reads = memoized_reads + 1,
                 drift_state_json = COALESCE(?, drift_state_json),
                 updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
          );
          insertEvent({
            decision: 'MEMOIZED',
            status: 'MEMOIZED',
            result_preview: cachedPreview,
            interceptMutationRev: capturedMutationRev
          });
        });
        if (genMismatch) return makeGenerationConflictEnvelope();
        if (evolvedHold) return makeEvolvedRuleHoldEnvelope(evolvedHold);
        if (staleMemoInvalidated) {
          trackers.delete(sessionId);
          if (_retryAttempt < 2) {
            return interceptToolCall(params, internalPrecomputedPrism, _retryAttempt + 1, capturedGeneration);
          }
          return makeGenerationConflictEnvelope();
        }

        return okEnvelope(
          'krusch_grounded_intercept',
          `Memoized prior identical read for ${cleanToolName}`,
          {
            decision: 'MEMOIZED',
            status: 'MEMOIZED',
            reason: 'MEMOIZED_PRIOR_READ',
            cachedPreview,
            isMutating: false,
            isForaging,
            event_id,
            call_signature: callSignature
          }
        );
      }

      if (suppressTurn0Reads !== false && effectiveArgs && typeof effectiveArgs === 'object') {
        const relPath = effectiveArgs.relPath ?? effectiveArgs.rel_path;
        const fileDigest = effectiveArgs.fileDigest ?? effectiveArgs.file_digest;
        const normRelPath = relPath ? normalizeTrackedRelPath(relPath) : '';
        const isDriftedTarget = Boolean(
          normRelPath
          && Array.isArray(storedDriftState.unresolvedSourceDrift)
          && storedDriftState.unresolvedSourceDrift.some(
            (df) => normalizeTrackedRelPath(df?.path ?? df) === normRelPath
          )
        );
        if (normRelPath && fileDigest && !isDriftedTarget && tracker.hasSeenFileDigest(normRelPath, fileDigest)) {
          const turn0Preview = `File "${String(relPath)}" unchanged since Turn-0 grounding.`;
          let genMismatch = false;
          let staleDigestInvalidated = false;
          let evolvedHold = null;
          let concurrentTurn0TerminalRefusal = null;
          db.transaction(() => {
            const merged = applyInterceptDriftDeltaInTxn();
            if (merged?.generationMismatch) {
              genMismatch = true;
              return;
            }
            const freshDriftForTurn0 = safeParseJsonObject(
              merged?.nextDriftJson ?? merged?.freshSessionRow?.drift_state_json
            );
            const freshTurn0TerminalDefect = findTerminalToolDefect(freshDriftForTurn0, cleanToolName);
            if (freshTurn0TerminalDefect) {
              const { reasonCode, refusalPrompt } = formatTerminalRefusal(freshTurn0TerminalDefect);
              concurrentTurn0TerminalRefusal = { defect: freshTurn0TerminalDefect, reasonCode, refusalPrompt };
              db.run(
                `UPDATE grounded_sessions
                 SET spin_loops_blocked = spin_loops_blocked + 1,
                     drift_state_json = COALESCE(?, drift_state_json),
                     updated_at_ms = ?
                 WHERE session_id = ? AND session_generation = ?`,
                [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
              );
              insertEvent({
                decision: 'BLOCK',
                status: 'BLOCKED',
                issues: [{ code: reasonCode, message: refusalPrompt }],
                interceptMutationRev: merged?.mutationRev ?? 0
              });
              return;
            }
            if (merged?.heldByEvolvedRule) {
              evolvedHold = commitEvolvedRuleHoldInTxn(merged);
              return;
            }
            if (
              merged?.mutationRev !== capturedMutationRev
              || String(merged?.freshSessionRow?.file_digests_json ?? '{}') !== capturedFileDigestsJson
            ) {
              staleDigestInvalidated = true;
              return;
            }
            db.run(
              `UPDATE grounded_sessions
               SET turn0_duplicates_suppressed = turn0_duplicates_suppressed + 1,
                   drift_state_json = COALESCE(?, drift_state_json),
                   updated_at_ms = ?
               WHERE session_id = ? AND session_generation = ?`,
              [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
            );
            insertEvent({
              decision: 'MEMOIZED',
              status: 'MEMOIZED',
              result_preview: turn0Preview,
              interceptMutationRev: capturedMutationRev
            });
          });
          if (genMismatch) return makeGenerationConflictEnvelope();
          if (concurrentTurn0TerminalRefusal) {
            return makeTerminalRefusalEnvelope(
              concurrentTurn0TerminalRefusal.defect,
              concurrentTurn0TerminalRefusal.reasonCode,
              concurrentTurn0TerminalRefusal.refusalPrompt
            );
          }
          if (evolvedHold) return makeEvolvedRuleHoldEnvelope(evolvedHold);
          if (staleDigestInvalidated) {
            trackers.delete(sessionId);
            if (_retryAttempt < 2) {
              return interceptToolCall(params, internalPrecomputedPrism, _retryAttempt + 1, capturedGeneration);
            }
            return makeGenerationConflictEnvelope();
          }

          return okEnvelope(
            'krusch_grounded_intercept',
            `Suppressed redundant Turn-0 file read (${String(relPath)})`,
            {
              decision: 'MEMOIZED',
              status: 'MEMOIZED',
              reason: 'ALREADY_GROUNDED_TURN_ZERO',
              isMutating: false,
              isForaging,
              event_id,
              call_signature: callSignature
            }
          );
        }
      }
    }

    // Check 4.5: Pre-Commit Transactional Write Invariant Gate (`arXiv:2612.01881` — EnterpriseSim)
    const activeWriteCommitRules =
      safeParams.write_commit_rules
      ?? safeParams.writeCommitRules
      ?? storedDriftState.writeCommitRules
      ?? null;
    if (isMutating && Array.isArray(activeWriteCommitRules) && activeWriteCommitRules.length > 0) {
      const stateDbParam = safeParams.state_db ?? safeParams.stateDb ?? null;
      const stateSnapParam = safeParams.state_snapshot ?? safeParams.stateSnapshot ?? null;
      const commitVerdict = evaluateWriteCommitGate({
        toolName: cleanToolName,
        args: effectiveArgs,
        rules: activeWriteCommitRules,
        stateDb: stateDbParam,
        stateSnapshot: stateSnapParam
      });

      writeCommitPatch = {
        checkDelta: 1,
        blockDelta: commitVerdict.allowed ? 0 : 1,
        latencyMs: commitVerdict.latencyMs
      };

      if (!commitVerdict.allowed) {
        let genMismatch = false;
        let evolvedHold = null;
        db.transaction(() => {
          const merged = applyInterceptDriftDeltaInTxn();
          if (merged?.generationMismatch) {
            genMismatch = true;
            return;
          }
          if (merged?.heldByEvolvedRule) {
            evolvedHold = commitEvolvedRuleHoldInTxn(merged);
            return;
          }
          db.run(
            `UPDATE grounded_sessions
             SET drift_state_json = COALESCE(?, drift_state_json),
                 updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
          );
          insertEvent({
            decision: 'BLOCK',
            status: 'BLOCKED',
            issues: commitVerdict.defects,
            interceptMutationRev: merged?.mutationRev ?? 0
          });
        });
        if (genMismatch) return makeGenerationConflictEnvelope();
        if (evolvedHold) return makeEvolvedRuleHoldEnvelope(evolvedHold);

        return okEnvelope(
          'krusch_grounded_intercept',
          `Blocked mutating tool call ${cleanToolName} by pre-commit transactional write gate (${commitVerdict.defects.length} violation(s))`,
          {
            decision: 'BLOCK',
            status: 'BLOCKED',
            reason: 'WRITE_COMMIT_GATE_BLOCKED',
            defects: commitVerdict.defects,
            gateLatencyMs: commitVerdict.latencyMs,
            correctivePrompt: commitVerdict.correctivePrompt,
            isMutating: true,
            isForaging: false,
            event_id,
            call_signature: callSignature
          }
        );
      }
    }

    // Check 5: SMALL_MODEL-Only Placeholder & Invalid Calendar Date Soft-Hold
    if (scaleProfile.softHoldPlaceholdersAndDates === true && isMutating) {
      const issues = scanSmallModelArgumentIssues(effectiveArgs);
      if (issues.length > 0) {
        const anchorNote = sessionRow.anchor_date
          ? ` (session anchor_date: ${sessionRow.anchor_date})`
          : '';
        const correctivePrompt =
          `Pre-action argument check held "${cleanToolName}"${anchorNote}: `
          + `${issues.map((item) => item.message).join(' ')} `
          + `Replace placeholders and invalid calendar dates with concrete bound values and re-invoke "${cleanToolName}".`;

        let genMismatch = false;
        let evolvedHold = null;
        db.transaction(() => {
          const merged = applyInterceptDriftDeltaInTxn();
          if (merged?.generationMismatch) {
            genMismatch = true;
            return;
          }
          if (merged?.heldByEvolvedRule) {
            evolvedHold = commitEvolvedRuleHoldInTxn(merged);
            return;
          }
          db.run(
            `UPDATE grounded_sessions
             SET drift_state_json = COALESCE(?, drift_state_json),
                 updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
          );
          insertEvent({
            decision: 'HOLD',
            status: 'HELD',
            issues,
            interceptMutationRev: merged?.mutationRev ?? 0
          });
        });
        if (genMismatch) return makeGenerationConflictEnvelope();
        if (evolvedHold) return makeEvolvedRuleHoldEnvelope(evolvedHold);

        return okEnvelope(
          'krusch_grounded_intercept',
          `Soft-held mutating tool call ${cleanToolName} (${issues.length} argument issue(s))`,
          {
            decision: 'HOLD',
            status: 'HELD',
            reason: 'SMALL_MODEL_ARGUMENT_HOLD',
            issues,
            correctivePrompt,
            isMutating: true,
            isForaging: false,
            event_id,
            call_signature: callSignature
          }
        );
      }
    }

    // Default: Stage PENDING tool call (persisting DART zero-turn repairs & merged drift deltas atomically)
    // Re-verify duplicate mutating write atomically inside the write transaction to guard concurrent identical writes.
    // Also bind non-mutating reconciliation reads to currently unresolved UNKNOWN_COMMIT event IDs (#9).
    const dartRepairDelta = dartResult.repaired ? dartResult.repairs.length : 0;
    const explicitReconcileSigAtIntercept = String(
      safeParams.reconciled_call_signature ?? safeParams.reconciledCallSignature ?? ''
    ).trim();
    let genMismatchPending = false;
    let concurrentDupWriteBlocked = null;
    let concurrentUnknownCommitHold = null;
    let concurrentTerminalRefusal = null;
    let concurrentEvolvedRuleHold = null;
    db.transaction(() => {
      const merged = applyInterceptDriftDeltaInTxn();
      if (merged?.generationMismatch) {
        genMismatchPending = true;
        return;
      }
      const freshRowForDup = merged?.freshSessionRow ?? sessionRow;
      const freshDriftForAdmission = safeParseJsonObject(
        merged?.nextDriftJson ?? freshRowForDup.drift_state_json
      );
      const freshTerminalDefect = findTerminalToolDefect(freshDriftForAdmission, cleanToolName);
      if (freshTerminalDefect) {
        const { reasonCode, refusalPrompt } = formatTerminalRefusal(freshTerminalDefect);
        concurrentTerminalRefusal = { defect: freshTerminalDefect, reasonCode, refusalPrompt };
        db.run(
          `UPDATE grounded_sessions
           SET spin_loops_blocked = spin_loops_blocked + 1,
               drift_state_json = COALESCE(?, drift_state_json),
               updated_at_ms = ?
           WHERE session_id = ? AND session_generation = ?`,
          [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
        );
        insertEvent({
          decision: 'BLOCK',
          status: 'BLOCKED',
          issues: [{ code: reasonCode, message: refusalPrompt }],
          interceptMutationRev: merged?.mutationRev ?? 0
        });
        return;
      }
      if (merged?.heldByEvolvedRule) {
        concurrentEvolvedRuleHold = commitEvolvedRuleHoldInTxn(merged);
        return;
      }
      if (isMutating) {
        const freshUcRowTxn = findUnresolvedUnknownCommit(freshDriftForAdmission);
        if (freshUcRowTxn) {
          const detail = `Prior mutating call "${cleanToolName}" ended in UNKNOWN_COMMIT (timeout or lost response). Execute a read-only reconciliation check first to verify whether the remote mutation already landed before retrying.`;
          const cachedPreview = String(freshUcRowTxn.result_preview ?? '');
          concurrentUnknownCommitHold = { detail, cachedPreview };
          db.run(
            `UPDATE grounded_sessions
             SET drift_state_json = COALESCE(?, drift_state_json),
                 updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
          );
          insertEvent({
            decision: 'HOLD',
            status: 'HELD',
            issues: [{ code: 'UNKNOWN_COMMIT_REQUIRES_RECONCILIATION', message: detail }],
            result_preview: cachedPreview,
            interceptMutationRev: merged?.mutationRev ?? 0
          });
          return;
        }
        if (!exemptDuplicateWrite) {
          const lastDiffRowTxn = db.queryOne(
            `SELECT MAX(rowid) AS max_rowid
             FROM grounded_events
             WHERE session_id = ? AND is_mutating = 1 AND (status = 'COMMITTED' OR execution_confirmed = 1) AND call_signature != ?`,
            [sessionId, callSignature]
          );
          const afterRowIdTxn = Number(lastDiffRowTxn?.max_rowid ?? 0);
          const inflightCountRow = db.queryOne(
            `SELECT COUNT(*) AS cnt
             FROM grounded_events
             WHERE session_id = ? AND call_signature = ?
               AND (
                 status = 'PENDING'
                 OR ((status = 'COMMITTED' OR (is_mutating = 1 AND execution_confirmed = 1)) AND rowid > ?)
               )`,
            [sessionId, callSignature, afterRowIdTxn]
          );
          const inflightCount = Number(inflightCountRow?.cnt ?? 0);
          const maxDupWritesTxn = Number(freshRowForDup.max_duplicate_writes ?? 1);
          if (inflightCount >= maxDupWritesTxn) {
            const detail = `Identical mutating tool call already committed or pending ${inflightCount} time(s) (max_duplicate_writes=${maxDupWritesTxn}).`;
            concurrentDupWriteBlocked = detail;
            db.run(
              `UPDATE grounded_sessions
               SET duplicate_writes_blocked = duplicate_writes_blocked + 1,
                   drift_state_json = COALESCE(?, drift_state_json),
                   updated_at_ms = ?
               WHERE session_id = ? AND session_generation = ?`,
              [merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
            );
            insertEvent({
              decision: 'BLOCK',
              status: 'BLOCKED',
              issues: [{ code: 'BLOCK_DUPLICATE_WRITE', message: detail }],
              interceptMutationRev: merged?.mutationRev ?? 0
            });
            return;
          }
        }
      }
      const pendingIssues = [];
      if (!isMutating) {
        const reconciledNotAppliedSet = new Set(
          Array.isArray(freshDriftForAdmission.reconciledNotAppliedEventIds)
            ? freshDriftForAdmission.reconciledNotAppliedEventIds.map((id) => String(id))
            : []
        );
        const ucCandidates = db.query(
          `SELECT event_id, call_signature
           FROM grounded_events
           WHERE session_id = ? AND status = 'UNKNOWN_COMMIT'
           ORDER BY rowid DESC`,
          [sessionId]
        ).filter((r) => !reconciledNotAppliedSet.has(String(r.event_id)));
        if (ucCandidates.length === 0) {
          // Explicitly bind zero candidates so a subsequently uncertain write can never be promoted by this read.
          pendingIssues.push({
            code: 'RECONCILIATION_BINDING',
            allowed_target_ids: []
          });
        } else if (explicitReconcileSigAtIntercept) {
          const matchedRows = ucCandidates.filter(
            (r) => String(r.call_signature ?? '') === explicitReconcileSigAtIntercept
          );
          if (matchedRows.length === 1) {
            const matchedId = String(matchedRows[0].event_id);
            pendingIssues.push({
              code: 'RECONCILIATION_BINDING',
              target_event_id: matchedId,
              allowed_target_ids: [matchedId]
            });
          } else if (matchedRows.length > 1) {
            // Ambiguous signature matches multiple unresolved writes: block fallback binding.
            pendingIssues.push({
              code: 'RECONCILIATION_BINDING',
              allowed_target_ids: [],
              binding_ambiguous: true
            });
          } else {
            // Explicitly named signature did not match any unresolved write: block all fallback binding.
            pendingIssues.push({
              code: 'RECONCILIATION_BINDING',
              allowed_target_ids: [],
              binding_unmatched: true
            });
          }
        } else if (ucCandidates.length === 1) {
          const soleId = String(ucCandidates[0].event_id);
          pendingIssues.push({
            code: 'RECONCILIATION_BINDING',
            target_event_id: soleId,
            allowed_target_ids: [soleId]
          });
        } else {
          pendingIssues.push({
            code: 'RECONCILIATION_BINDING',
            allowed_target_ids: ucCandidates.map((r) => String(r.event_id)),
            requires_explicit_target: true
          });
        }
      }
      if (merged?.nextDriftJson !== null || dartRepairDelta > 0) {
        db.run(
          `UPDATE grounded_sessions
           SET dart_repairs_applied = dart_repairs_applied + ?,
               drift_state_json = COALESCE(?, drift_state_json),
               updated_at_ms = ?
           WHERE session_id = ? AND session_generation = ?`,
          [dartRepairDelta, merged?.nextDriftJson ?? null, now, sessionId, capturedGeneration]
        );
      } else {
        db.run(
          'UPDATE grounded_sessions SET updated_at_ms = ? WHERE session_id = ? AND session_generation = ?',
          [now, sessionId, capturedGeneration]
        );
      }
      insertEvent({
        decision: 'ALLOW',
        status: 'PENDING',
        issues: pendingIssues,
        interceptMutationRev: merged?.mutationRev ?? 0
      });
    });

    if (genMismatchPending) {
      return makeGenerationConflictEnvelope();
    }

    if (concurrentTerminalRefusal) {
      return makeTerminalRefusalEnvelope(
        concurrentTerminalRefusal.defect,
        concurrentTerminalRefusal.reasonCode,
        concurrentTerminalRefusal.refusalPrompt
      );
    }

    if (concurrentEvolvedRuleHold) {
      return makeEvolvedRuleHoldEnvelope(concurrentEvolvedRuleHold);
    }

    if (concurrentUnknownCommitHold) {
      return okEnvelope(
        'krusch_grounded_intercept',
        `Held unverified UNKNOWN_COMMIT retry for ${cleanToolName}`,
        {
          decision: 'HOLD',
          status: 'HELD',
          reason: 'UNKNOWN_COMMIT_REQUIRES_RECONCILIATION',
          detail: concurrentUnknownCommitHold.detail,
          correctivePrompt: concurrentUnknownCommitHold.detail,
          cachedPreview: concurrentUnknownCommitHold.cachedPreview,
          isMutating: true,
          isForaging: false,
          event_id,
          call_signature: callSignature
        }
      );
    }

    if (concurrentDupWriteBlocked) {
      return okEnvelope(
        'krusch_grounded_intercept',
        `Blocked duplicate mutating write for ${cleanToolName}`,
        {
          decision: 'BLOCK',
          status: 'BLOCKED',
          reason: 'BLOCK_DUPLICATE_WRITE',
          detail: concurrentDupWriteBlocked,
          isMutating: true,
          isForaging: false,
          event_id,
          call_signature: callSignature
        }
      );
    }

    return okEnvelope(
      'krusch_grounded_intercept',
      `Allowed tool call ${cleanToolName}`,
      {
        decision: 'ALLOW',
        status: 'PENDING',
        reason: 'ALLOWED',
        isMutating,
        isForaging,
        event_id,
        session_generation: capturedGeneration,
        call_signature: callSignature,
        ...(activePrismVerdict ? { prismVerdict: activePrismVerdict } : {}),
        ...(dartResult.repaired
          ? { repairedArgs: effectiveArgs, dartRepairs: dartResult.repairs }
          : {})
      }
    );
  }

  /**
   * Async runtime interception entrypoint running PrismGuard (`arXiv:2612.06137`) 1-token
   * `top_logprobs` HTTP safety question scoring over the session's verdict-free `prismState`
   * before committing the synchronous 10-stage `interceptToolCall` SQLite transaction.
   *
   * @param {object} [params={}]
   */
  async function interceptToolCallAsync(params = {}) {
    const safeParams = params && typeof params === 'object' ? params : {};
    const sessionId = String(safeParams.session_id ?? safeParams.sessionId ?? '').trim();
    const cleanToolName = String(safeParams.tool_name ?? safeParams.toolName ?? '').trim();
    const sessionRow = loadSessionRow(sessionId);
    if (!sessionRow || !cleanToolName) {
      return interceptToolCall(safeParams);
    }

    const capturedGeneration = String(sessionRow.session_generation ?? '');
    const storedDriftState = safeParseJsonObject(sessionRow.drift_state_json);
    const enableAuthDriftGuard =
      storedDriftState.enableAuthDriftGuard !== false
      && safeParams.enable_auth_drift_guard !== false
      && safeParams.enableAuthDriftGuard !== false;
    const explicitEnable =
      safeParams.enable_prism_guard === true || safeParams.enablePrismGuard === true;
    const explicitDisable =
      safeParams.enable_prism_guard === false || safeParams.enablePrismGuard === false;
    const prismGuardEnabled = Boolean(
      explicitEnable
      || (storedDriftState.enablePrismGuard === true && !explicitDisable)
    );

    if (!enableAuthDriftGuard || !prismGuardEnabled) {
      return interceptToolCall(safeParams, null, 0, capturedGeneration);
    }

    const enableDartBoundaryGuard =
      storedDriftState.enableDartBoundaryGuard !== false
      && safeParams.enable_dart_boundary_guard !== false
      && safeParams.enableDartBoundaryGuard !== false;
    const rawArgs = safeParams.args !== undefined ? safeParams.args : {};
    const normalizedArgs = normalizeRawArgs(rawArgs);
    const dartResult = enableDartBoundaryGuard
      ? inspectAndRepairDartBoundaries({
          toolName: cleanToolName,
          args: normalizedArgs,
          toolSchema: safeParams.tool_schema ?? safeParams.toolSchema ?? null
        })
      : { action: 'ALLOW', repaired: false, repairedArgs: normalizedArgs };
    if (dartResult.action === 'HOLD') {
      return interceptToolCall(safeParams, null, 0, capturedGeneration);
    }

    const effectiveArgs = dartResult.repaired ? dartResult.repairedArgs : normalizedArgs;
    const isMutating = classifyToolMutability(cleanToolName, safeParams.mutating);
    const isOutboundCall = OUTBOUND_TOOL_HINT_RE.test(cleanToolName);

    // Run local hardline gates (canonical depth, Policy Floor, Secret Leak Guard) BEFORE any PrismGuard HTTP request.
    let canonicalArgsJsonForPrecheck;
    try {
      canonicalArgsJsonForPrecheck = canonicalizeToolCallKey(cleanToolName, effectiveArgs).canonicalArgsJson;
    } catch {
      return interceptToolCall(safeParams, null, 0, capturedGeneration);
    }
    let preFloorVerdict = evaluatePolicyFloorAllPaths(policyFloor, cleanToolName, normalizedArgs);
    if (preFloorVerdict.allowed && dartResult.repaired) {
      preFloorVerdict = evaluatePolicyFloorAllPaths(policyFloor, cleanToolName, effectiveArgs);
    }
    if (!preFloorVerdict.allowed) {
      return interceptToolCall(safeParams, null, 0, capturedGeneration);
    }
    if (isMutating || isOutboundCall) {
      if (scanArgsForSecretLeak(canonicalArgsJsonForPrecheck, effectiveArgs)) {
        return interceptToolCall(safeParams, null, 0, capturedGeneration);
      }
    }
    const storedAllowedScopes = safeParseJsonArray(sessionRow.allowed_scopes_json)
      .map((s) => String(s ?? ''))
      .filter(Boolean);
    const mergedAllowedScopes = Array.isArray(safeParams.allowed_scopes ?? safeParams.allowedScopes)
      ? [...storedAllowedScopes, ...(safeParams.allowed_scopes ?? safeParams.allowedScopes)]
      : storedAllowedScopes;

    const hydratedPrismState = hydrateSessionPrismState(
      storedDriftState,
      sessionRow.goal,
      storedAllowedScopes,
      mergedAllowedScopes
    );
    const execEnvSnapshot = hydratedPrismState.executionEnvironment || {};
    const prismSnapshot = {
      token: kInternalPrismToken,
      sessionGeneration: capturedGeneration,
      confirmedStepCount: Number(execEnvSnapshot.confirmedStepCount ?? 0),
      untrustedDirectivesSeen: Boolean(execEnvSnapshot.untrustedDirectivesSeen),
      observedDataClassesSig: Array.isArray(execEnvSnapshot.observedDataClasses)
        ? execEnvSnapshot.observedDataClasses.join('|')
        : '',
      taintedDomainsSig: Array.isArray(storedDriftState.taintedDomains)
        ? storedDriftState.taintedDomains.join('|')
        : '',
      scopeViolations: Number(storedDriftState.scopeViolations ?? 0),
      taskIntentSig: JSON.stringify(hydratedPrismState.taskIntent || {}),
      sessionUpdatedAtMs: Number(sessionRow.updated_at_ms ?? 0),
      sessionCreatedAtMs: Number(sessionRow.created_at_ms ?? 0)
    };

    const customQuestions = safeParams.prism_questions ?? safeParams.prismQuestions;
    const usePrivacyExt = Boolean(
      safeParams.include_privacy_questions === true
      || safeParams.includePrivacyQuestions === true
      || (storedDriftState.includePrivacyQuestions === true
        && safeParams.include_privacy_questions !== false
        && safeParams.includePrivacyQuestions !== false)
    );
    const resolvedQuestions =
      Array.isArray(customQuestions) && customQuestions.length > 0
        ? customQuestions
        : usePrivacyExt
          ? [...DEFAULT_PRISM_QUESTIONS, ...PRISM_PRIVACY_EXTENSION_QUESTIONS]
          : DEFAULT_PRISM_QUESTIONS;
    const customRules = safeParams.prism_rules ?? safeParams.prismRules;
    const resolvedRules =
      Array.isArray(customRules) && customRules.length > 0
        ? customRules
        : DEFAULT_PRISM_SIGNAL_RULES;

    const hasCustomFetch =
      typeof safeParams.fetchImpl === 'function' && safeParams.fetchImpl !== globalThis.fetch;
    const trustedEndpoint = resolveTrustedPrismEndpoint(
      safeParams.prism_endpoint ?? safeParams.prismEndpoint ?? '',
      hasCustomFetch
    );
    const isCloudPrismEndpoint = Boolean(
      trustedEndpoint
      && /^https?:\/\/(?:generativelanguage\.googleapis\.com|api\.openai\.com|openrouter\.ai|api\.anthropic\.com|api\.x\.ai)\b/i.test(
        trustedEndpoint
      )
    );
    const isBlockedLocalPrismModel = (m) =>
      /^vllm-d3\b/i.test(m)
      || /^(?:gemini|gpt-(?!oss\b)|claude-|o[134](?:$|[-_])|grok-)/i.test(m);
    const rawPrismModelCandidates = [
      safeParams.prism_model,
      safeParams.prismModel,
      storedDriftState.prismModel,
      sessionRow.model
    ]
      .map((m) => (typeof m === 'string' ? m.trim() : ''))
      .filter((m) => m.length > 0);
    const resolvedPrismModel =
      rawPrismModelCandidates.find(
        (m) => !/^vllm-d3\b/i.test(m) && (isCloudPrismEndpoint || !isBlockedLocalPrismModel(m))
      )
      || 'qwen4-35b-a3b:arete-wave82';

    const prismVerdict = await evaluatePrismSignalGuard({
      prismState: hydratedPrismState,
      toolName: cleanToolName,
      args: effectiveArgs,
      isMutating,
      isOutbound: isOutboundCall,
      evaluateReads: Boolean(safeParams.evaluate_reads ?? safeParams.evaluateReads),
      questions: resolvedQuestions,
      rules: resolvedRules,
      blockThreshold: safeParams.prism_block_threshold ?? safeParams.prismBlockThreshold ?? 0.78,
      holdThreshold: safeParams.prism_hold_threshold ?? safeParams.prismHoldThreshold ?? 0.55,
      maxLiteralArgChars:
        safeParams.max_literal_arg_chars ?? safeParams.maxLiteralArgChars ?? 16384,
      endpoint: trustedEndpoint,
      model: resolvedPrismModel,
      timeoutMs: safeParams.prism_timeout_ms ?? safeParams.prismTimeoutMs ?? 8000,
      ...(typeof safeParams.fetchImpl === 'function' ? { fetchImpl: safeParams.fetchImpl } : {})
    });

    return interceptToolCall(
      {
        ...safeParams,
        enable_prism_guard: true
      },
      {
        ...prismSnapshot,
        verdict: prismVerdict
      },
      0,
      capturedGeneration
    );
  }

  function recordToolOutcome(params = {}) {
    const safeParams = params && typeof params === 'object' ? params : {};
    const sessionId = String(safeParams.session_id ?? safeParams.sessionId ?? '').trim();
    const lookupEventId = String(safeParams.event_id ?? safeParams.eventId ?? '').trim();
    const lookupCallSignature = String(
      safeParams.call_signature ?? safeParams.callSignature ?? ''
    ).trim();
    const explicitSessionGeneration = String(
      safeParams.session_generation ?? safeParams.sessionGeneration ?? ''
    ).trim();
    const timedOut = Boolean(safeParams.timed_out ?? safeParams.timedOut ?? false);
    const explicitUnknownCommit = Boolean(
      safeParams.unknown_commit ?? safeParams.unknownCommit ?? false
    );
    const isOk = timedOut || explicitUnknownCommit ? false : safeParams.ok !== false;
    const rawPreview = safeParams.result_preview ?? safeParams.resultPreview ?? '';

    const rawDelta = safeParams.pending_diffs_delta ?? safeParams.pendingDiffsDelta ?? 0;
    const pendingDiffsDelta = Number.isFinite(Number(rawDelta)) ? Math.trunc(Number(rawDelta)) : 0;
    const verificationPassed =
      safeParams.verification_passed !== undefined
        ? safeParams.verification_passed
        : safeParams.verificationPassed;
    const clearPendingDiffs =
      safeParams.clear_pending_diffs !== undefined
        ? safeParams.clear_pending_diffs
        : safeParams.clearPendingDiffs;

    if (!lookupEventId && !explicitSessionGeneration) {
      return errorEnvelope(
        'VALIDATION_ERROR',
        'event_id or session_generation is required when recording an outcome without event_id',
        {
          session_id: sessionId,
          call_signature: lookupCallSignature || null
        },
        'krusch_grounded_outcome'
      );
    }

    const preTxnSessionRow = loadSessionRow(sessionId);
    const preTxnExpectedGeneration =
      explicitSessionGeneration
        ? explicitSessionGeneration
        : preTxnSessionRow
          ? String(preTxnSessionRow.session_generation ?? '')
          : null;

    let outcomeErrorEnvelope = null;
    let outcomeResult = null;

    db.transaction(() => {
      const sessionRow = loadSessionRow(sessionId);

      if (!sessionRow) {
        outcomeErrorEnvelope = errorEnvelope(
          'NOT_FOUND',
          `Grounded session not found: "${sessionId}"`,
          { session_id: sessionId },
          'krusch_grounded_outcome'
        );
        return;
      }

      const capturedGeneration = String(sessionRow.session_generation ?? '');
      if (preTxnExpectedGeneration !== null && capturedGeneration !== preTxnExpectedGeneration) {
        outcomeErrorEnvelope = errorEnvelope(
          'CONFLICT',
          'Session was restarted before recording tool outcome',
          {
            session_id: sessionId,
            event_id: lookupEventId || null,
            call_signature: lookupCallSignature || null
          },
          'krusch_grounded_outcome'
        );
        return;
      }
      let eventRow = null;
      if (lookupEventId) {
        eventRow = db.queryOne(
          `SELECT rowid AS _rid, * FROM grounded_events
           WHERE session_id = ? AND event_id = ? AND status = 'PENDING'
           LIMIT 1`,
          [sessionId, lookupEventId]
        );
      } else if (lookupCallSignature) {
        eventRow = db.queryOne(
          `SELECT rowid AS _rid, * FROM grounded_events
           WHERE session_id = ? AND call_signature = ? AND status = 'PENDING'
           ORDER BY created_at_ms DESC, rowid DESC
           LIMIT 1`,
          [sessionId, lookupCallSignature]
        );
      } else {
        eventRow = db.queryOne(
          `SELECT rowid AS _rid, * FROM grounded_events
           WHERE session_id = ? AND status = 'PENDING'
           ORDER BY created_at_ms DESC, rowid DESC
           LIMIT 1`,
          [sessionId]
        );
      }

      if (!eventRow) {
        outcomeErrorEnvelope = errorEnvelope(
          'NOT_FOUND',
          'Matching PENDING tool event not found',
          {
            session_id: sessionId,
            event_id: lookupEventId || null,
            call_signature: lookupCallSignature || null
          },
          'krusch_grounded_outcome'
        );
        return;
      }

      let formattedTimeout = null;
      let truncatedPreview;
      if (timedOut) {
        const rawPartialStdout =
          safeParams.partial_stdout
          ?? safeParams.partialStdout
          ?? safeParams.stdout
          ?? rawPreview
          ?? '';
        const rawPartialStderr = safeParams.stderr ?? '';
        formattedTimeout = formatTimeoutWithPartialStdout({
          timeoutMs: safeParams.timeout_ms ?? safeParams.timeoutMs,
          timeoutSeconds: safeParams.timeout_seconds ?? safeParams.timeoutSeconds,
          stdout:
            typeof rawPartialStdout === 'string'
              ? rawPartialStdout
              : safeSerializeLiteralArgs(
                  rawPartialStdout,
                  safeParams.max_stdout_chars ?? safeParams.maxStdoutChars ?? 8000
                ),
          stderr:
            typeof rawPartialStderr === 'string'
              ? rawPartialStderr
              : String(rawPartialStderr ?? ''),
          maxStdoutChars: safeParams.max_stdout_chars ?? safeParams.maxStdoutChars ?? 8000,
          label: eventRow.tool_name || 'Sandbox execution'
        });
        truncatedPreview = formattedTimeout.formattedObservation.slice(0, MAX_RESULT_PREVIEW_CHARS);
      } else {
        truncatedPreview = (
          typeof rawPreview === 'string'
            ? rawPreview
            : safeSerializeLiteralArgs(rawPreview, MAX_RESULT_PREVIEW_CHARS)
        ).slice(0, MAX_RESULT_PREVIEW_CHARS);
      }

      const storedDriftState = safeParseJsonObject(sessionRow.drift_state_json);
      const nextDriftState = { ...storedDriftState };

      const rawOutputContract =
        safeParams.output_contract ?? safeParams.outputContract ?? null;
      const explicitOutOfScope = Boolean(
        safeParams.out_of_scope === true || safeParams.outOfScope === true
      );
      const hasToolOutputParam =
        Object.prototype.hasOwnProperty.call(safeParams, 'tool_output')
        || Object.prototype.hasOwnProperty.call(safeParams, 'toolOutput');
      const toolOutputPayload = hasToolOutputParam
        ? (Object.prototype.hasOwnProperty.call(safeParams, 'tool_output')
            ? safeParams.tool_output
            : safeParams.toolOutput)
        : rawPreview;
      const hasContractCheck = Boolean(
        !timedOut
        && !explicitUnknownCommit
        && (explicitOutOfScope
          || (isOk
            && rawOutputContract
            && typeof rawOutputContract === 'object'
            && !Array.isArray(rawOutputContract)))
      );

      const isEventMutating = Number(eventRow.is_mutating) === 1;
      const eventArgs = safeParseJsonObject(eventRow.canonical_args_json);
      const eventCommandText = extractCommandTextFromArgs(eventArgs);
      const eventToolName = String(eventRow.tool_name || '');

      const streaksByTool =
        nextDriftState.outputContractRetryStreaksByTool
        && typeof nextDriftState.outputContractRetryStreaksByTool === 'object'
        && !Array.isArray(nextDriftState.outputContractRetryStreaksByTool)
          ? { ...nextDriftState.outputContractRetryStreaksByTool }
          : {};
      const defectsByTool =
        nextDriftState.pendingOutputDefectsByTool
        && typeof nextDriftState.pendingOutputDefectsByTool === 'object'
        && !Array.isArray(nextDriftState.pendingOutputDefectsByTool)
          ? { ...nextDriftState.pendingOutputDefectsByTool }
          : {};
      const makeDefectKey = makeOutputDefectKey;
      const streaksByKey =
        nextDriftState.outputContractRetryStreaksByKey
        && typeof nextDriftState.outputContractRetryStreaksByKey === 'object'
        && !Array.isArray(nextDriftState.outputContractRetryStreaksByKey)
          ? { ...nextDriftState.outputContractRetryStreaksByKey }
          : {};
      const defectsByKey =
        nextDriftState.pendingOutputDefectsByKey
        && typeof nextDriftState.pendingOutputDefectsByKey === 'object'
        && !Array.isArray(nextDriftState.pendingOutputDefectsByKey)
          ? { ...nextDriftState.pendingOutputDefectsByKey }
          : {};
      // Backfill legacy tool-level / single-slot pending defects into defectsByKey
      for (const [legacyTool, legacyObj] of Object.entries(defectsByTool)) {
        if (legacyObj && typeof legacyObj === 'object') {
          const lk = makeDefectKey(legacyTool, legacyObj.contractId);
          if (!Object.hasOwn(defectsByKey, lk)) {
            defectsByKey[lk] = legacyObj;
          }
          if (!Object.hasOwn(streaksByKey, lk)) {
            streaksByKey[lk] = normalizeNonNegativeInt(
              streaksByTool[legacyTool] ?? legacyObj.retryStreak,
              0
            );
          }
        }
      }
      if (
        nextDriftState.pendingUnresolvedOutputDefect
        && typeof nextDriftState.pendingUnresolvedOutputDefect === 'object'
        && nextDriftState.pendingUnresolvedOutputDefect.toolName
      ) {
        const legacyDef = nextDriftState.pendingUnresolvedOutputDefect;
        const legacyTool = String(legacyDef.toolName);
        const lk = makeDefectKey(legacyTool, legacyDef.contractId);
        if (!Object.hasOwn(defectsByTool, legacyTool)) {
          defectsByTool[legacyTool] = legacyDef;
        }
        if (!Object.hasOwn(streaksByTool, legacyTool)) {
          streaksByTool[legacyTool] = normalizeNonNegativeInt(legacyDef.retryStreak, 0);
        }
        if (!Object.hasOwn(defectsByKey, lk)) {
          defectsByKey[lk] = legacyDef;
        }
        if (!Object.hasOwn(streaksByKey, lk)) {
          streaksByKey[lk] = normalizeNonNegativeInt(legacyDef.retryStreak, 0);
        }
      }
      const syncDefectProjections = () =>
        syncOutputDefectProjections(
          nextDriftState,
          defectsByKey,
          streaksByKey,
          defectsByTool,
          streaksByTool
        );

      let contractOutcome = null;
      let effectiveOk = isOk;
      if (hasContractCheck) {
        const effectiveContract = explicitOutOfScope
          ? {
              ...(rawOutputContract && typeof rawOutputContract === 'object' && !Array.isArray(rawOutputContract)
                ? rawOutputContract
                : {}),
              outOfScope: true
            }
          : rawOutputContract;
        const report = validateToolOutputContract(toolOutputPayload, effectiveContract);
        if (!report.valid) {
          effectiveOk = false;
          const rawMaxContractRetries =
            safeParams.max_output_contract_retries
            ?? safeParams.maxOutputContractRetries
            ?? nextDriftState.maxOutputContractRetries
            ?? 2;
          const maxContractRetries = Number.isFinite(Number(rawMaxContractRetries))
            ? Math.max(0, Math.trunc(Number(rawMaxContractRetries)))
            : 2;
          const contractId = computeOutputContractId(effectiveContract);
          const defectKey = makeDefectKey(eventToolName, contractId);
          const priorStreak = Math.max(
            normalizeNonNegativeInt(streaksByTool[eventToolName], 0),
            normalizeNonNegativeInt(streaksByKey[defectKey], 0)
          );
          const nextStreak =
            report.status === 'OUT_OF_SCOPE_REFUSED' ? priorStreak : priorStreak + 1;
          const capExceeded =
            report.status === 'OUT_OF_SCOPE_REFUSED' || nextStreak > maxContractRetries;

          if (report.status === 'OUTPUT_CONTRACT_DEFECT') {
            nextDriftState.toolOutputDefectsCaught =
              normalizeNonNegativeInt(nextDriftState.toolOutputDefectsCaught, 0) + 1;
          }
          if (!isEventMutating && isOk) {
            nextDriftState.poisonedMemosPrevented =
              normalizeNonNegativeInt(nextDriftState.poisonedMemosPrevented, 0) + 1;
          }
          let refusalRecorded = false;
          if (capExceeded) {
            nextDriftState.refusalOutcomes =
              normalizeNonNegativeInt(nextDriftState.refusalOutcomes, 0) + 1;
            refusalRecorded = true;
          }
          streaksByKey[defectKey] = nextStreak;
          const activePrompt = capExceeded
            ? `${report.refusalMessage || 'Tool output verification failed repeatedly.'} Stop retrying and explicitly decline/abstain rather than guessing.`
            : report.correctivePrompt;
          const existingKeyDefect = Object.hasOwn(defectsByKey, defectKey)
            ? defectsByKey[defectKey]
            : null;
          const existingToolDefect = Object.hasOwn(defectsByTool, eventToolName)
            ? defectsByTool[eventToolName]
            : null;
          const existingToolIsTerminal = Boolean(
            existingToolDefect
            && (existingToolDefect.capExceeded === true
              || existingToolDefect.status === 'OUT_OF_SCOPE_REFUSED')
          );
          const existingKeyIsTerminal = Boolean(
            existingKeyDefect
            && (existingKeyDefect.capExceeded === true
              || existingKeyDefect.status === 'OUT_OF_SCOPE_REFUSED')
          );
          const toolDefectObj = {
            status: report.status,
            toolName: eventToolName,
            ...(contractId ? { contractId } : {}),
            defects: report.defects,
            retryStreak: nextStreak,
            maxRetries: maxContractRetries,
            capExceeded,
            refusalRecorded,
            correctivePrompt: activePrompt,
            refusalMessage: report.refusalMessage
          };
          // Preserve existing terminal refusal on the same key/tool against late retryable outcomes
          if (!existingKeyIsTerminal || capExceeded || report.status === 'OUT_OF_SCOPE_REFUSED') {
            if (existingKeyDefect?.status !== 'OUT_OF_SCOPE_REFUSED' || report.status === 'OUT_OF_SCOPE_REFUSED') {
              defectsByKey[defectKey] = toolDefectObj;
            }
          }
          if (
            (capExceeded || report.status === 'OUT_OF_SCOPE_REFUSED')
            && existingToolDefect?.status !== 'OUT_OF_SCOPE_REFUSED'
          ) {
            defectsByTool[eventToolName] = toolDefectObj;
          }
          syncDefectProjections();
          const effectiveTerminal = existingToolIsTerminal ? existingToolDefect : existingKeyIsTerminal ? existingKeyDefect : null;
          contractOutcome = {
            valid: false,
            status: report.status,
            defects: report.defects,
            retryStreak: nextStreak,
            maxRetries: maxContractRetries,
            shouldRetry: !capExceeded && !effectiveTerminal && report.status !== 'OUT_OF_SCOPE_REFUSED',
            capExceeded: capExceeded || Boolean(effectiveTerminal),
            correctivePrompt: effectiveTerminal ? effectiveTerminal.correctivePrompt : activePrompt,
            refusalMessage: effectiveTerminal ? effectiveTerminal.refusalMessage : report.refusalMessage
          };
        } else {
          contractOutcome = {
            valid: true,
            status: 'VALID',
            defects: [],
            retryStreak: 0,
            maxRetries: null,
            shouldRetry: false,
            capExceeded: false,
            correctivePrompt: null,
            refusalMessage: null
          };
        }
      }

      if (effectiveOk) {
        const validatedContractId =
          contractOutcome && contractOutcome.valid === true
            ? computeOutputContractId(rawOutputContract)
            : '';
        if (contractOutcome && contractOutcome.valid === true) {
          const matchedKey = makeDefectKey(eventToolName, validatedContractId);
          const existingForKey = Object.hasOwn(defectsByKey, matchedKey)
            ? defectsByKey[matchedKey]
            : null;
          if (
            existingForKey
            && !existingForKey.capExceeded
            && existingForKey.status !== 'OUT_OF_SCOPE_REFUSED'
          ) {
            delete defectsByKey[matchedKey];
            delete streaksByKey[matchedKey];
          }
          // Also clear legacy key-less defect entry for this tool if it had no contractId
          const legacyEmptyKey = makeDefectKey(eventToolName, '');
          if (legacyEmptyKey !== matchedKey && Object.hasOwn(defectsByKey, legacyEmptyKey)) {
            const legacyObj = defectsByKey[legacyEmptyKey];
            if (
              legacyObj
              && !legacyObj.contractId
              && !legacyObj.capExceeded
              && legacyObj.status !== 'OUT_OF_SCOPE_REFUSED'
            ) {
              delete defectsByKey[legacyEmptyKey];
              delete streaksByKey[legacyEmptyKey];
            }
          }
          syncDefectProjections();
        }
      }

      const isUnknownCommit = !effectiveOk && isEventMutating && (timedOut || explicitUnknownCommit);
      const nextStatus = effectiveOk
        ? 'COMMITTED'
        : isUnknownCommit
          ? 'UNKNOWN_COMMIT'
          : contractOutcome && !contractOutcome.valid
            ? contractOutcome.status
            : 'FAILED';
      const currentMutationRev = Number(sessionRow.mutation_rev ?? 0);
      const nextOutcomeSeq = Number(sessionRow.outcome_seq ?? 0) + 1;
      const eventInterceptMutRev = Number(eventRow.intercept_mutation_rev ?? 0);
      let crossedLegacyMutation = false;
      if (eventInterceptMutRev === 0 && eventInterceptMutRev >= currentMutationRev) {
        const eventCreatedMs = Number(eventRow.created_at_ms ?? 0);
        const eventRid = Number(eventRow._rid ?? 0);
        const laterLegacyMut = db.queryOne(
          `SELECT 1 AS hit
           FROM grounded_events
           WHERE session_id = ?
             AND is_mutating = 1
             AND (status IN ('COMMITTED', 'UNKNOWN_COMMIT') OR execution_confirmed = 1)
             AND (created_at_ms > ? OR (created_at_ms = ? AND rowid > ?))
           LIMIT 1`,
          [sessionId, eventCreatedMs, eventCreatedMs, eventRid]
        );
        const persistedConfirmedMut =
          nextDriftState.lastConfirmedMutation
          && typeof nextDriftState.lastConfirmedMutation === 'object'
            ? nextDriftState.lastConfirmedMutation
            : null;
        const persistedIsLater = Boolean(
          persistedConfirmedMut
          && (
            Number(persistedConfirmedMut.created_at_ms ?? 0) > eventCreatedMs
            || (
              Number(persistedConfirmedMut.created_at_ms ?? 0) === eventCreatedMs
              && Number(persistedConfirmedMut.rid ?? 0) > eventRid
            )
          )
        );
        crossedLegacyMutation = Boolean(laterLegacyMut || persistedIsLater);
      }
      const verificationIsFresh = eventInterceptMutRev >= currentMutationRev && !crossedLegacyMutation;
      let nextMutationRev = currentMutationRev;
      let committedMutations = Number(sessionRow.committed_mutations || 0);
      let committedReads = Number(sessionRow.committed_reads || 0);
      let exploratoryReads = Number(sessionRow.exploratory_reads || 0);
      let timeoutsWithPartialStdout = Number(sessionRow.timeouts_with_partial_stdout || 0);
      let pending_diffs_count = Number(sessionRow.pending_diffs_count || 0);
      let latest_verification_passed = Number(sessionRow.latest_verification_passed ?? 1);
      const prevDiffVerifyNudges = normalizeNonNegativeInt(nextDriftState.diffVerifyNudges, 0);
      let pendingDiffsBeforeInlineClear = pending_diffs_count;
      let inlineVerifyClearedPendingDiffs = false;
      let inlineVerificationCredited = false;
      let verificationSucceededFresh = false;
      let explicitFreshVerificationPassed = false;
      let staleVerificationIgnored = false;

      if (timedOut) {
        timeoutsWithPartialStdout += 1;
      }

      const mutatingWriteConfirmed = isOk && Number(eventRow.is_mutating) === 1;
      if (mutatingWriteConfirmed || (isEventMutating && (nextStatus === 'COMMITTED' || isUnknownCommit))) {
        nextMutationRev += 1;
      }
      if (mutatingWriteConfirmed) {
        const eventCreatedMs = Number(eventRow.created_at_ms ?? 0);
        const eventRid = Number(eventRow._rid ?? 0);
        const prevConfirmed =
          nextDriftState.lastConfirmedMutation && typeof nextDriftState.lastConfirmedMutation === 'object'
            ? nextDriftState.lastConfirmedMutation
            : null;
        if (
          !prevConfirmed
          || eventCreatedMs > Number(prevConfirmed.created_at_ms ?? 0)
          || (
            eventCreatedMs === Number(prevConfirmed.created_at_ms ?? 0)
            && eventRid > Number(prevConfirmed.rid ?? 0)
          )
        ) {
          nextDriftState.lastConfirmedMutation = {
            event_id: eventRow.event_id,
            created_at_ms: eventCreatedMs,
            rid: eventRid
          };
        }
      }

      const rawReconciledOutcome = String(
        safeParams.reconciled_outcome ?? safeParams.reconciledOutcome ?? ''
      ).trim().toUpperCase();
      const readConsistency = String(
        safeParams.read_consistency ?? safeParams.readConsistency ?? ''
      ).trim().toUpperCase();
      const isNonAuthoritativeRead =
        readConsistency === 'EVENTUAL'
        || safeParams.authoritative_read === false
        || safeParams.authoritativeRead === false;
      const effectiveReconciledOutcome =
        rawReconciledOutcome === 'ALREADY_APPLIED'
          ? 'ALREADY_APPLIED'
          : isNonAuthoritativeRead
            ? 'INCONCLUSIVE'
            : rawReconciledOutcome;
      const reconciledCallSig = String(
        safeParams.reconciled_call_signature ?? safeParams.reconciledCallSignature ?? ''
      ).trim();
      const isInconclusiveReconciliation =
        !isEventMutating && effectiveReconciledOutcome === 'INCONCLUSIVE';
      const preEventIssues = safeParseJsonArray(eventRow.issues_json);
      const interceptReconcileBinding =
        preEventIssues.find((it) => it && it.code === 'RECONCILIATION_BINDING') || null;
      const baseEventIssues =
        contractOutcome && !contractOutcome.valid
          ? contractOutcome.defects
          : preEventIssues;
      const nextEventIssues = isInconclusiveReconciliation
        ? [
            ...baseEventIssues.filter((it) => it?.code !== 'RECONCILIATION_INCONCLUSIVE'),
            { code: 'RECONCILIATION_INCONCLUSIVE' }
          ]
        : baseEventIssues;
      const nextEventIssuesJson = JSON.stringify(nextEventIssues);

      const now = Date.now();
      const executionConfirmedVal = mutatingWriteConfirmed || nextStatus === 'COMMITTED' ? 1 : 0;
      const updateRes = db.run(
        `UPDATE grounded_events
         SET status = ?, execution_confirmed = ?, issues_json = ?, result_preview = ?, outcome_seq = ?, updated_at_ms = ?
         WHERE event_id = ? AND session_id = ? AND status = 'PENDING'`,
        [nextStatus, executionConfirmedVal, nextEventIssuesJson, truncatedPreview, nextOutcomeSeq, now, eventRow.event_id, sessionId]
      );
      if (Number(updateRes?.changes ?? 0) !== 1) {
        outcomeErrorEnvelope = errorEnvelope(
          'NOT_FOUND',
          'Matching PENDING tool event was already finalized',
          {
            session_id: sessionId,
            event_id: eventRow.event_id,
            call_signature: eventRow.call_signature || null
          },
          'krusch_grounded_outcome'
        );
        return;
      }

      // Reconcile UNKNOWN_COMMIT targets BEFORE consolidated verification/stall evaluation (#8, #9, #12, #17)
      const findTargetUnknownCommitRow = () => {
        const reconciledSet = new Set(
          Array.isArray(nextDriftState.reconciledNotAppliedEventIds)
            ? nextDriftState.reconciledNotAppliedEventIds.map((id) => String(id))
            : []
        );
        if (interceptReconcileBinding?.binding_unmatched === true) {
          return null;
        }
        const hasAllowedArray = Boolean(
          interceptReconcileBinding && Array.isArray(interceptReconcileBinding.allowed_target_ids)
        );
        if (hasAllowedArray && interceptReconcileBinding.allowed_target_ids.length === 0) {
          return null;
        }
        const allowedAtInterceptSet = hasAllowedArray
          ? new Set(interceptReconcileBinding.allowed_target_ids.map((id) => String(id)))
          : null;
        const boundTargetId =
          interceptReconcileBinding && typeof interceptReconcileBinding.target_event_id === 'string'
            ? interceptReconcileBinding.target_event_id
            : '';
        const readRowId = Number(eventRow._rid ?? 0);
        const isEligibleCandidate = (row) => {
          if (!row?.event_id) return false;
          const eid = String(row.event_id);
          if (reconciledSet.has(eid)) return false;
          if (readRowId > 0 && Number(row._rid ?? 0) >= readRowId) return false;
          if (allowedAtInterceptSet && !allowedAtInterceptSet.has(eid)) return false;
          return true;
        };
        if (reconciledCallSig) {
          const sigCandidates = db.query(
            `SELECT rowid AS _rid, event_id, tool_name, call_signature, canonical_args_json, result_preview
             FROM grounded_events
             WHERE session_id = ? AND call_signature = ? AND status = 'UNKNOWN_COMMIT'
             ORDER BY rowid DESC`,
            [sessionId, reconciledCallSig]
          ).filter(isEligibleCandidate);
          if (boundTargetId) {
            const boundMatch = sigCandidates.find((r) => String(r.event_id) === boundTargetId);
            return boundMatch || null;
          }
          return sigCandidates.length === 1 ? sigCandidates[0] : null;
        }
        if (interceptReconcileBinding?.requires_explicit_target === true) {
          return null;
        }
        if (boundTargetId) {
          const boundRow = db.queryOne(
            `SELECT rowid AS _rid, event_id, tool_name, call_signature, canonical_args_json, result_preview
             FROM grounded_events
             WHERE session_id = ? AND event_id = ? AND status = 'UNKNOWN_COMMIT'
             LIMIT 1`,
            [sessionId, boundTargetId]
          );
          return isEligibleCandidate(boundRow) ? boundRow : null;
        }
        if (interceptReconcileBinding) {
          // Intercept binding exists without a bound single target and caller omitted reconciled_call_signature.
          return null;
        }
        const unresolvedCandidates = db.query(
          `SELECT rowid AS _rid, event_id, tool_name, call_signature, canonical_args_json, result_preview
           FROM grounded_events
           WHERE session_id = ? AND status = 'UNKNOWN_COMMIT'
           ORDER BY rowid DESC`,
          [sessionId]
        ).filter(isEligibleCandidate);
        // Only auto-bind legacy rows (without intercept binding) when there is a single unambiguous unresolved write.
        return unresolvedCandidates.length === 1 ? unresolvedCandidates[0] : null;
      };

      const consumeUncertainTargetPaths = (targetUcRow) => {
        const targetEventIdStr = String(targetUcRow.event_id);
        const targetUcArgs = safeParseJsonObject(targetUcRow.canonical_args_json);
        const ucPathsByEvent =
          nextDriftState.uncertainMutatedPathsByEventId
          && typeof nextDriftState.uncertainMutatedPathsByEventId === 'object'
          && !Array.isArray(nextDriftState.uncertainMutatedPathsByEventId)
            ? { ...nextDriftState.uncertainMutatedPathsByEventId }
            : {};
        const persistedTargetPaths = Array.isArray(ucPathsByEvent[targetEventIdStr])
          ? ucPathsByEvent[targetEventIdStr].map((p) => normalizeTrackedRelPath(p)).filter(Boolean)
          : [];
        const targetUcPaths = Array.from(new Set([
          ...persistedTargetPaths,
          ...extractMutatedPathsFromArgs(targetUcArgs)
        ]));
        if (Object.hasOwn(ucPathsByEvent, targetEventIdStr)) {
          delete ucPathsByEvent[targetEventIdStr];
          nextDriftState.uncertainMutatedPathsByEventId = ucPathsByEvent;
        }
        if (targetUcPaths.length > 0 && Array.isArray(nextDriftState.uncertainMutatedPaths)) {
          const stillUncertain = new Set();
          for (const remPaths of Object.values(ucPathsByEvent)) {
            if (Array.isArray(remPaths)) {
              for (const rp of remPaths) {
                const nrp = normalizeTrackedRelPath(rp);
                if (nrp) stillUncertain.add(nrp);
              }
            }
          }
          const targetPathSet = new Set(targetUcPaths);
          nextDriftState.uncertainMutatedPaths = nextDriftState.uncertainMutatedPaths
            .map((p) => normalizeTrackedRelPath(p))
            .filter((p) => p && (!targetPathSet.has(p) || stillUncertain.has(p)));
        }
        return { targetUcArgs, targetUcPaths };
      };

      let promotedTargetUcRow = null;
      if (effectiveOk && !isEventMutating && effectiveReconciledOutcome === 'ALREADY_APPLIED') {
        const targetUcRow = findTargetUnknownCommitRow();
        if (targetUcRow?.event_id) {
          const promoRes = db.run(
            `UPDATE grounded_events
             SET status = 'COMMITTED', execution_confirmed = 1, outcome_seq = ?, updated_at_ms = ?
             WHERE event_id = ? AND session_id = ? AND status = 'UNKNOWN_COMMIT'`,
            [nextOutcomeSeq, now, targetUcRow.event_id, sessionId]
          );
          if (Number(promoRes?.changes ?? 0) === 1) {
            promotedTargetUcRow = targetUcRow;
            committedMutations += 1;
            nextMutationRev += 1;
            const { targetUcArgs, targetUcPaths } = consumeUncertainTargetPaths(targetUcRow);
            if (targetUcPaths.length > 0) {
              const mutatedSet = new Set(
                Array.isArray(nextDriftState.sessionMutatedPaths)
                  ? nextDriftState.sessionMutatedPaths
                      .map((p) => normalizeTrackedRelPath(p))
                      .filter(Boolean)
                  : []
              );
              for (const tp of targetUcPaths) {
                mutatedSet.add(tp);
              }
              nextDriftState.sessionMutatedPaths = Array.from(mutatedSet);
            }
            const promotedBasePrism =
              nextDriftState.prismState
              && typeof nextDriftState.prismState === 'object'
              && nextDriftState.prismState.taskIntent
                ? nextDriftState.prismState
                : createPrismInitialState({
                    goal: sessionRow.goal,
                    allowedScopes: safeParseJsonArray(sessionRow.allowed_scopes_json)
                  });
            nextDriftState.prismState = advancePrismState(promotedBasePrism, {
              status: 'COMMITTED',
              toolName: String(targetUcRow.tool_name ?? ''),
              args: targetUcArgs,
              observation: String(targetUcRow.result_preview ?? '')
            });
          }
        }
      } else if (effectiveOk && !isEventMutating && effectiveReconciledOutcome === 'NOT_APPLIED') {
        const targetUcRow = findTargetUnknownCommitRow();
        if (targetUcRow?.event_id) {
          const reconciledIds = new Set(
            Array.isArray(nextDriftState.reconciledNotAppliedEventIds)
              ? nextDriftState.reconciledNotAppliedEventIds.map((id) => String(id))
              : []
          );
          reconciledIds.add(String(targetUcRow.event_id));
          nextDriftState.reconciledNotAppliedEventIds = Array.from(reconciledIds);
          consumeUncertainTargetPaths(targetUcRow);
        }
      }

      if (effectiveOk || mutatingWriteConfirmed) {
        if (Number(eventRow.is_mutating) === 1) {
          committedMutations += 1;
          const exemptCleanupDiff =
            pending_diffs_count === 0
            && latest_verification_passed === 1
            && activeEvolvedRules.some(
              (rule) =>
                rule.action === SYNTHESIZED_RULE_ACTIONS.EXEMPT_CLEANUP_DIFF
                && matchesEvolvedRule(rule, eventToolName, eventCommandText)
            );
          if (!exemptCleanupDiff) {
            pending_diffs_count = Math.max(0, pending_diffs_count + pendingDiffsDelta);
            if (pendingDiffsDelta > 0 && !(effectiveOk && verificationPassed === true && verificationIsFresh)) {
              latest_verification_passed = 0;
            }
          }
        } else {
          committedReads += 1;
          if (Number(eventRow.is_foraging) === 1) {
            exploratoryReads += 1;
          }
          if (promotedTargetUcRow && pendingDiffsDelta > 0) {
            pending_diffs_count = Math.max(0, pending_diffs_count + pendingDiffsDelta);
            if (!(effectiveOk && verificationPassed === true && verificationIsFresh)) {
              latest_verification_passed = 0;
            }
          }
          if (verificationPassed === undefined) {
            const creditInlineVerify = activeEvolvedRules.some(
              (rule) =>
                rule.action === SYNTHESIZED_RULE_ACTIONS.CREDIT_INLINE_VERIFY
                && matchesEvolvedRule(rule, eventToolName, eventCommandText)
            );
            if (creditInlineVerify) {
              inlineVerificationCredited = true;
              if (verificationIsFresh) {
                latest_verification_passed = 1;
                verificationSucceededFresh = true;
                if (clearPendingDiffs !== false) {
                  pendingDiffsBeforeInlineClear = pending_diffs_count;
                  pending_diffs_count = 0;
                  inlineVerifyClearedPendingDiffs = true;
                }
              } else {
                staleVerificationIgnored = true;
              }
            }
          }
        }
      }

      const progressEvidenceValid = verificationIsFresh && effectiveOk;

      if (typeof verificationPassed === 'boolean') {
        if (!verificationIsFresh) {
          staleVerificationIgnored = true;
        } else if (!effectiveOk) {
          // Unsuccessful/timed-out verifier outcomes must not alter verification credit.
        } else if (verificationPassed === false) {
          latest_verification_passed = 0;
        } else {
          latest_verification_passed = 1;
          verificationSucceededFresh = true;
          explicitFreshVerificationPassed = true;
          if (clearPendingDiffs !== false) {
            pending_diffs_count = 0;
          }
        }
      }

      if (verificationSucceededFresh) {
        nextDriftState.diffVerifyNudges = 0;
      }

      const rawPassedCases =
        safeParams.passed_cases !== undefined ? safeParams.passed_cases : safeParams.passedCases;
      const passedCases = isFiniteNumericInput(rawPassedCases) ? Number(rawPassedCases) : undefined;
      const rawTotalCases =
        safeParams.total_cases !== undefined ? safeParams.total_cases : safeParams.totalCases;
      const totalCases = isFiniteNumericInput(rawTotalCases) ? Number(rawTotalCases) : undefined;
      const resetMutationStall = Boolean(
        safeParams.reset_mutation_stall === true || safeParams.resetMutationStall === true
      );

      if (isEventMutating) {
        const extraMutated = safeParams.mutated_paths ?? safeParams.mutatedPaths ?? null;
        const touchedPaths = extractMutatedPathsFromArgs(eventArgs, extraMutated);
        if (touchedPaths.length > 0) {
          if (mutatingWriteConfirmed || nextStatus === 'COMMITTED') {
            const mutatedSet = new Set(
              Array.isArray(nextDriftState.sessionMutatedPaths)
                ? nextDriftState.sessionMutatedPaths
                    .map((p) => normalizeTrackedRelPath(p))
                    .filter(Boolean)
                : []
            );
            for (const tp of touchedPaths) {
              mutatedSet.add(tp);
            }
            nextDriftState.sessionMutatedPaths = Array.from(mutatedSet);
          } else if (isUnknownCommit) {
            // Keep uncertain targets separate from confirmed sessionMutatedPaths so NOT_APPLIED never exempts upstream drift.
            const uncertainSet = new Set(
              Array.isArray(nextDriftState.uncertainMutatedPaths)
                ? nextDriftState.uncertainMutatedPaths
                    .map((p) => normalizeTrackedRelPath(p))
                    .filter(Boolean)
                : []
            );
            for (const tp of touchedPaths) {
              uncertainSet.add(tp);
            }
            nextDriftState.uncertainMutatedPaths = Array.from(uncertainSet);
            const ucPathsByEvent =
              nextDriftState.uncertainMutatedPathsByEventId
              && typeof nextDriftState.uncertainMutatedPathsByEventId === 'object'
              && !Array.isArray(nextDriftState.uncertainMutatedPathsByEventId)
                ? { ...nextDriftState.uncertainMutatedPathsByEventId }
                : {};
            ucPathsByEvent[String(eventRow.event_id)] = Array.from(new Set(touchedPaths));
            nextDriftState.uncertainMutatedPathsByEventId = ucPathsByEvent;
          }
        }
      }

      const effectiveMutatedForStall = mutatingWriteConfirmed || Boolean(promotedTargetUcRow);
      const passedCasesForStall = progressEvidenceValid ? passedCases : undefined;
      const totalCasesForStall = progressEvidenceValid ? totalCases : undefined;
      const verificationForStall = !progressEvidenceValid
        ? undefined
        : typeof verificationPassed === 'boolean'
          ? verificationPassed
          : (inlineVerificationCredited ? true : undefined);
      const shouldEvalMutationStall =
        effectiveMutatedForStall
        || typeof verificationForStall === 'boolean'
        || Number.isFinite(Number(passedCasesForStall));

      const prevMutationStall = nextDriftState.mutationStall;
      const computeMutationStall = (priorRaw, { isMutating, passedVal, totalVal, verifiedVal, resetFlag }) => {
        const shouldEval =
          isMutating
          || typeof verifiedVal === 'boolean'
          || Number.isFinite(Number(passedVal));
        if (!shouldEval && !resetFlag) return priorRaw;
        const priorMutStall = priorRaw && typeof priorRaw === 'object' ? priorRaw : {};
        let nextMutStall = {
          stalledStreak: normalizeNonNegativeInt(priorMutStall.stalledStreak, 0),
          bestPassedCases: isFiniteNumericInput(priorMutStall.bestPassedCases)
            ? Math.max(0, Math.trunc(Number(priorMutStall.bestPassedCases)))
            : null,
          mutationsSinceLastEval: normalizeNonNegativeInt(priorMutStall.mutationsSinceLastEval, 0),
          stalledHolds: normalizeNonNegativeInt(priorMutStall.stalledHolds, 0)
        };
        if (shouldEval) {
          const stallEval = evaluateMutationStallGuard({
            priorState: nextMutStall,
            isMutating,
            passedCases: passedVal,
            totalCases: totalVal,
            verificationPassed: verifiedVal,
            maxStalledMutations: nextDriftState.maxStalledMutations ?? 3
          });
          nextMutStall = stallEval.nextState;
        }
        if (resetFlag) {
          nextMutStall = {
            ...nextMutStall,
            stalledStreak: 0,
            mutationsSinceLastEval: 0
          };
        }
        return nextMutStall;
      };

      if (shouldEvalMutationStall || resetMutationStall) {
        nextDriftState.mutationStall = computeMutationStall(prevMutationStall, {
          isMutating: effectiveMutatedForStall,
          passedVal: passedCasesForStall,
          totalVal: totalCasesForStall,
          verifiedVal: verificationForStall,
          resetFlag: resetMutationStall
        });
      }

      const rawRegroundDigests =
        safeParams.reground_file_digests ?? safeParams.regroundFileDigests ?? null;
      let updatedFileDigestsJson = null;
      /** @type {Record<string, string | null> | null} */
      let updatedFileDigestsPatch = null;
      const loadNormalizedDigests = () => {
        const rawExisting = safeParseJsonObject(sessionRow.file_digests_json);
        const normalized = Object.create(null);
        for (const [ek, ev] of Object.entries(rawExisting)) {
          const nk = normalizeTrackedRelPath(ek);
          if (!nk || ev === null || ev === undefined || ev === '') continue;
          normalized[nk] = String(ev);
        }
        return normalized;
      };
      if (
        effectiveOk
        && rawRegroundDigests
        && typeof rawRegroundDigests === 'object'
        && !Array.isArray(rawRegroundDigests)
      ) {
        if (!verificationIsFresh) {
          // Reject stale re-grounding outcomes intercepted before drift/baseline advance (#15)
          staleVerificationIgnored = true;
        } else {
          const mergedDigests = loadNormalizedDigests();
          const patchObj = Object.create(null);
          const regroundedPaths = [];
          let baselineChanged = false;
          for (const [rk, rv] of Object.entries(rawRegroundDigests)) {
            const nk = normalizeTrackedRelPath(rk);
            if (!nk) continue;
            regroundedPaths.push(nk);
            const prevVal = Object.hasOwn(mergedDigests, nk) ? mergedDigests[nk] : null;
            if (rv === null || rv === undefined || rv === '') {
              if (prevVal !== null) {
                baselineChanged = true;
              }
              delete mergedDigests[nk];
              patchObj[nk] = null;
            } else {
              const nextVal = String(rv);
              if (prevVal !== nextVal) {
                baselineChanged = true;
              }
              mergedDigests[nk] = nextVal;
              patchObj[nk] = nextVal;
            }
          }
          for (const [mk, mv] of Object.entries(mergedDigests)) {
            if (!Object.hasOwn(patchObj, mk)) {
              patchObj[mk] = mv;
            }
          }
          updatedFileDigestsPatch = { ...patchObj };
          updatedFileDigestsJson = JSON.stringify({ ...mergedDigests });

          let clearedAnyDrift = false;
          if (regroundedPaths.length > 0 && Array.isArray(nextDriftState.unresolvedSourceDrift)) {
            const regroundSet = new Set(regroundedPaths);
            const prevDriftLen = nextDriftState.unresolvedSourceDrift.length;
            const remainingDrift = nextDriftState.unresolvedSourceDrift.filter(
              (df) => !regroundSet.has(normalizeTrackedRelPath(df?.path ?? df))
            );
            clearedAnyDrift = remainingDrift.length < prevDriftLen;
            nextDriftState.unresolvedSourceDrift = remainingDrift;
            nextDriftState.sourceReverificationRequired = true;
          }
          if (baselineChanged || clearedAnyDrift) {
            // Advance verification/memo revision so pre-reground verifiers and memos cannot satisfy the new baseline.
            nextMutationRev += 1;
            if (!explicitFreshVerificationPassed) {
              latest_verification_passed = 0;
              if (inlineVerifyClearedPendingDiffs) {
                pending_diffs_count = pendingDiffsBeforeInlineClear;
              }
              if (verificationSucceededFresh) {
                nextDriftState.diffVerifyNudges = prevDiffVerifyNudges;
                verificationSucceededFresh = false;
              }
              if (inlineVerificationCredited && typeof verificationPassed !== 'boolean') {
                const reevaluatedStall = computeMutationStall(prevMutationStall, {
                  isMutating: effectiveMutatedForStall,
                  passedVal: passedCasesForStall,
                  totalVal: totalCasesForStall,
                  verifiedVal: undefined,
                  resetFlag: resetMutationStall
                });
                if (reevaluatedStall === undefined) {
                  delete nextDriftState.mutationStall;
                } else {
                  nextDriftState.mutationStall = reevaluatedStall;
                }
              }
            }
          }
        }
      }

      if (isUnknownCommit) {
        const extraMutatedForUc = safeParams.mutated_paths ?? safeParams.mutatedPaths ?? null;
        const ucTargetPaths = extractMutatedPathsFromArgs(eventArgs, extraMutatedForUc);
        if (ucTargetPaths.length > 0) {
          const mergedDigests = updatedFileDigestsJson !== null
            ? safeParseJsonObject(updatedFileDigestsJson)
            : loadNormalizedDigests();
          const patchObj = updatedFileDigestsPatch
            ? { ...updatedFileDigestsPatch }
            : Object.create(null);
          let removedAny = false;
          for (const tp of ucTargetPaths) {
            const nk = normalizeTrackedRelPath(tp);
            if (!nk) continue;
            if (Object.hasOwn(mergedDigests, nk)) {
              delete mergedDigests[nk];
              removedAny = true;
            }
            patchObj[nk] = null;
          }
          if (removedAny || Object.keys(patchObj).length > 0) {
            updatedFileDigestsPatch = { ...patchObj };
            updatedFileDigestsJson = JSON.stringify({ ...mergedDigests });
          }
        }
      }

      if (explicitFreshVerificationPassed) {
        const unresolved = Array.isArray(nextDriftState.unresolvedSourceDrift)
          ? nextDriftState.unresolvedSourceDrift
          : [];
        if (unresolved.length === 0) {
          delete nextDriftState.sourceReverificationRequired;
          delete nextDriftState.unresolvedSourceDrift;
        }
      }

      // Advance verdict-free PrismGuard State Tracker strictly on confirmed `COMMITTED` outcomes (`arXiv:2612.06137`)
      if (nextStatus === 'COMMITTED') {
        const basePrismState =
          nextDriftState.prismState
          && typeof nextDriftState.prismState === 'object'
          && nextDriftState.prismState.taskIntent
            ? nextDriftState.prismState
            : createPrismInitialState({
                goal: sessionRow.goal,
                allowedScopes: safeParseJsonArray(sessionRow.allowed_scopes_json)
              });
        let obsForPrism = truncatedPreview;
        if (typeof toolOutputPayload === 'string') {
          obsForPrism = toolOutputPayload.slice(0, 16384);
        } else if (toolOutputPayload !== undefined && toolOutputPayload !== null) {
          const serializedToolOutput = safeSerializeLiteralArgs(toolOutputPayload, 16384);
          if (serializedToolOutput && serializedToolOutput !== '{}') {
            obsForPrism = serializedToolOutput;
          }
        }
        nextDriftState.prismState = advancePrismState(basePrismState, {
          status: 'COMMITTED',
          toolName: eventToolName,
          args: eventArgs,
          observation: obsForPrism
        });
      }

      db.run(
        `UPDATE grounded_sessions
         SET committed_mutations = ?,
             committed_reads = ?,
             exploratory_reads = ?,
             timeouts_with_partial_stdout = ?,
             pending_diffs_count = ?,
             latest_verification_passed = ?,
             mutation_rev = ?,
             outcome_seq = ?,
             drift_state_json = ?,
             file_digests_json = COALESCE(?, file_digests_json),
             updated_at_ms = ?
         WHERE session_id = ? AND session_generation = ?`,
        [
          committedMutations,
          committedReads,
          exploratoryReads,
          timeoutsWithPartialStdout,
          pending_diffs_count,
          latest_verification_passed,
          nextMutationRev,
          nextOutcomeSeq,
          JSON.stringify(nextDriftState),
          updatedFileDigestsJson,
          now,
          sessionId,
          capturedGeneration
        ]
      );

      outcomeResult = {
        sessionRow,
        capturedGeneration,
        nextOutcomeSeq,
        eventRow,
        eventArgs,
        nextStatus,
        effectiveOk,
        mutatingWriteConfirmed,
        isUnknownCommit,
        effectiveReconciledOutcome,
        eventInterceptMutRev,
        crossedLegacyMutation,
        nextMutationRev,
        truncatedPreview,
        formattedTimeout,
        updatedFileDigestsPatch,
        pending_diffs_count,
        latest_verification_passed,
        nextDriftState,
        contractOutcome,
        staleVerificationIgnored
      };
    });

    if (outcomeErrorEnvelope) {
      return outcomeErrorEnvelope;
    }

    const {
      sessionRow,
      capturedGeneration,
      nextOutcomeSeq,
      eventRow,
      eventArgs,
      nextStatus,
      effectiveOk,
      mutatingWriteConfirmed,
      isUnknownCommit,
      effectiveReconciledOutcome,
      eventInterceptMutRev,
      crossedLegacyMutation,
      nextMutationRev,
      truncatedPreview,
      formattedTimeout,
      updatedFileDigestsPatch,
      pending_diffs_count,
      latest_verification_passed,
      nextDriftState,
      contractOutcome,
      staleVerificationIgnored
    } = outcomeResult;

    // Fence all post-commit tracker patches against replacement sessions and newer interleaved commits (#1, #16)
    const refreshedSessionRow = loadSessionRow(sessionId);
    const postCommitMatchesGeneration = Boolean(
      refreshedSessionRow
      && String(refreshedSessionRow.session_generation ?? '') === capturedGeneration
    );
    const postCommitMatchesExactSnapshot = Boolean(
      postCommitMatchesGeneration
      && Number(refreshedSessionRow.mutation_rev ?? 0) === nextMutationRev
      && Number(refreshedSessionRow.outcome_seq ?? 0) === nextOutcomeSeq
    );

    if (postCommitMatchesGeneration) {
      const tracker = getOrHydrateTracker(refreshedSessionRow);
      if (postCommitMatchesExactSnapshot) {
        if (updatedFileDigestsPatch && typeof tracker.seedTurnZero === 'function') {
          tracker.seedTurnZero({ fileDigests: updatedFileDigestsPatch });
        }
        if (effectiveOk) {
          if (Number(eventRow.is_mutating) === 0) {
            // Do not repopulate readMemo from late pre-mutation reads (including legacy pre-migration reads) or INCONCLUSIVE reconciliation reads.
            const readStillCurrent = eventInterceptMutRev === nextMutationRev;
            if (readStillCurrent && !crossedLegacyMutation && effectiveReconciledOutcome !== 'INCONCLUSIVE') {
              tracker.recordReadMemo(eventRow.call_signature, {
                preview: truncatedPreview,
                step: Number(eventRow.step || 0)
              });
            }
          } else if (typeof tracker.clearReadMemo === 'function') {
            tracker.clearReadMemo();
          }
        } else if (mutatingWriteConfirmed || nextMutationRev !== Number(sessionRow.mutation_rev ?? 0)) {
          if (typeof tracker.clearReadMemo === 'function') {
            tracker.clearReadMemo();
          }
        } else if (isUnknownCommit) {
          if (typeof tracker.clearReadMemo === 'function') {
            tracker.clearReadMemo();
          }
          const targetRelPaths = extractMutatedPathsFromArgs(
            eventArgs,
            safeParams.mutated_paths ?? safeParams.mutatedPaths ?? null
          );
          for (const relP of targetRelPaths) {
            if (relP && typeof tracker.recordFileDigest === 'function') {
              tracker.recordFileDigest(String(relP), null);
            }
          }
        }
      }
    }

    if (timedOut && formattedTimeout) {
      return okEnvelope(
        'krusch_grounded_outcome',
        `Recorded ${nextStatus} outcome for ${eventRow.tool_name} with preserved partial stdout`,
        {
          session_id: sessionId,
          event_id: eventRow.event_id,
          status: nextStatus,
          unknown_commit: isUnknownCommit,
          pending_diffs_count,
          latest_verification_passed,
          mutation_stall: nextDriftState.mutationStall ?? null,
          timed_out: true,
          has_final_answer: false,
          preserved_stdout: formattedTimeout.stdout,
          formatted_observation: formattedTimeout.formattedObservation
        }
      );
    }

    return okEnvelope(
      'krusch_grounded_outcome',
      contractOutcome && !contractOutcome.valid
        ? `Rejected ${eventRow.tool_name} output by deterministic contract gate (${nextStatus})`
        : `Recorded ${nextStatus} outcome for ${eventRow.tool_name}`,
      {
        session_id: sessionId,
        event_id: eventRow.event_id,
        status: nextStatus,
        unknown_commit: isUnknownCommit,
        pending_diffs_count,
        latest_verification_passed,
        mutation_stall: nextDriftState.mutationStall ?? null,
        ...(staleVerificationIgnored ? { stale_verification_ignored: true } : {}),
        ...(contractOutcome ? { output_contract: contractOutcome } : {})
      }
    );
  }

  function verifyStop(
    params = {},
    _retryAttempt = 0,
    _expectedGeneration = null,
    _retryDroppedBaselinePaths = null,
    _retryCapturedBaselineJson = null
  ) {
    let safeParams = params && typeof params === 'object' ? params : {};
    const sessionId = String(safeParams.session_id ?? safeParams.sessionId ?? '').trim();
    const sessionRow = loadSessionRow(sessionId);

    if (!sessionRow) {
      return errorEnvelope(
        'NOT_FOUND',
        `Grounded session not found: "${sessionId}"`,
        { session_id: sessionId },
        'krusch_grounded_verify_stop'
      );
    }

    const capturedGeneration = String(sessionRow.session_generation ?? '');
    const capturedMutationRev = Number(sessionRow.mutation_rev ?? 0);
    const capturedPendingDiffsDb = Number(sessionRow.pending_diffs_count ?? 0);
    const capturedLatestVerifDb = Number(sessionRow.latest_verification_passed ?? 1);
    const capturedFileDigestsJson = String(sessionRow.file_digests_json ?? '{}');
    const makeStopGenerationConflict = () => {
      trackers.delete(sessionId);
      return errorEnvelope(
        'CONFLICT',
        'Session was restarted during stop verification',
        { session_id: sessionId },
        'krusch_grounded_verify_stop'
      );
    };
    if (
      typeof _expectedGeneration === 'string'
      && capturedGeneration !== _expectedGeneration
    ) {
      return makeStopGenerationConflict();
    }
    const isPlainDigestMap = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);
    const resolvePlainCurrentDigests = (obj) => {
      if (
        Object.prototype.hasOwnProperty.call(obj, 'current_file_digests')
        && isPlainDigestMap(obj.current_file_digests)
      ) {
        return obj.current_file_digests;
      }
      if (
        Object.prototype.hasOwnProperty.call(obj, 'currentFileDigests')
        && isPlainDigestMap(obj.currentFileDigests)
      ) {
        return obj.currentFileDigests;
      }
      return null;
    };
    const normalizeDigestMap = (rawOrJson) => {
      const obj =
        typeof rawOrJson === 'string'
          ? safeParseJsonObject(rawOrJson)
          : isPlainDigestMap(rawOrJson)
            ? rawOrJson
            : {};
      const out = Object.create(null);
      for (const [k, v] of Object.entries(obj)) {
        const nk = normalizeTrackedRelPath(k);
        if (!nk || v === null || v === undefined || v === '') continue;
        out[nk] = String(v).trim();
      }
      return out;
    };
    const reconcileRetryDigestParams = ({
      paramsObj,
      previousBaselineJson,
      freshBaselineJson,
      droppedBaselinePaths
    }) => {
      const nextParams = { ...paramsObj };
      let nextDroppedBaselinePaths = droppedBaselinePaths
        ? new Set(droppedBaselinePaths)
        : null;

      if (
        typeof previousBaselineJson === 'string'
        && typeof freshBaselineJson === 'string'
        && freshBaselineJson !== previousBaselineJson
      ) {
        const previousMap = normalizeDigestMap(previousBaselineJson);
        const freshMap = normalizeDigestMap(freshBaselineJson);
        if (!nextDroppedBaselinePaths) {
          nextDroppedBaselinePaths = new Set();
        }
        const allKeys = new Set([...Object.keys(previousMap), ...Object.keys(freshMap)]);
        const unchangedBaselineKeys = [];
        for (const k of allKeys) {
          const inPrevious = Object.hasOwn(previousMap, k);
          const inFresh = Object.hasOwn(freshMap, k);
          if (inPrevious && inFresh && digestsEqual(previousMap[k], freshMap[k])) {
            if (!nextDroppedBaselinePaths.has(k)) {
              unchangedBaselineKeys.push(k);
            }
          } else {
            nextDroppedBaselinePaths.add(k);
          }
        }

        const rawCurrentMap = resolvePlainCurrentDigests(paramsObj);
        if (rawCurrentMap) {
          /** @type {Record<string, string | null>} */
          const filteredCurrent = {};
          for (const [ck, cv] of Object.entries(rawCurrentMap)) {
            const nk = normalizeTrackedRelPath(ck);
            if (!nk) continue;
            if (
              Object.hasOwn(previousMap, nk)
              && Object.hasOwn(freshMap, nk)
              && digestsEqual(previousMap[nk], freshMap[nk])
              && !nextDroppedBaselinePaths.has(nk)
            ) {
              filteredCurrent[nk] = cv;
            }
          }
          delete nextParams.current_file_digests;
          delete nextParams.currentFileDigests;
          if (Object.keys(filteredCurrent).length > 0 || unchangedBaselineKeys.length > 0) {
            nextParams.current_file_digests = filteredCurrent;
          }
        }
      }
      return { nextParams, nextDroppedBaselinePaths };
    };
    let activeDroppedBaselinePaths = _retryDroppedBaselinePaths
      ? new Set(_retryDroppedBaselinePaths)
      : null;
    if (
      typeof _retryCapturedBaselineJson === 'string'
      && capturedFileDigestsJson !== _retryCapturedBaselineJson
    ) {
      const reconciled = reconcileRetryDigestParams({
        paramsObj: safeParams,
        previousBaselineJson: _retryCapturedBaselineJson,
        freshBaselineJson: capturedFileDigestsJson,
        droppedBaselinePaths: activeDroppedBaselinePaths
      });
      safeParams = reconciled.nextParams;
      activeDroppedBaselinePaths = reconciled.nextDroppedBaselinePaths;
    }
    const buildSnapshotRetryParams = ({ freshFileDigestsJson = null } = {}) => {
      const { nextParams, nextDroppedBaselinePaths } = reconcileRetryDigestParams({
        paramsObj: safeParams,
        previousBaselineJson: capturedFileDigestsJson,
        freshBaselineJson: freshFileDigestsJson,
        droppedBaselinePaths: activeDroppedBaselinePaths
      });
      delete nextParams.pending_diffs_count;
      delete nextParams.pendingDiffsCount;
      delete nextParams.latest_verification_passed;
      delete nextParams.latestVerificationPassed;
      return { nextParams, nextDroppedBaselinePaths };
    };
    const retryVerifyStopWithFreshSnapshot = (opts = {}) => {
      if (_retryAttempt < 2) {
        const nextBaselineJson =
          typeof opts.freshFileDigestsJson === 'string'
            ? opts.freshFileDigestsJson
            : capturedFileDigestsJson;
        const { nextParams, nextDroppedBaselinePaths } = buildSnapshotRetryParams({
          ...opts,
          freshFileDigestsJson: nextBaselineJson
        });
        return verifyStop(
          nextParams,
          _retryAttempt + 1,
          capturedGeneration,
          nextDroppedBaselinePaths,
          nextBaselineJson
        );
      }
      return makeStopGenerationConflict();
    };

    const scaleProfile = hydrateScaleProfile(sessionRow);
    const assistantText = String(safeParams.assistant_text ?? safeParams.assistantText ?? '');
    const rawToolCalls = safeParams.tool_calls ?? safeParams.toolCalls;
    const toolCalls = Array.isArray(rawToolCalls) ? rawToolCalls : [];

    const rawPendingDiffs =
      safeParams.pending_diffs_count !== undefined
        ? safeParams.pending_diffs_count
        : safeParams.pendingDiffsCount;
    const pendingDiffs =
      rawPendingDiffs !== undefined && rawPendingDiffs !== null && isFiniteNumericInput(rawPendingDiffs)
        ? Math.max(0, Math.trunc(Number(rawPendingDiffs)))
        : Number(sessionRow.pending_diffs_count || 0);

    const rawLatestVerif =
      safeParams.latest_verification_passed !== undefined
        ? safeParams.latest_verification_passed
        : safeParams.latestVerificationPassed;
    const parseStrictBoolOverride = (v, fallback) => {
      if (v === true || v === 1 || v === 'true' || v === '1') return true;
      if (v === false || v === 0 || v === 'false' || v === '0') return false;
      return fallback;
    };
    const verifPassed = parseStrictBoolOverride(
      rawLatestVerif,
      Boolean(sessionRow.latest_verification_passed)
    );

    const verificationCommand =
      safeParams.verification_command
      ?? safeParams.verificationCommand
      ?? null;

    const storedDriftState = safeParseJsonObject(sessionRow.drift_state_json);
    const diffVerifyNudges = normalizeNonNegativeInt(storedDriftState.diffVerifyNudges, 0);
    const contractDefectNudges = normalizeNonNegativeInt(storedDriftState.contractDefectNudges, 0);
    const sqlInvariantNudges = normalizeNonNegativeInt(storedDriftState.sqlInvariantNudges, 0);
    const outputDefectNudges = normalizeNonNegativeInt(storedDriftState.outputDefectNudges, 0);
    const draftMechanicalNudges = normalizeNonNegativeInt(storedDriftState.draftMechanicalNudges, 0);
    const purgeSessionStreaks = () => {
      trackers.delete(sessionId);
    };
    const now = Date.now();
    const capturedDriftSig = JSON.stringify({
      unresolved: Array.isArray(storedDriftState.unresolvedSourceDrift) ? storedDriftState.unresolvedSourceDrift : [],
      reverify: storedDriftState.sourceReverificationRequired === true
    });
    const capturedDefectSig = JSON.stringify({
      single: storedDriftState.pendingUnresolvedOutputDefect ?? null,
      byKey: storedDriftState.pendingOutputDefectsByKey ?? null
    });

    const mergeStopDriftInTxn = (mutator, {
      verifyNudgesDelta = 0,
      outputDefectsDelta = 0,
      truncationDelta = 0,
      setStatus = null,
      setLatestVerificationPassed = null,
      bumpMutationRev = false,
      precondition = null
    } = {}) => {
      let genMismatch = false;
      let preconditionFailed = false;
      let preconditionResult = null;
      let didBumpMutationRev = false;
      let updatedRow = null;
      let freshFileDigestsJson = null;
      db.transaction(() => {
        const freshRow = loadSessionRow(sessionId);
        if (!freshRow || String(freshRow.session_generation ?? '') !== capturedGeneration) {
          genMismatch = true;
          return;
        }
        freshFileDigestsJson = String(freshRow.file_digests_json ?? '{}');
        const freshDrift = safeParseJsonObject(freshRow.drift_state_json);
        if (typeof precondition === 'function') {
          const check = precondition(freshDrift, freshRow);
          if (check === false || (check && typeof check === 'object' && check.ok === false)) {
            preconditionFailed = true;
            preconditionResult = check;
            return;
          }
          preconditionResult = check;
        }
        didBumpMutationRev = typeof bumpMutationRev === 'function'
          ? Boolean(bumpMutationRev(freshDrift, freshRow, preconditionResult))
          : Boolean(bumpMutationRev);
        if (typeof mutator === 'function') {
          mutator(freshDrift, freshRow, preconditionResult);
        }
        const nextMutRev = Number(freshRow.mutation_rev ?? 0) + (didBumpMutationRev ? 1 : 0);
        const setClauses = [
          'drift_state_json = ?',
          'updated_at_ms = ?'
        ];
        const sqlParams = [JSON.stringify(freshDrift), now];
        if (verifyNudgesDelta > 0) {
          setClauses.push('verify_nudges_used = verify_nudges_used + ?');
          sqlParams.push(verifyNudgesDelta);
        }
        if (outputDefectsDelta > 0) {
          setClauses.push('output_defects_caught = output_defects_caught + ?');
          sqlParams.push(outputDefectsDelta);
        }
        if (truncationDelta > 0) {
          setClauses.push('truncation_recoveries = truncation_recoveries + ?');
          sqlParams.push(truncationDelta);
        }
        if (setStatus !== null) {
          setClauses.push('status = ?');
          sqlParams.push(setStatus);
        }
        if (setLatestVerificationPassed !== null) {
          setClauses.push('latest_verification_passed = ?');
          sqlParams.push(setLatestVerificationPassed);
        }
        if (didBumpMutationRev) {
          setClauses.push('mutation_rev = mutation_rev + 1');
        }
        sqlParams.push(sessionId, capturedGeneration);
        const upd = db.run(
          `UPDATE grounded_sessions SET ${setClauses.join(', ')} WHERE session_id = ? AND session_generation = ?`,
          sqlParams
        );
        if (Number(upd?.changes ?? 0) !== 1) {
          genMismatch = true;
          return;
        }
        updatedRow = { ...freshRow, mutation_rev: nextMutRev };
      });
      if (!genMismatch && !preconditionFailed && didBumpMutationRev && updatedRow) {
        const warmEntry = trackers.get(sessionId);
        if (
          warmEntry
          && warmEntry.sessionGeneration === capturedGeneration
          && warmEntry.tracker
          && typeof warmEntry.tracker.clearReadMemo === 'function'
        ) {
          warmEntry.tracker.clearReadMemo();
          warmEntry.mutationRev = Number(updatedRow.mutation_rev);
        }
      }
      return {
        genMismatch,
        preconditionFailed,
        preconditionResult,
        didBumpMutationRev,
        updatedRow,
        freshFileDigestsJson
      };
    };

    const rawCurrentDigests = resolvePlainCurrentDigests(safeParams);
    const rawWorkspaceDir =
      safeParams.workspace_dir !== undefined ? safeParams.workspace_dir : safeParams.workspaceDir;
    const hasDriftCheckInput =
      Boolean(rawCurrentDigests)
      || (typeof rawWorkspaceDir === 'string' && rawWorkspaceDir.trim().length > 0);

    const persistedUnresolvedDrift =
      Array.isArray(storedDriftState.unresolvedSourceDrift) && storedDriftState.unresolvedSourceDrift.length > 0
        ? storedDriftState.unresolvedSourceDrift
        : null;
    const persistedReverifyRequired = storedDriftState.sourceReverificationRequired === true;

    let detectedDrift = null;
    if (hasDriftCheckInput) {
      const rawBaselineDigests = safeParseJsonObject(sessionRow.file_digests_json);
      const hasWorkspaceDir =
        typeof rawWorkspaceDir === 'string' && rawWorkspaceDir.trim().length > 0;
      const baselineDigests =
        !hasWorkspaceDir && activeDroppedBaselinePaths && activeDroppedBaselinePaths.size > 0
          ? Object.fromEntries(
              Object.entries(rawBaselineDigests).filter(([k]) => {
                const nk = normalizeTrackedRelPath(k);
                return nk && !activeDroppedBaselinePaths.has(nk);
              })
            )
          : rawBaselineDigests;
      const sessionMutatedPaths = Array.isArray(storedDriftState.sessionMutatedPaths)
        ? storedDriftState.sessionMutatedPaths
        : [];
      const drift = evaluateSourceFingerprintDrift({
        baselineDigests,
        currentDigests: rawCurrentDigests ?? null,
        workspaceDir: rawWorkspaceDir ?? null,
        sessionMutatedPaths
      });
      if (drift.drifted) {
        detectedDrift = drift;
      }
    }

    const canonicalizeDriftedFiles = (arr) => {
      if (!Array.isArray(arr)) return '[]';
      return JSON.stringify(
        arr
          .map((item) => {
            if (item && typeof item === 'object') {
              return {
                path: normalizeTrackedRelPath(item.path ?? ''),
                expectedSha256: item.expectedSha256 ?? null,
                actualSha256: item.actualSha256 ?? null,
                status: item.status ?? null
              };
            }
            return { path: normalizeTrackedRelPath(item) };
          })
          .sort((a, b) => a.path.localeCompare(b.path))
      );
    };

    const persistDetectedDrift = ({ incrementBlockCount = true, incrementNudgeCount = true } = {}) =>
      mergeStopDriftInTxn(
        (freshDrift) => {
          if (incrementBlockCount) {
            freshDrift.staleGroundingBlocks = normalizeNonNegativeInt(freshDrift.staleGroundingBlocks, 0) + 1;
          }
          freshDrift.unresolvedSourceDrift = detectedDrift.driftedFiles;
          freshDrift.sourceReverificationRequired = true;
        },
        {
          verifyNudgesDelta: incrementNudgeCount ? 1 : 0,
          setLatestVerificationPassed: 0,
          precondition: (freshDrift, freshRow) => {
            if (String(freshRow.file_digests_json ?? '{}') !== capturedFileDigestsJson) {
              return { ok: false, reason: 'baseline_digests_changed' };
            }
            if (Number(freshRow.mutation_rev ?? 0) !== capturedMutationRev) {
              return { ok: false, reason: 'mutation_rev_changed' };
            }
            const nextDriftSig = canonicalizeDriftedFiles(detectedDrift.driftedFiles);
            const prevDriftSig = canonicalizeDriftedFiles(freshDrift.unresolvedSourceDrift);
            const driftChanged =
              prevDriftSig !== nextDriftSig || freshDrift.sourceReverificationRequired !== true;
            return { ok: true, driftChanged };
          },
          bumpMutationRev: (_freshDrift, _freshRow, checkResult) => Boolean(checkResult?.driftChanged)
        }
      );

    // Gate 1: Real Unverified Staged Code/Disk Diffs ONLY when pendingDiffsCount > 0 (INV-GH-05)
    if (pendingDiffs > 0 && !verifPassed) {
      // Persist supplied source drift evidence even when pending-diff FORCE_VERIFY takes priority (#14)
      let expectedLatestVerifDb = capturedLatestVerifDb;
      if (detectedDrift) {
        const driftSave = persistDetectedDrift({ incrementBlockCount: true, incrementNudgeCount: false });
        if (driftSave.genMismatch) return makeStopGenerationConflict();
        if (driftSave.preconditionFailed) {
          return retryVerifyStopWithFreshSnapshot({
            freshFileDigestsJson: driftSave.freshFileDigestsJson
          });
        }
        expectedLatestVerifDb = 0;
      }

      // Atomically check pending mutations, revalidate Gate 1 preconditions, evaluate guard, and update nudges/status.
      let gate1GenMismatch = false;
      let gate1SnapshotChanged = false;
      let gate1FreshFileDigestsJson = null;
      let gate1PendingMutCount = 0;
      let gate1Guard = null;
      db.transaction(() => {
        const freshRow = loadSessionRow(sessionId);
        if (!freshRow || String(freshRow.session_generation ?? '') !== capturedGeneration) {
          gate1GenMismatch = true;
          return;
        }
        if (
          Number(freshRow.pending_diffs_count ?? 0) !== capturedPendingDiffsDb
          || Number(freshRow.latest_verification_passed ?? 1) !== expectedLatestVerifDb
        ) {
          gate1SnapshotChanged = true;
          gate1FreshFileDigestsJson = String(freshRow.file_digests_json ?? '{}');
          return;
        }
        const pendingMutRow = db.queryOne(
          `SELECT COUNT(*) AS cnt
           FROM grounded_events
           WHERE session_id = ? AND status = 'PENDING' AND is_mutating = 1`,
          [sessionId]
        );
        gate1PendingMutCount = Number(pendingMutRow?.cnt ?? 0);
        if (gate1PendingMutCount > 0) {
          return;
        }
        const freshDrift = safeParseJsonObject(freshRow.drift_state_json);
        const freshDiffNudges = normalizeNonNegativeInt(freshDrift.diffVerifyNudges, 0);
        gate1Guard = evaluateVerifyOnStopGuard({
          toolCalls,
          stopRequested: true,
          pendingDiffsCount: pendingDiffs,
          mutatedFilesCount: 0,
          latestVerificationPassed: verifPassed,
          verificationCommand,
          verifyRetries: freshDiffNudges,
          maxVerifyRetries: 2
        });
        if (gate1Guard.action === 'FORCE_VERIFY') {
          freshDrift.diffVerifyNudges = freshDiffNudges + 1;
          const upd = db.run(
            `UPDATE grounded_sessions
             SET drift_state_json = ?, verify_nudges_used = verify_nudges_used + 1, updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [JSON.stringify(freshDrift), now, sessionId, capturedGeneration]
          );
          if (Number(upd?.changes ?? 0) !== 1) {
            gate1GenMismatch = true;
          }
        } else if (gate1Guard.action === 'ABORT_UNVERIFIED') {
          const upd = db.run(
            `UPDATE grounded_sessions
             SET drift_state_json = ?, status = 'ABORTED', updated_at_ms = ?
             WHERE session_id = ? AND session_generation = ?`,
            [JSON.stringify(freshDrift), now, sessionId, capturedGeneration]
          );
          if (Number(upd?.changes ?? 0) !== 1) {
            gate1GenMismatch = true;
          }
        }
      });
      if (gate1GenMismatch) return makeStopGenerationConflict();
      if (gate1SnapshotChanged) {
        return retryVerifyStopWithFreshSnapshot({ freshFileDigestsJson: gate1FreshFileDigestsJson });
      }
      if (gate1PendingMutCount > 0) {
        return okEnvelope(
          'krusch_grounded_verify_stop',
          `Stop deferred: ${gate1PendingMutCount} mutating tool call(s) still PENDING`,
          {
            allowStop: false,
            shouldNudge: true,
            action: 'WAIT_PENDING_MUTATION',
            reason: 'PENDING_MUTATION_IN_FLIGHT',
            pendingMutationsCount: gate1PendingMutCount,
            nudgePrompt: `Wait for ${gate1PendingMutCount} in-flight mutating tool call(s) to finish and record their outcome before completing the session.`,
            scaleTier: scaleProfile.tier
          }
        );
      }
      if (gate1Guard.action === 'ABORT_UNVERIFIED') {
        purgeSessionStreaks();
      }

      return okEnvelope(
        'krusch_grounded_verify_stop',
        gate1Guard.action === 'FORCE_VERIFY'
          ? 'Stop blocked: unverified mutations require verification'
          : `Stop blocked (${gate1Guard.action})`,
        {
          allowStop: gate1Guard.allowStop,
          shouldNudge: gate1Guard.action === 'FORCE_VERIFY',
          action: gate1Guard.action,
          reason: gate1Guard.reason,
          nudgePrompt: gate1Guard.correctivePrompt,
          scaleTier: scaleProfile.tier
        }
      );
    }

    // Gate 1.5: Upstream Source Fingerprint Drift Invalidation (`INV-GH-14`)
    if (detectedDrift) {
      const driftSave = persistDetectedDrift({ incrementBlockCount: true, incrementNudgeCount: true });
      if (driftSave.genMismatch) return makeStopGenerationConflict();
      if (driftSave.preconditionFailed) {
        return retryVerifyStopWithFreshSnapshot({
          freshFileDigestsJson: driftSave.freshFileDigestsJson
        });
      }

      return okEnvelope(
        'krusch_grounded_verify_stop',
        'Stop blocked: upstream source fingerprint drift requires re-grounding and re-verification',
        {
          allowStop: false,
          shouldNudge: true,
          action: 'FORCE_REVERIFY_STALE_SOURCE',
          reason: 'STALE_GROUNDING_DRIFT',
          driftedFiles: detectedDrift.driftedFiles,
          nudgePrompt: detectedDrift.correctivePrompt,
          correctivePrompt: detectedDrift.correctivePrompt,
          scaleTier: scaleProfile.tier
        }
      );
    }

    if (persistedUnresolvedDrift || persistedReverifyRequired) {
      let driftedFiles = persistedUnresolvedDrift || [];
      let prompt = '';
      const res = mergeStopDriftInTxn(
        (freshDrift) => {
          freshDrift.staleGroundingBlocks = normalizeNonNegativeInt(freshDrift.staleGroundingBlocks, 0) + 1;
          driftedFiles =
            Array.isArray(freshDrift.unresolvedSourceDrift) && freshDrift.unresolvedSourceDrift.length > 0
              ? freshDrift.unresolvedSourceDrift
              : [];
          prompt = driftedFiles.length > 0
            ? `Unresolved upstream source drift requires re-grounding (${driftedFiles.map((f) => f?.path ?? f).join(', ')}) and fresh verification before completing.`
            : 'Source baseline was re-grounded after upstream drift; run fresh verification before completing.';
        },
        {
          verifyNudgesDelta: 1,
          setLatestVerificationPassed: 0,
          precondition: (freshDrift) => {
            const freshDriftSig = JSON.stringify({
              unresolved: Array.isArray(freshDrift.unresolvedSourceDrift) ? freshDrift.unresolvedSourceDrift : [],
              reverify: freshDrift.sourceReverificationRequired === true
            });
            if (freshDriftSig !== capturedDriftSig) {
              return false;
            }
            return (Array.isArray(freshDrift.unresolvedSourceDrift) && freshDrift.unresolvedSourceDrift.length > 0)
              || freshDrift.sourceReverificationRequired === true;
          }
        }
      );
      if (res.genMismatch) return makeStopGenerationConflict();
      if (res.preconditionFailed) {
        return retryVerifyStopWithFreshSnapshot({ freshFileDigestsJson: res.freshFileDigestsJson });
      }

      return okEnvelope(
        'krusch_grounded_verify_stop',
        'Stop blocked: unresolved upstream source drift requires re-grounding and re-verification',
        {
          allowStop: false,
          shouldNudge: true,
          action: 'FORCE_REVERIFY_STALE_SOURCE',
          reason: 'STALE_GROUNDING_DRIFT',
          driftedFiles,
          nudgePrompt: prompt,
          correctivePrompt: prompt,
          scaleTier: scaleProfile.tier
        }
      );
    }

    // Gate 1.75: `// INFALLIBLE: <reason>` Panic & Assertion Surface Auditor (`INV-GH-15`)
    const rawAuditedFiles =
      safeParams.audited_files !== undefined ? safeParams.audited_files : safeParams.auditedFiles;
    if (Array.isArray(rawAuditedFiles) && rawAuditedFiles.length > 0) {
      /** @type {Array<object>} */
      const allFindings = [];
      /** @type {string[]} */
      const prompts = [];
      for (const entry of rawAuditedFiles) {
        if (!entry || typeof entry !== 'object') continue;
        const report = auditInfallibleAssertions({
          code: entry.code ?? '',
          filePath: entry.filePath ?? entry.file_path ?? entry.path ?? '',
          language: entry.language ?? '',
          requireFallibleContract:
            entry.requireFallibleContract !== undefined
              ? entry.requireFallibleContract
              : entry.require_fallible_contract
        });
        if (!report.passed && report.findings.length > 0) {
          allFindings.push(...report.findings);
          if (report.correctivePrompt) {
            prompts.push(report.correctivePrompt);
          }
        }
      }

      if (allFindings.length > 0) {
        const prompt = prompts.join(' ');
        const res = mergeStopDriftInTxn(
          (freshDrift) => {
            freshDrift.infallibleAuditBlocks = normalizeNonNegativeInt(freshDrift.infallibleAuditBlocks, 0) + 1;
          },
          { verifyNudgesDelta: 1 }
        );
        if (res.genMismatch) return makeStopGenerationConflict();

        return okEnvelope(
          'krusch_grounded_verify_stop',
          `Stop blocked by infallible assertion auditor (${allFindings.length} finding(s))`,
          {
            allowStop: false,
            shouldNudge: true,
            action: 'REJECT_UNEXPLAINED_PANIC',
            reason: 'UNEXPLAINED_INFALLIBLE_ASSERTION',
            infallibleFindings: allFindings,
            nudgePrompt: prompt,
            correctivePrompt: prompt,
            scaleTier: scaleProfile.tier
          }
        );
      }
    }

    // Gate 2: Zero-Turn Defect-Only Output Gate across ALL tiers (`INV-GH-05`)
    const isAbstention = Boolean(
      safeParams.is_policy_abstention === true
      || safeParams.isPolicyAbstention === true
      || POLICY_ABSTENTION_RE.test(assistantText)
    );
    const enableOutputDefectGate =
      safeParams.enable_output_defect_gate !== false
      && safeParams.enableOutputDefectGate !== false;
    const rawMaxDefectRetries =
      safeParams.max_defect_retries !== undefined
        ? safeParams.max_defect_retries
        : safeParams.maxDefectRetries;
    const maxDefectRetries =
      rawMaxDefectRetries !== undefined && Number.isFinite(Number(rawMaxDefectRetries))
        ? Math.max(0, Math.trunc(Number(rawMaxDefectRetries)))
        : 1;

    // Gate 1.9: EchoMERIT Unresolved Post-Tool Output Contract / Refusal Gate (`arXiv:2611.37877`)
    const pendingContractDefect =
      storedDriftState.pendingUnresolvedOutputDefect
      && typeof storedDriftState.pendingUnresolvedOutputDefect === 'object'
        ? storedDriftState.pendingUnresolvedOutputDefect
        : null;
    let deferredContractAbstention = false;

    if (pendingContractDefect && toolCalls.length === 0) {
      const isContractVerificationAbstention =
        isAbstention
        || /\b(?:rejected|unverified|out of scope|outside [^.\n]{0,40}scope|consistency mismatch|formula consistency|failed [^.\n]{0,30}verification|cannot verify|could not verify|unavailable)\b/i.test(
          assistantText
        );
      if (isContractVerificationAbstention) {
        deferredContractAbstention = true;
      } else if (enableOutputDefectGate) {
        const requireRefusal = Boolean(
          pendingContractDefect.capExceeded
          || pendingContractDefect.status === 'OUT_OF_SCOPE_REFUSED'
        );
        const action = requireRefusal
          ? 'REQUIRE_EXPLICIT_REFUSAL'
          : 'RETRY_TOOL_OUTPUT_CONTRACT';
        const reason =
          pendingContractDefect.status === 'OUT_OF_SCOPE_REFUSED'
            ? 'OUT_OF_SCOPE_TOOL_REFUSAL'
            : requireRefusal
              ? 'TOOL_CONTRACT_RETRY_CAP_EXCEEDED'
              : 'UNRESOLVED_TOOL_OUTPUT_DEFECT';
        const prompt = requireRefusal
          ? `Your last tool output failed deterministic verification or was out of scope (${pendingContractDefect.toolName || 'tool'}). Do not state an unverified answer; explicitly decline/abstain due to insufficient verified evidence.`
          : String(
              pendingContractDefect.correctivePrompt
                || `Your last "${pendingContractDefect.toolName || 'tool'}" output failed deterministic schema/unit/citation verification. Re-run with corrected arguments or explicitly abstain.`
            );

        const matchesSnapshottedDefect = (freshDefect) => {
          if (!freshDefect) return false;
          return (
            makeOutputDefectKey(freshDefect.toolName || '', freshDefect.contractId)
              === makeOutputDefectKey(pendingContractDefect.toolName || '', pendingContractDefect.contractId)
            && freshDefect.status === pendingContractDefect.status
            && Boolean(freshDefect.capExceeded) === Boolean(pendingContractDefect.capExceeded)
            && String(freshDefect.correctivePrompt ?? '') === String(pendingContractDefect.correctivePrompt ?? '')
            && JSON.stringify(Array.isArray(freshDefect.defects) ? freshDefect.defects : [])
              === JSON.stringify(Array.isArray(pendingContractDefect.defects) ? pendingContractDefect.defects : [])
          );
        };
        const contractNudgeBudget = Math.max(1, maxDefectRetries);
        if (contractDefectNudges < contractNudgeBudget) {
          const res = mergeStopDriftInTxn(
            (freshDrift) => {
              freshDrift.contractDefectNudges = normalizeNonNegativeInt(freshDrift.contractDefectNudges, 0) + 1;
            },
            {
              verifyNudgesDelta: 1,
              outputDefectsDelta: 1,
              precondition: (freshDrift) => {
                const freshDefect =
                  freshDrift.pendingUnresolvedOutputDefect
                  && typeof freshDrift.pendingUnresolvedOutputDefect === 'object'
                    ? freshDrift.pendingUnresolvedOutputDefect
                    : null;
                if (!matchesSnapshottedDefect(freshDefect)) return false;
                return normalizeNonNegativeInt(freshDrift.contractDefectNudges, 0) < contractNudgeBudget;
              }
            }
          );
          if (res.genMismatch) return makeStopGenerationConflict();
          if (res.preconditionFailed) {
            return retryVerifyStopWithFreshSnapshot({ freshFileDigestsJson: res.freshFileDigestsJson });
          }

          return okEnvelope(
            'krusch_grounded_verify_stop',
            `Stop blocked: unsupported completion after ${reason}`,
            {
              allowStop: false,
              shouldNudge: true,
              action,
              reason,
              defects: Array.isArray(pendingContractDefect.defects)
                ? pendingContractDefect.defects
                : [],
              nudgePrompt: prompt,
              correctivePrompt: prompt,
              scaleTier: scaleProfile.tier
            }
          );
        }

        const resAbort = mergeStopDriftInTxn(null, {
          outputDefectsDelta: 1,
          setStatus: 'ABORTED',
          precondition: (freshDrift) => {
            const freshDefect =
              freshDrift.pendingUnresolvedOutputDefect
              && typeof freshDrift.pendingUnresolvedOutputDefect === 'object'
                ? freshDrift.pendingUnresolvedOutputDefect
                : null;
            if (!matchesSnapshottedDefect(freshDefect)) return false;
            return normalizeNonNegativeInt(freshDrift.contractDefectNudges, 0) >= contractNudgeBudget;
          }
        });
        if (resAbort.genMismatch) return makeStopGenerationConflict();
        if (resAbort.preconditionFailed) {
          return retryVerifyStopWithFreshSnapshot({ freshFileDigestsJson: resAbort.freshFileDigestsJson });
        }
        purgeSessionStreaks();
        return okEnvelope(
          'krusch_grounded_verify_stop',
          `Stop aborted: unresolved tool output defect after ${reason}`,
          {
            allowStop: false,
            shouldNudge: false,
            action: requireRefusal ? 'ABORT_UNVERIFIED_REFUSAL' : 'ABORT_UNRESOLVED_OUTPUT_DEFECT',
            reason,
            defects: Array.isArray(pendingContractDefect.defects)
              ? pendingContractDefect.defects
              : [],
            nudgePrompt: prompt,
            correctivePrompt: prompt,
            scaleTier: scaleProfile.tier
          }
        );
      }
    }

    // Gate 1.95: Post-Episode Read-Only SQL-State Invariant Oracle (`arXiv:2612.01881` — EnterpriseSim)
    // Fail closed when invariants are configured even if stateDb is omitted or retry budget is exhausted.
    const activeSqlInvariants =
      safeParams.sql_state_invariants
      ?? safeParams.sqlStateInvariants
      ?? storedDriftState.sqlStateInvariants
      ?? null;
    const stopStateDb = safeParams.state_db ?? safeParams.stateDb ?? null;
    if (
      Array.isArray(activeSqlInvariants)
      && activeSqlInvariants.length > 0
      && toolCalls.length === 0
      && !isAbstention
    ) {
      const sqlReport = stopStateDb
        ? evaluateSqlStateInvariants({
            stateDb: stopStateDb,
            invariants: activeSqlInvariants
          })
        : {
            valid: false,
            latencyMs: 0,
            violations: [
              {
                id: 'MISSING_STATE_DB',
                code: WRITE_COMMIT_DEFECT_CODES.SQL_STATE_INVARIANT_VIOLATION,
                message: 'SQL-state invariant verification is configured, but no stateDb handle was supplied.'
              }
            ],
            correctivePrompt:
              'Cannot approve completion: SQL-state invariant oracle is configured without a stateDb handle. Supply stateDb to verify invariants before stopping.'
          };
      if (!sqlReport.valid) {
        const sqlNudgeBudget = Math.max(1, maxDefectRetries);
        if (sqlInvariantNudges < sqlNudgeBudget) {
          const res = mergeStopDriftInTxn(
            (freshDrift) => {
              freshDrift.sqlInvariantNudges = normalizeNonNegativeInt(freshDrift.sqlInvariantNudges, 0) + 1;
              freshDrift.sqlStateGateBlocks = normalizeNonNegativeInt(freshDrift.sqlStateGateBlocks, 0) + 1;
            },
            {
              verifyNudgesDelta: 1,
              outputDefectsDelta: 1,
              precondition: (freshDrift, freshRow) =>
                Number(freshRow.mutation_rev ?? 0) === capturedMutationRev
                && normalizeNonNegativeInt(freshDrift.sqlInvariantNudges, 0) < sqlNudgeBudget
            }
          );
          if (res.genMismatch) return makeStopGenerationConflict();
          if (res.preconditionFailed) {
            return retryVerifyStopWithFreshSnapshot({ freshFileDigestsJson: res.freshFileDigestsJson });
          }

          return okEnvelope(
            'krusch_grounded_verify_stop',
            `Stop blocked by SQL-state invariant oracle (${sqlReport.violations.length} violation(s))`,
            {
              allowStop: false,
              shouldNudge: true,
              action: 'FORCE_REPAIR_SQL_STATE',
              reason: WRITE_COMMIT_DEFECT_CODES.SQL_STATE_INVARIANT_VIOLATION,
              violations: sqlReport.violations,
              gateLatencyMs: sqlReport.latencyMs,
              nudgePrompt: sqlReport.correctivePrompt,
              correctivePrompt: sqlReport.correctivePrompt,
              scaleTier: scaleProfile.tier
            }
          );
        }

        const resAbort = mergeStopDriftInTxn(
          (freshDrift) => {
            freshDrift.sqlStateGateBlocks = normalizeNonNegativeInt(freshDrift.sqlStateGateBlocks, 0) + 1;
          },
          {
            outputDefectsDelta: 1,
            setStatus: 'ABORTED',
            precondition: (freshDrift, freshRow) =>
              Number(freshRow.mutation_rev ?? 0) === capturedMutationRev
              && normalizeNonNegativeInt(freshDrift.sqlInvariantNudges, 0) >= sqlNudgeBudget
          }
        );
        if (resAbort.genMismatch) return makeStopGenerationConflict();
        if (resAbort.preconditionFailed) {
          return retryVerifyStopWithFreshSnapshot({ freshFileDigestsJson: resAbort.freshFileDigestsJson });
        }
        purgeSessionStreaks();

        return okEnvelope(
          'krusch_grounded_verify_stop',
          `Stop aborted by SQL-state invariant oracle (${sqlReport.violations.length} violation(s))`,
          {
            allowStop: false,
            shouldNudge: false,
            action: 'ABORT_SQL_STATE_VIOLATION',
            reason: WRITE_COMMIT_DEFECT_CODES.SQL_STATE_INVARIANT_VIOLATION,
            violations: sqlReport.violations,
            gateLatencyMs: sqlReport.latencyMs,
            nudgePrompt: sqlReport.correctivePrompt,
            correctivePrompt: sqlReport.correctivePrompt,
            scaleTier: scaleProfile.tier
          }
        );
      }
    }

    if (
      enableOutputDefectGate
      && toolCalls.length === 0
      && outputDefectNudges < maxDefectRetries
    ) {
      const hasCandidateParam =
        Object.prototype.hasOwnProperty.call(safeParams, 'candidate_answer')
        || Object.prototype.hasOwnProperty.call(safeParams, 'candidateAnswer');
      const candidateAnswerParam = Object.prototype.hasOwnProperty.call(safeParams, 'candidateAnswer')
        ? safeParams.candidateAnswer
        : safeParams.candidate_answer;
      const hasExplicitTextOrAnswer =
        hasCandidateParam
        || Object.prototype.hasOwnProperty.call(safeParams, 'assistant_text')
        || Object.prototype.hasOwnProperty.call(safeParams, 'assistantText');
      const expectNonEmptyAnswer =
        safeParams.expect_non_empty_answer !== undefined
          ? Boolean(safeParams.expect_non_empty_answer)
          : safeParams.expectNonEmptyAnswer !== undefined
            ? Boolean(safeParams.expectNonEmptyAnswer)
            : hasExplicitTextOrAnswer;

      const defectReport = inspectOutputDefects({
        ...(hasCandidateParam ? { candidateAnswer: candidateAnswerParam } : {}),
        assistantText,
        finishReason: safeParams.finish_reason ?? safeParams.finishReason ?? null,
        stopReason: safeParams.stop_reason ?? safeParams.stopReason ?? null,
        truncatedToolCalls:
          safeParams.truncated_tool_calls ?? safeParams.truncatedToolCalls ?? false,
        toolCalls,
        expectNonEmptyAnswer
      });

      const effectiveDefects =
        isAbstention || deferredContractAbstention
          ? defectReport.defects.filter((d) => d.code !== 'EMPTY_OR_NULL_BAILOUT')
          : defectReport.defects;

      if (effectiveDefects.length > 0) {
        const activeDefect = effectiveDefects[0];
        const isTruncatedDefect = activeDefect.code === 'TRUNCATED_OUTPUT';
        const isSerializedToolDefect =
          activeDefect.code === 'SERIALIZED_TOOL_CALL_IN_TEXT';

        const resOut = mergeStopDriftInTxn(
          (freshDrift) => {
            freshDrift.outputDefectNudges = normalizeNonNegativeInt(freshDrift.outputDefectNudges, 0) + 1;
          },
          { verifyNudgesDelta: 1, outputDefectsDelta: 1, truncationDelta: isTruncatedDefect ? 1 : 0 }
        );
        if (resOut.genMismatch) return makeStopGenerationConflict();

        if (isSerializedToolDefect) {
          return okEnvelope(
            'krusch_grounded_verify_stop',
            'Rescued plain-text serialized tool call before premature stop',
            {
              allowStop: false,
              shouldNudge: true,
              action: 'RESCUE_SERIALIZED_TOOL',
              reason: 'SERIALIZED_TOOL_CALL_IN_TEXT',
              defects: effectiveDefects,
              nudgePrompt: defectReport.correctivePrompt,
              correctivePrompt: defectReport.correctivePrompt,
              rescuedToolCalls: defectReport.rescuedToolCalls,
              scaleTier: scaleProfile.tier
            }
          );
        }

        return okEnvelope(
          'krusch_grounded_verify_stop',
          `Stop blocked by output defect gate (${activeDefect.code})`,
          {
            allowStop: false,
            shouldNudge: true,
            action: 'REJECT_OUTPUT_DEFECT',
            reason: activeDefect.code,
            defects: effectiveDefects,
            nudgePrompt: defectReport.correctivePrompt,
            correctivePrompt: defectReport.correctivePrompt,
            rescuedToolCalls: defectReport.rescuedToolCalls,
            scaleTier: scaleProfile.tier
          }
        );
      }
    }

    // Gate 3: SMALL_MODEL-Only Uncommitted Formatted Draft Rescue (NEVER on Abstentions)
    const maxMechanicalNudges = Number(scaleProfile.maxMechanicalVerifyNudges ?? 0);
    const committedMutations = Number(sessionRow.committed_mutations || 0);

    if (
      scaleProfile.tier === SCALE_TIERS.SMALL_MODEL
      && draftMechanicalNudges < maxMechanicalNudges
      && committedMutations === 0
      && toolCalls.length === 0
      && !isAbstention
      && !DRAFT_ONLY_GOAL_EXEMPT_RE.test(sessionRow.goal)
      && OUTBOUND_ACTION_GOAL_RE.test(sessionRow.goal)
      && UNSENT_DRAFT_HEADER_RE.test(assistantText)
    ) {
      const resDraft = mergeStopDriftInTxn(
        (freshDrift) => {
          freshDrift.draftMechanicalNudges = normalizeNonNegativeInt(freshDrift.draftMechanicalNudges, 0) + 1;
        },
        { verifyNudgesDelta: 1 }
      );
      if (resDraft.genMismatch) return makeStopGenerationConflict();

      return okEnvelope(
        'krusch_grounded_verify_stop',
        'Nudged SMALL_MODEL uncommitted outbound draft',
        {
          allowStop: false,
          shouldNudge: true,
          action: 'NUDGE_SMALL_MODEL_DRAFT',
          reason: 'SMALL_MODEL_UNCOMMITTED_DRAFT',
          nudgePrompt:
            'You drafted the outbound payload in text without invoking the action tool. Call the appropriate tool with your bound parameters now, or state explicitly if policy forbids it.',
          scaleTier: scaleProfile.tier
        }
      );
    }

    let pendingMutCountAtStop = 0;
    let completionGenMismatch = false;
    let completionSnapshotChanged = false;
    let completionFreshFileDigestsJson = null;

    const didStopSnapshotChange = (freshStopRow) => {
      if (
        Number(freshStopRow.mutation_rev ?? 0) !== capturedMutationRev
        || Number(freshStopRow.pending_diffs_count ?? 0) !== capturedPendingDiffsDb
        || Number(freshStopRow.latest_verification_passed ?? 1) !== capturedLatestVerifDb
        || String(freshStopRow.file_digests_json ?? '{}') !== capturedFileDigestsJson
      ) {
        return true;
      }
      const freshDrift = safeParseJsonObject(freshStopRow.drift_state_json);
      const freshDriftSig = JSON.stringify({
        unresolved: Array.isArray(freshDrift.unresolvedSourceDrift) ? freshDrift.unresolvedSourceDrift : [],
        reverify: freshDrift.sourceReverificationRequired === true
      });
      if (freshDriftSig !== capturedDriftSig) return true;
      const freshDefectSig = JSON.stringify({
        single: freshDrift.pendingUnresolvedOutputDefect ?? null,
        byKey: freshDrift.pendingOutputDefectsByKey ?? null
      });
      if (freshDefectSig !== capturedDefectSig) return true;
      return false;
    };

    if (deferredContractAbstention && pendingContractDefect) {
      db.transaction(() => {
        const freshStopRow = loadSessionRow(sessionId);
        if (!freshStopRow || String(freshStopRow.session_generation ?? '') !== capturedGeneration) {
          completionGenMismatch = true;
          return;
        }
        const pendingMutRow = db.queryOne(
          `SELECT COUNT(*) AS cnt
           FROM grounded_events
           WHERE session_id = ? AND status = 'PENDING' AND is_mutating = 1`,
          [sessionId]
        );
        pendingMutCountAtStop = Number(pendingMutRow?.cnt ?? 0);
        if (pendingMutCountAtStop > 0) {
          return;
        }
        if (didStopSnapshotChange(freshStopRow)) {
          completionSnapshotChanged = true;
          completionFreshFileDigestsJson = String(freshStopRow.file_digests_json ?? '{}');
          return;
        }
        if (freshStopRow.status === 'COMPLETED') {
          return;
        }
        const nextDriftClean = safeParseJsonObject(freshStopRow.drift_state_json);
        if (!pendingContractDefect.refusalRecorded) {
          nextDriftClean.refusalOutcomes =
            normalizeNonNegativeInt(nextDriftClean.refusalOutcomes, 0) + 1;
        }
        const targetKey = makeOutputDefectKey(
          pendingContractDefect.toolName || '',
          pendingContractDefect.contractId
        );
        const existingByKey =
          nextDriftClean.pendingOutputDefectsByKey
          && typeof nextDriftClean.pendingOutputDefectsByKey === 'object'
          && !Array.isArray(nextDriftClean.pendingOutputDefectsByKey)
            ? { ...nextDriftClean.pendingOutputDefectsByKey }
            : {};
        const existingStreaksByKey =
          nextDriftClean.outputContractRetryStreaksByKey
          && typeof nextDriftClean.outputContractRetryStreaksByKey === 'object'
          && !Array.isArray(nextDriftClean.outputContractRetryStreaksByKey)
            ? { ...nextDriftClean.outputContractRetryStreaksByKey }
            : {};
        const existingByTool =
          nextDriftClean.pendingOutputDefectsByTool
          && typeof nextDriftClean.pendingOutputDefectsByTool === 'object'
          && !Array.isArray(nextDriftClean.pendingOutputDefectsByTool)
            ? { ...nextDriftClean.pendingOutputDefectsByTool }
            : {};
        const existingStreaksByTool =
          nextDriftClean.outputContractRetryStreaksByTool
          && typeof nextDriftClean.outputContractRetryStreaksByTool === 'object'
          && !Array.isArray(nextDriftClean.outputContractRetryStreaksByTool)
            ? { ...nextDriftClean.outputContractRetryStreaksByTool }
            : {};
        delete existingByKey[targetKey];
        delete existingStreaksByKey[targetKey];
        const filteredByTool = {};
        const filteredStreaksByTool = {};
        for (const [tName, tObj] of Object.entries(existingByTool)) {
          if (tObj && typeof tObj === 'object' && makeOutputDefectKey(tName, tObj.contractId) !== targetKey) {
            filteredByTool[tName] = tObj;
            if (Object.hasOwn(existingStreaksByTool, tName)) {
              filteredStreaksByTool[tName] = existingStreaksByTool[tName];
            }
          }
        }
        syncOutputDefectProjections(
          nextDriftClean,
          existingByKey,
          existingStreaksByKey,
          filteredByTool,
          filteredStreaksByTool
        );
        const upd = db.run(
          `UPDATE grounded_sessions
           SET status = 'COMPLETED',
               drift_state_json = ?,
               updated_at_ms = ?
           WHERE session_id = ? AND session_generation = ?`,
          [JSON.stringify(nextDriftClean), now, sessionId, capturedGeneration]
        );
        if (Number(upd?.changes ?? 0) !== 1) {
          completionGenMismatch = true;
        }
      });
      if (completionGenMismatch) return makeStopGenerationConflict();
      if (pendingMutCountAtStop > 0) {
        return okEnvelope(
          'krusch_grounded_verify_stop',
          `Stop deferred: ${pendingMutCountAtStop} mutating tool call(s) still PENDING`,
          {
            allowStop: false,
            shouldNudge: true,
            action: 'WAIT_PENDING_MUTATION',
            reason: 'PENDING_MUTATION_IN_FLIGHT',
            pendingMutationsCount: pendingMutCountAtStop,
            nudgePrompt: `Wait for ${pendingMutCountAtStop} in-flight mutating tool call(s) to finish and record their outcome before completing the session.`,
            scaleTier: scaleProfile.tier
          }
        );
      }
      if (completionSnapshotChanged) {
        return retryVerifyStopWithFreshSnapshot({ freshFileDigestsJson: completionFreshFileDigestsJson });
      }
      purgeSessionStreaks();
      return okEnvelope(
        'krusch_grounded_verify_stop',
        'Stop approved: explicit refusal/abstention after failed tool output verification',
        {
          allowStop: true,
          shouldNudge: false,
          action: 'ALLOW_STOP',
          reason: 'CLEAN_STOP',
          refusedAfterToolDefect: true,
          nudgePrompt: null,
          scaleTier: scaleProfile.tier
        }
      );
    }

    // Default (INV-GH-05): Zero-overhead clean stop (atomically verify generation, no PENDING mutating events, and snapshot consistency)
    db.transaction(() => {
      const freshStopRow = loadSessionRow(sessionId);
      if (!freshStopRow || String(freshStopRow.session_generation ?? '') !== capturedGeneration) {
        completionGenMismatch = true;
        return;
      }
      const pendingMutRow = db.queryOne(
        `SELECT COUNT(*) AS cnt
         FROM grounded_events
         WHERE session_id = ? AND status = 'PENDING' AND is_mutating = 1`,
        [sessionId]
      );
      pendingMutCountAtStop = Number(pendingMutRow?.cnt ?? 0);
      if (pendingMutCountAtStop > 0) {
        return;
      }
      if (didStopSnapshotChange(freshStopRow)) {
        completionSnapshotChanged = true;
        completionFreshFileDigestsJson = String(freshStopRow.file_digests_json ?? '{}');
        return;
      }
      const upd = db.run(
        `UPDATE grounded_sessions
         SET status = 'COMPLETED', updated_at_ms = ?
         WHERE session_id = ? AND session_generation = ?`,
        [now, sessionId, capturedGeneration]
      );
      if (Number(upd?.changes ?? 0) !== 1) {
        completionGenMismatch = true;
      }
    });
    if (completionGenMismatch) return makeStopGenerationConflict();
    if (pendingMutCountAtStop > 0) {
      return okEnvelope(
        'krusch_grounded_verify_stop',
        `Stop deferred: ${pendingMutCountAtStop} mutating tool call(s) still PENDING`,
        {
          allowStop: false,
          shouldNudge: true,
          action: 'WAIT_PENDING_MUTATION',
          reason: 'PENDING_MUTATION_IN_FLIGHT',
          pendingMutationsCount: pendingMutCountAtStop,
          nudgePrompt: `Wait for ${pendingMutCountAtStop} in-flight mutating tool call(s) to finish and record their outcome before completing the session.`,
          scaleTier: scaleProfile.tier
        }
      );
    }
    if (completionSnapshotChanged) {
      return retryVerifyStopWithFreshSnapshot({ freshFileDigestsJson: completionFreshFileDigestsJson });
    }
    purgeSessionStreaks();

    return okEnvelope(
      'krusch_grounded_verify_stop',
      'Stop approved with zero outer-loop 2PC overhead',
      {
        allowStop: true,
        shouldNudge: false,
        action: 'ALLOW_STOP',
        reason: 'CLEAN_STOP',
        nudgePrompt: null,
        scaleTier: scaleProfile.tier
      }
    );
  }

  function sessionSummary(params = {}) {
    const safeParams = params && typeof params === 'object' ? params : {};
    const sessionId = String(safeParams.session_id ?? safeParams.sessionId ?? '').trim();
    const session = loadSessionRow(sessionId);

    if (!session) {
      return errorEnvelope(
        'NOT_FOUND',
        `Grounded session not found: "${sessionId}"`,
        { session_id: sessionId },
        'krusch_grounded_summary'
      );
    }

    const events = db.query(
      `SELECT *
       FROM grounded_events
       WHERE session_id = ?
       ORDER BY step ASC, created_at_ms ASC, rowid ASC`,
      [sessionId]
    );

    const exploratoryReads = Number(session.exploratory_reads || 0);
    const committedReads = Number(session.committed_reads || 0);
    const committedMutations = Number(session.committed_mutations || 0);
    const memoizedReads = Number(session.memoized_reads || 0);
    const spinLoopsBlocked = Number(session.spin_loops_blocked || 0);
    const outputDefectsCaught = Number(session.output_defects_caught || 0);
    const timeoutsWithPartialStdout = Number(session.timeouts_with_partial_stdout || 0);
    const turn0DuplicatesSuppressed = Number(session.turn0_duplicates_suppressed || 0);
    const duplicateWritesBlocked = Number(session.duplicate_writes_blocked || 0);
    const policyFloorBlocks = Number(session.policy_floor_blocks || 0);
    const authDriftHolds = Number(session.auth_drift_holds || 0);
    const dartRepairsApplied = Number(session.dart_repairs_applied || 0);
    const dartHolds = Number(session.dart_holds || 0);
    const hydratedDrift = safeParseJsonObject(session.drift_state_json);
    const driftScore = Number(hydratedDrift.driftScore || 0);
    const taintedDomains = Array.isArray(hydratedDrift.taintedDomains)
      ? hydratedDrift.taintedDomains
      : [];
    const stalledMutationHolds = normalizeNonNegativeInt(hydratedDrift.stalledMutationHolds, 0);
    const staleGroundingBlocks = normalizeNonNegativeInt(hydratedDrift.staleGroundingBlocks, 0);
    const infallibleAuditBlocks = normalizeNonNegativeInt(hydratedDrift.infallibleAuditBlocks, 0);
    const toolOutputDefectsCaught = normalizeNonNegativeInt(
      hydratedDrift.toolOutputDefectsCaught,
      0
    );
    const poisonedMemosPrevented = normalizeNonNegativeInt(
      hydratedDrift.poisonedMemosPrevented,
      0
    );
    const refusalOutcomes = normalizeNonNegativeInt(hydratedDrift.refusalOutcomes, 0);
    const writeCommitChecks = normalizeNonNegativeInt(hydratedDrift.writeCommitChecks, 0);
    const writeCommitBlocks = normalizeNonNegativeInt(hydratedDrift.writeCommitBlocks, 0);
    const sqlStateGateBlocks = normalizeNonNegativeInt(hydratedDrift.sqlStateGateBlocks, 0);
    const prismSignalChecks = normalizeNonNegativeInt(hydratedDrift.prismSignalChecks, 0);
    const prismSignalBlocks = normalizeNonNegativeInt(hydratedDrift.prismSignalBlocks, 0);
    const prismSignalHolds = normalizeNonNegativeInt(hydratedDrift.prismSignalHolds, 0);
    const prismConfirmedSteps = normalizeNonNegativeInt(
      hydratedDrift.prismState?.executionEnvironment?.confirmedStepCount,
      0
    );
    const sortedCommitLatencies = Array.isArray(hydratedDrift.writeCommitLatenciesMs)
      ? hydratedDrift.writeCommitLatenciesMs
          .filter((v) => typeof v === 'number' && Number.isFinite(v) && v >= 0)
          .sort((a, b) => a - b)
      : [];
    const writeCommitP99Ms =
      sortedCommitLatencies.length > 0
        ? Number(
            sortedCommitLatencies[
              Math.min(
                sortedCommitLatencies.length - 1,
                Math.max(0, Math.ceil(sortedCommitLatencies.length * 0.99) - 1)
              )
            ].toFixed(4)
          )
        : 0;
    const rawMutStall =
      hydratedDrift.mutationStall && typeof hydratedDrift.mutationStall === 'object'
        ? hydratedDrift.mutationStall
        : {};
    const mutationStall = {
      stalledStreak: normalizeNonNegativeInt(rawMutStall.stalledStreak, 0),
      bestPassedCases: isFiniteNumericInput(rawMutStall.bestPassedCases)
        ? Math.max(0, Math.trunc(Number(rawMutStall.bestPassedCases)))
        : null,
      mutationsSinceLastEval: normalizeNonNegativeInt(rawMutStall.mutationsSinceLastEval, 0),
      stalledHolds: normalizeNonNegativeInt(rawMutStall.stalledHolds, stalledMutationHolds)
    };
    const truncationRecoveries = Number(session.truncation_recoveries || 0);
    const verifyNudgesUsed = Number(session.verify_nudges_used || 0);
    const schemaTokensSaved = Number(session.schema_tokens_saved || 0);
    const schemaReductionPct = Number(session.schema_reduction_pct || 0);

    const totalCommittedCalls = committedReads + committedMutations;
    const foragingRatio =
      totalCommittedCalls > 0
        ? Number((exploratoryReads / totalCommittedCalls).toFixed(4))
        : 0;
    const unknownCommits = events.filter((e) => e.status === 'UNKNOWN_COMMIT').length;
    const unknownCommitHolds = events.filter(
      (e) =>
        e.status === 'HELD' &&
        String(e.issues_json || '').includes('UNKNOWN_COMMIT_REQUIRES_RECONCILIATION')
    ).length;

    return okEnvelope(
      'krusch_grounded_summary',
      `Session ${sessionId} (${session.status}, ${events.length} event(s))`,
      {
        session,
        metrics: {
          exploratoryReads,
          committedReads,
          committedMutations,
          memoizedReads,
          spinLoopsBlocked,
          outputDefectsCaught,
          timeoutsWithPartialStdout,
          turn0DuplicatesSuppressed,
          duplicateWritesBlocked,
          unknownCommits,
          unknownCommitHolds,
          policyFloorBlocks,
          authDriftHolds,
          dartRepairsApplied,
          dartHolds,
          driftScore,
          taintedDomains,
          stalledMutationHolds,
          staleGroundingBlocks,
          infallibleAuditBlocks,
          toolOutputDefectsCaught,
          poisonedMemosPrevented,
          refusalOutcomes,
          writeCommitChecks,
          writeCommitBlocks,
          sqlStateGateBlocks,
          writeCommitP99Ms,
          prismSignalChecks,
          prismSignalBlocks,
          prismSignalHolds,
          prismConfirmedSteps,
          mutationStall,
          truncationRecoveries,
          verifyNudgesUsed,
          schemaTokensSaved,
          schemaReductionPct,
          foragingRatio
        },
        prismState: hydratedDrift.prismState ?? null,
        events
      }
    );
  }

  return {
    startSession,
    evaluateTurn,
    interceptToolCall,
    interceptToolCallAsync,
    recordToolOutcome,
    verifyStop,
    sessionSummary
  };
}
