/**
 * @module mcp
 * @description Stdio MCP Server for `krusch-grounded-harness` built on `@krusch/toolkit/mcp`
 * with mandatory 4-boolean annotations (`INV-STACK-03` & `INV-GH-06`).
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  defineMcpTool,
  createMcpServer,
  okMcpResult,
  errorMcpResult
} from '@krusch/toolkit/mcp';
import { config } from './config.js';
import { createGroundedHarness } from './index.js';

export const GROUNDED_MCP_TOOLS = [
  defineMcpTool({
    name: 'krusch_ground_workspace',
    title: 'Compile Turn-0 Workspace Grounding',
    description:
      'Introspect local workspace schemas (CSV/TSV, JSON/JSONL, read-only SQLite DDL, source symbols, and 256/32 Raw-RAG docs) with 0 LLM calls, apply BM25 tool deferral, and emit a KV-cache-stable prompt bundle.',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
    inputSchema: {
      type: 'object',
      properties: {
        goal: { type: 'string', description: 'Task goal used to retrieve relevant doc chunks.' },
        workspaceDir: { type: 'string', description: 'Directory path to introspect.' },
        model: { type: 'string', description: 'Target model identifier for scale-aware directive.' },
        activeParamsB: { type: 'number', description: 'Optional active parameter count in billions.' },
        totalParamsB: { type: 'number', description: 'Optional total parameter count in billions.' },
        thinkingEnabled: { type: 'boolean', description: 'Whether native reasoning/thinking is enabled.' },
        standingInvariants: {
          type: 'array',
          items: { type: 'string' },
          description: 'Standing rules/invariants included in the static cache prefix.'
        },
        tools: {
          type: 'array',
          items: { type: 'object' },
          description: 'Full tool registry definitions to gate via BM25 deferral.'
        },
        pinnedToolNames: {
          type: 'array',
          items: { type: 'string' },
          description: 'Core tools kept eagerly exposed.'
        },
        deferThreshold: { type: 'integer', description: 'Tool count threshold triggering BM25 deferral.' },
        maxGroundingTokens: { type: 'integer', description: 'Maximum Turn-0 grounding token budget.' }
      }
    }
  }),
  defineMcpTool({
    name: 'krusch_resolve_scale_profile',
    title: 'Resolve Scale-Aware Harness Profile',
    description:
      'Deterministically map a model identifier and parameter/thinking hints into SMALL_MODEL, MID_MODEL, or FRONTIER_REASONING harness policy.',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
    inputSchema: {
      type: 'object',
      properties: {
        model: { type: 'string', description: 'Model identifier (e.g., qwen2.5-coder:7b, gemma4:31b, gemini-4-argon).' },
        activeParamsB: { type: 'number', description: 'Optional active parameter count in billions.' },
        totalParamsB: { type: 'number', description: 'Optional total parameter count in billions.' },
        thinkingEnabled: { type: 'boolean', description: 'Whether native thinking mode is active.' },
        thinkingLevel: { type: 'string', description: 'Optional thinking level hint.' },
        reasoningEffort: { type: 'string', description: 'Optional reasoning effort hint.' },
        explicitTier: { type: 'string', description: 'Optional explicit tier override.' },
        preferThinkingStepForSmallActive: {
          type: 'boolean',
          description: 'Opt small-active MoE models into the compact PLAN->BIND->ACT directive.'
        }
      }
    }
  }),
  defineMcpTool({
    name: 'krusch_grounded_session_start',
    title: 'Start Grounded Harness Session',
    description:
      'Create or reset a SQLite-tracked grounded session seeded with Turn-0 chunk IDs, file digests, scale profile, and schema token savings.',
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
    inputSchema: {
      type: 'object',
      required: ['goal'],
      properties: {
        session_id: { type: 'string', description: 'Optional explicit session identifier.' },
        goal: { type: 'string', description: 'User or task goal.' },
        model: { type: 'string', description: 'Target model identifier.' },
        activeParamsB: { type: 'number' },
        totalParamsB: { type: 'number' },
        thinkingEnabled: { type: 'boolean' },
        thinkingLevel: { type: 'string' },
        reasoningEffort: { type: 'string' },
        explicitTier: { type: 'string' },
        preferThinkingStepForSmallActive: { type: 'boolean' },
        anchor_date: { type: 'string', description: 'Optional ISO anchor date (YYYY-MM-DD).' },
        prefix_hash: { type: 'string', description: 'Optional 64-char Turn-0 prompt cache prefix hash.' },
        seen_chunk_ids: { type: 'array', items: { type: 'string' } },
        file_digests: { type: 'object' },
        all_tools: { type: 'array', items: { type: 'object' } },
        exposed_tools: { type: 'array', items: { type: 'object' } },
        turn0_tokens: { type: 'integer' },
        max_duplicate_writes: { type: 'integer' },
        max_stalled_mutations: {
          type: 'integer',
          description: 'Consecutive zero-progress verified edit cycles before STALLED_MUTATION_LOOP hold (default 3).'
        },
        allowed_scopes: { type: 'array', items: { type: 'string' } },
        max_bulk_limit: { type: 'integer' },
        enable_auth_drift_guard: { type: 'boolean' },
        enable_dart_boundary_guard: { type: 'boolean' },
        enable_prism_guard: { type: 'boolean', description: 'Opt in to PrismGuard 1-token safety question gating.' },
        include_privacy_questions: { type: 'boolean' },
        authorized_recipients: { type: 'array', items: { type: 'string' } },
        excluded_topics: { type: 'array', items: { type: 'string' } },
        prism_model: { type: 'string' },
        write_commit_rules: { type: 'array', items: { type: 'object' } },
        sql_state_invariants: { type: 'array', items: { type: 'object' } }
      }
    }
  }),
  defineMcpTool({
    name: 'krusch_grounded_intercept',
    title: 'Intercept Tool Call With Passive Safety & Read Memoization',
    description:
      'Check a proposed tool call against the frozen policy floor, secret-leak guard, duplicate-write guard, mutation-stall guard (INV-GH-13), read memoization cache (maxReadStreak=0), and small-model placeholder soft-holds.',
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
    inputSchema: {
      type: 'object',
      required: ['session_id', 'tool_name'],
      properties: {
        session_id: { type: 'string', description: 'Active grounded session ID.' },
        step: { type: 'integer', description: '0-based or 1-based agent turn index.' },
        tool_name: { type: 'string', description: 'Invoked tool name.' },
        args: { type: 'object', description: 'Tool call arguments.' },
        mutating: { type: 'boolean', description: 'Optional explicit mutability override.' },
        suppress_turn0_reads: { type: 'boolean', description: 'Short-circuit unchanged Turn-0 file reads.' },
        block_spin_loop: { type: 'boolean', description: 'Passively block identical repeat calls via BLOCK_SPIN_LOOP.' },
        allow_stalled_mutation: {
          type: 'boolean',
          description: 'Explicitly override STALLED_MUTATION_LOOP hold after human guidance (INV-GH-13).'
        },
        enable_auth_drift_guard: { type: 'boolean' },
        enable_dart_boundary_guard: { type: 'boolean' },
        enable_prism_guard: { type: 'boolean' },
        include_privacy_questions: { type: 'boolean' },
        evaluate_reads: { type: 'boolean' },
        prism_endpoint: { type: 'string' },
        prism_model: { type: 'string' },
        prism_block_threshold: { type: 'number' },
        prism_hold_threshold: { type: 'number' },
        prism_timeout_ms: { type: 'integer' },
        prism_questions: { type: 'array', items: { type: 'object' } },
        max_literal_arg_chars: { type: 'integer' },
        allowed_scopes: { type: 'array', items: { type: 'string' } },
        max_bulk_limit: { type: 'integer' },
        tool_schema: { type: 'object' },
        write_commit_rules: { type: 'array', items: { type: 'object' } },
        state_snapshot: { type: 'object' }
      }
    }
  }),
  defineMcpTool({
    name: 'krusch_grounded_outcome',
    title: 'Record Tool Call Execution Outcome',
    description:
      'Commit or fail a pending intercepted tool call, memoizing read previews, preserving partial stdout on timeouts, tracking passed test cases (INV-GH-13), and updating staged diff verification counters.',
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
    inputSchema: {
      type: 'object',
      required: ['session_id'],
      properties: {
        session_id: { type: 'string', description: 'Active grounded session ID.' },
        event_id: { type: 'string', description: 'Event ID returned by krusch_grounded_intercept.' },
        session_generation: {
          type: 'string',
          description: 'Session generation returned by startSession/intercept; required when omitting event_id.'
        },
        call_signature: { type: 'string', description: 'Fallback 64-char call signature (requires session_generation when event_id is omitted).' },
        ok: { type: 'boolean', description: 'Whether the underlying tool succeeded.' },
        result_preview: { type: 'string', description: 'Bounded preview cached for read memoization.' },
        timed_out: { type: 'boolean', description: 'Whether sandbox/subprocess execution timed out.' },
        partial_stdout: { type: 'string', description: 'Partial stdout captured prior to timeout.' },
        pending_diffs_delta: { type: 'integer', description: 'Change in unverified staged code/disk diffs.' },
        verification_passed: { type: 'boolean', description: 'Whether automated verification passed.' },
        passed_cases: { type: 'integer', description: 'Passing test/replay case count for INV-GH-13 progress tracking.' },
        total_cases: { type: 'integer', description: 'Total test/replay case count for INV-GH-13 progress tracking.' },
        reset_mutation_stall: { type: 'boolean', description: 'Reset stalled mutation streak after user clarification.' },
        mutated_paths: { type: 'array', items: { type: 'string' }, description: 'Explicit session-mutated relative paths.' },
        reground_file_digests: { type: 'object', description: 'Refreshed baseline SHA-256 file digests after re-grounding.' },
        tool_output: { description: 'Structured or scalar tool output evaluated against output_contract.' },
        output_contract: { type: 'object', description: 'Deterministic post-tool output schema/unit/citation contract.' },
        out_of_scope: { type: 'boolean' },
        max_output_contract_retries: { type: 'integer' },
        unknown_commit: { type: 'boolean' },
        clear_pending_diffs: { type: 'boolean' },
        reconciled_outcome: { type: 'string' },
        reconciled_call_signature: { type: 'string' },
        read_consistency: { type: 'string' },
        authoritative_read: { type: 'boolean' },
        timeout_ms: { type: 'integer' },
        timeout_seconds: { type: 'number' },
        stderr: { type: 'string' },
        max_stdout_chars: { type: 'integer' }
      }
    }
  }),
  defineMcpTool({
    name: 'krusch_grounded_verify_stop',
    title: 'Verify Outer Loop Stop With Zero-Turn Defect-Only Gate',
    description:
      'Approve zero-overhead completion when pendingDiffsCount=0 and output has 0 objective defects while blocking unverified code diffs, upstream source fingerprint drift (INV-GH-14), unexplained panics/stubs (INV-GH-15), empty/null/NaN bailouts, truncations, raw DataFrame/numpy reprs, and leaked <tool_call> tags.',
    readOnlyHint: false,
    destructiveHint: false,
    idempotentHint: false,
    openWorldHint: false,
    inputSchema: {
      type: 'object',
      required: ['session_id'],
      properties: {
        session_id: { type: 'string', description: 'Active grounded session ID.' },
        assistant_text: { type: 'string', description: 'Final assistant response text.' },
        candidate_answer: { description: 'Optional structured or scalar final answer value.' },
        finish_reason: { type: 'string', description: 'Optional provider finish reason (e.g., STOP, MAX_TOKENS).' },
        stop_reason: { type: 'string' },
        truncated_tool_calls: { description: 'Boolean or array indicating truncated tool calls.' },
        expect_non_empty_answer: { type: 'boolean', description: 'Flag empty/null/NaN/[]/{} bailouts as output defects.' },
        is_policy_abstention: { type: 'boolean' },
        enable_output_defect_gate: { type: 'boolean' },
        max_defect_retries: { type: 'integer' },
        sql_state_invariants: { type: 'array', items: { type: 'object' } },
        tool_calls: { type: 'array', items: { type: 'object' } },
        pending_diffs_count: { type: 'integer' },
        mutated_files_count: { type: 'integer' },
        latest_verification_passed: { type: 'boolean' },
        verification_command: { type: 'string' },
        current_file_digests: {
          type: 'object',
          description: 'Optional current file SHA-256 map checked against Turn-0 baseline digests (INV-GH-14).'
        },
        workspace_dir: {
          type: 'string',
          description: 'Optional workspace directory used to verify upstream baseline SHA-256 digests (INV-GH-14).'
        },
        audited_files: {
          type: 'array',
          items: { type: 'object' },
          description: 'Optional edited fallible modules audited for unexplained unwrap/panic!/process.exit/todo! (INV-GH-15).'
        }
      }
    }
  }),
  defineMcpTool({
    name: 'krusch_grounded_summary',
    title: 'Get Grounded Session Telemetry Summary',
    description:
      'Retrieve session metrics including exploratory foraging ratio, memoized reads, spin loops blocked, output defects caught, partial-stdout timeouts, Turn-0 suppressed duplicates, schema token savings, and ordered events.',
    readOnlyHint: true,
    destructiveHint: false,
    idempotentHint: true,
    openWorldHint: false,
    inputSchema: {
      type: 'object',
      required: ['session_id'],
      properties: {
        session_id: { type: 'string', description: 'Grounded session ID.' }
      }
    }
  })
];

/**
 * Create (and optionally connect over stdio) the `krusch-grounded-harness` MCP server.
 *
 * @param {object} [options={}]
 * @param {string} [options.dbPath]
 * @param {boolean} [options.connect=true]
 */
export async function startGroundedMcpServer({
  dbPath = config.dbPath,
  connect = true,
  prismEndpoint = '',
  allowedPrismHosts = []
} = {}) {
  const harness = createGroundedHarness({ dbPath, prismEndpoint, allowedPrismHosts });

  const handler = async (name, args = {}) => {
    switch (name) {
      case 'krusch_ground_workspace':
        return harness.compileTurnZeroGrounding(args);
      case 'krusch_resolve_scale_profile': {
        const profile = harness.resolveScaleProfile(args);
        return okMcpResult(
          'krusch_resolve_scale_profile',
          `Resolved ${profile.tier} scale profile for "${profile.model || 'default'}"`,
          { profile }
        );
      }
      case 'krusch_grounded_session_start':
        return harness.engine.startSession(args);
      case 'krusch_grounded_intercept': {
        const safeArgs = args && typeof args === 'object' && !Array.isArray(args) ? args : {};
        const {
          fetchImpl: _dropFetch,
          allowedPrismHosts: _dropHostsA,
          allowed_prism_hosts: _dropHostsB,
          _precomputedPrismVerdict: _dropPre,
          ...cleanArgs
        } = safeArgs;
        const wantsAsyncPrism = Boolean(
          String(
            cleanArgs.prism_endpoint
              || cleanArgs.prismEndpoint
              || prismEndpoint
              || process.env.PRISM_GUARD_ENDPOINT
              || ''
          ).trim()
        );
        return wantsAsyncPrism
          ? harness.engine.interceptToolCallAsync(cleanArgs)
          : harness.engine.interceptToolCall(cleanArgs);
      }
      case 'krusch_grounded_outcome':
        return harness.engine.recordToolOutcome(args);
      case 'krusch_grounded_verify_stop':
        return harness.engine.verifyStop(args);
      case 'krusch_grounded_summary':
        return harness.engine.sessionSummary(args);
      default:
        return errorMcpResult(name, 'UNKNOWN_TOOL', `Unknown MCP tool: ${name}`);
    }
  };

  const mcp = await createMcpServer(
    'krusch-grounded-harness',
    '0.2.2',
    GROUNDED_MCP_TOOLS,
    handler,
    { connect, strictTools: true }
  );

  const originalClose = typeof mcp?.close === 'function' ? mcp.close.bind(mcp) : null;
  const close = () => {
    if (originalClose) {
      return Promise.resolve()
        .then(() => originalClose())
        .finally(() => harness.close());
    }
    return harness.close();
  };

  if (connect && mcp && typeof mcp === 'object') {
    mcp.harness = harness;
    mcp.close = close;
    return mcp;
  }

  return {
    ...mcp,
    harness,
    close
  };
}

function resolveRealPath(targetPath) {
  try {
    return fs.realpathSync(targetPath);
  } catch {
    return path.resolve(targetPath);
  }
}

const isMain =
  Boolean(process.argv[1]) &&
  resolveRealPath(fileURLToPath(import.meta.url)) === resolveRealPath(process.argv[1]);
if (isMain) {
  await startGroundedMcpServer({ connect: true });
}
