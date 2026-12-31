/**
 * @module scale-policy
 * @description Deterministic model scale metadata inference, monotonic tier resolution,
 * and small-model pre-action variable-binding directives (`INV-GH-03`).
 *
 * Pure Node 22 ESM with zero external dependencies.
 */

export const SCALE_TIERS = Object.freeze({
  SMALL_MODEL: 'SMALL_MODEL',
  MID_MODEL: 'MID_MODEL',
  FRONTIER_REASONING: 'FRONTIER_REASONING'
});

const DISABLED_EFFORT_VALUES = new Set(['none', 'off', 'disabled', 'minimal', 'false', '0']);

const NATIVE_REASONING_PATTERNS = [
  /(?:^|[/:\-_])o[134](?:$|[/:\-_])/,
  /\bdeepseek[-_/]?(?:r1|reasoner)\b/,
  /(?:^|[/:\-_])qwq(?:$|[/:\-_])/,
  /\bgemini[-_]?4[-_]?(?:argon|carbon)\b/
];

const FRONTIER_CLOUD_PATTERNS = [
  /\bgemini[-_]?4[-_]?(?:argon|carbon)\b/,
  /\bgemini[-_]?3\.8[-_]?flash\b/,
  /\bgemini[-_]?2\.5[-_]?pro\b/,
  /\bgemini[-_]?3[-_]?pro\b/,
  /\bgpt-[56](?:\b|[.\-_])/,
  /(?:^|[/:\-_])o[134](?:$|[/:\-_])/,
  /\bclaude-(?:3[-.]7|4|(?:opus|sonnet)-4)(?:\b|[-_.])/,
  /\bdeepseek[-_/]?(?:r1|reasoner|v3)(?:\b|[.\-_])/,
  /(?:^|[/:\-_])qwq(?:$|[/:\-_])/,
  /\bgrok-[34](?:\b|[.\-_])/
];

const COMPACT_MID_TIER_PATTERNS = [
  /\bgemini[-_]?3\.5[-_]?flash[-_]?lite\b/,
  /\bgpt-4o-mini\b/,
  /\bgpt-4\.1-mini\b/,
  /\bclaude-(?:3[-.]5-)?haiku\b/,
  /\bministral\b/
];

const SMALL_ALIAS_DEFAULTS = [
  { pattern: /\bhermes[-_]?3\b/, paramsB: 8 },
  { pattern: /\bphi-4-mini\b/, paramsB: 3.8 },
  { pattern: /\bsmollm\d*\b/, paramsB: 1.7 },
  { pattern: /\btinyllama\b/, paramsB: 1.1 }
];

const SMALL_MODEL_PLAN_BIND_DIRECTIVE = [
  '[SCALE-AWARE PRE-ACTION STEP — SMALL MODEL] [PLAN -> BIND -> ACT]',
  '- PLAN: Identify the exact goal requirement and check whether Turn-0 grounded schemas and evidence already answer it.',
  '- BIND: Bind exact column names, record IDs, file paths, and YYYY-MM-DD dates verbatim from Turn-0 context with zero placeholders.',
  '- ACT: Execute one decisive tool call with concrete bound arguments or return the grounded final answer directly.'
].join('\n');

function parsePositiveNumberHint(value) {
  if (value === null || value === undefined || value === '' || typeof value === 'boolean') {
    return null;
  }
  const num = Number(value);
  return Number.isFinite(num) && num > 0 ? num : null;
}

function hasActiveThinkingEffort(value) {
  if (typeof value !== 'string') {
    return false;
  }
  const normalized = value.trim().toLowerCase();
  return normalized.length > 0 && !DISABLED_EFFORT_VALUES.has(normalized);
}

function isFrontierCloudFamily(normalizedModel) {
  if (!normalizedModel) {
    return false;
  }
  return FRONTIER_CLOUD_PATTERNS.some((pattern) => pattern.test(normalizedModel));
}

/**
 * Infers active/total parameter counts (in billions), MoE topology, and reasoning state
 * from a model identifier and optional runtime hints.
 *
 * @param {string} [modelId=''] - Raw model identifier string.
 * @param {object} [hints={}] - Optional runtime hints.
 * @returns {{
 *   normalizedModel: string,
 *   activeParamsB: number | null,
 *   totalParamsB: number | null,
 *   isMoe: boolean,
 *   isNativeReasoningModel: boolean,
 *   thinkingEnabled: boolean
 * }}
 */
export function inferModelScaleMetadata(modelId = '', hints = {}) {
  const normalizedModel = String(modelId || '').trim().toLowerCase();
  const safeHints = hints && typeof hints === 'object' ? hints : {};

  let activeParamsB = parsePositiveNumberHint(safeHints.activeParamsB);
  let totalParamsB = parsePositiveNumberHint(safeHints.totalParamsB);
  let isMoe = typeof safeHints.isMoe === 'boolean' ? safeHints.isMoe : false;

  const hasMoeTag = /(?:^|[/:\-_\s])moe(?:$|[/:\-_\s])/.test(normalizedModel);
  if (hasMoeTag && safeHints.isMoe !== false) {
    isMoe = true;
  }

  // Parse parameter topology from model identifier when not explicitly overridden.
  if (normalizedModel) {
    const activeMoeMatch = normalizedModel.match(/(?:^|[^a-z0-9])(\d+(?:\.\d+)?)b[-_:]a(\d+(?:\.\d+)?)b(?=$|[^a-z0-9])/);
    const mixtral8x7Match = /(?:^|[^a-z0-9])8x7b(?=$|[^a-z0-9])/.test(normalizedModel);
    const mixtral8x22Match = /(?:^|[^a-z0-9])8x22b(?=$|[^a-z0-9])/.test(normalizedModel);
    const nxmMatch = normalizedModel.match(/(?:^|[^a-z0-9])(\d+)x(\d+(?:\.\d+)?)b(?=$|[^a-z0-9])/);
    const moe30bMatch = /(?:^|[^a-z0-9])30b[-_:]moe(?=$|[^a-z0-9])/.test(normalizedModel) || (
      hasMoeTag && /(?:^|[:\-_/\s])30b(?=$|[:\-_/\s.])/.test(normalizedModel)
    );
    const edgeEffectiveMatch = normalizedModel.match(/(?:^|[:\-_/])e(\d+(?:\.\d+)?)b(?=$|[^a-z0-9])/);
    const standardParamMatch = normalizedModel.match(/(?:^|[:\-_/\s])(\d+(?:\.\d+)?)b(?=$|[:\-_/\s.])/)
      || normalizedModel.match(/\b(\d+(?:\.\d+)?)b\b/);

    if (activeMoeMatch) {
      if (totalParamsB === null) totalParamsB = Number(activeMoeMatch[1]);
      if (activeParamsB === null) activeParamsB = Number(activeMoeMatch[2]);
      if (safeHints.isMoe !== false) isMoe = true;
    } else if (mixtral8x7Match) {
      if (totalParamsB === null) totalParamsB = 47;
      if (activeParamsB === null) activeParamsB = 14;
      if (safeHints.isMoe !== false) isMoe = true;
    } else if (mixtral8x22Match) {
      if (totalParamsB === null) totalParamsB = 141;
      if (activeParamsB === null) activeParamsB = 39;
      if (safeHints.isMoe !== false) isMoe = true;
    } else if (moe30bMatch) {
      if (totalParamsB === null) totalParamsB = 30;
      if (activeParamsB === null) activeParamsB = 3;
      if (safeHints.isMoe !== false) isMoe = true;
    } else if (nxmMatch) {
      const experts = Number(nxmMatch[1]);
      const expertSize = Number(nxmMatch[2]);
      if (totalParamsB === null) totalParamsB = Number((experts * expertSize * 0.85).toFixed(1));
      if (activeParamsB === null) activeParamsB = Number((Math.min(2, experts) * expertSize).toFixed(1));
      if (safeHints.isMoe !== false) isMoe = true;
    } else if (edgeEffectiveMatch) {
      const effectiveB = Number(edgeEffectiveMatch[1]);
      if (activeParamsB === null) activeParamsB = effectiveB;
      if (totalParamsB === null) totalParamsB = effectiveB * 2;
    } else if (standardParamMatch) {
      const parsedB = Number(standardParamMatch[1]);
      if (totalParamsB === null) totalParamsB = parsedB;
      if (activeParamsB === null && !isMoe) activeParamsB = parsedB;
    }
  }

  // Known families without an explicit `<N>b` suffix.
  if (activeParamsB === null && totalParamsB === null && normalizedModel) {
    if (COMPACT_MID_TIER_PATTERNS.some((pattern) => pattern.test(normalizedModel))) {
      activeParamsB = 20;
      totalParamsB = 20;
    } else {
      for (const alias of SMALL_ALIAS_DEFAULTS) {
        if (alias.pattern.test(normalizedModel)) {
          activeParamsB = alias.paramsB;
          totalParamsB = alias.paramsB;
          break;
        }
      }
    }
  }

  // Reconcile single-sided explicit parameter hints.
  if (activeParamsB !== null && totalParamsB === null) {
    totalParamsB = activeParamsB;
  } else if (totalParamsB !== null && activeParamsB === null && !isMoe) {
    activeParamsB = totalParamsB;
  }

  if (
    safeHints.isMoe === undefined
    && activeParamsB !== null
    && totalParamsB !== null
    && totalParamsB >= 15
    && activeParamsB < totalParamsB
  ) {
    isMoe = true;
  }

  const isNativeReasoningModel = Boolean(
    normalizedModel && NATIVE_REASONING_PATTERNS.some((pattern) => pattern.test(normalizedModel))
  );

  let thinkingEnabled = false;
  if (safeHints.thinkingEnabled === true) {
    thinkingEnabled = true;
  } else if (safeHints.thinkingEnabled === false) {
    thinkingEnabled = false;
  } else if (
    isNativeReasoningModel
    || hasActiveThinkingEffort(safeHints.thinkingLevel)
    || hasActiveThinkingEffort(safeHints.reasoningEffort)
  ) {
    thinkingEnabled = true;
  }

  return {
    normalizedModel,
    activeParamsB,
    totalParamsB,
    isMoe,
    isNativeReasoningModel,
    thinkingEnabled
  };
}

/**
 * Deterministically resolves the monotonic scale-aware harness policy profile (`INV-GH-03`).
 *
 * @param {object} [options={}]
 * @param {string} [options.model='']
 * @param {number} [options.activeParamsB]
 * @param {number} [options.totalParamsB]
 * @param {boolean} [options.thinkingEnabled]
 * @param {string} [options.thinkingLevel]
 * @param {string} [options.reasoningEffort]
 * @param {string} [options.explicitTier]
 * @param {boolean} [options.preferThinkingStepForSmallActive=false]
 * @returns {Readonly<object>}
 */
export function resolveScaleProfile(options = {}) {
  const safeOptions = options && typeof options === 'object' ? options : {};
  const model = String(safeOptions.model || '');
  const preferThinkingStepForSmallActive = safeOptions.preferThinkingStepForSmallActive === true;

  const meta = inferModelScaleMetadata(model, {
    activeParamsB: safeOptions.activeParamsB,
    totalParamsB: safeOptions.totalParamsB,
    isMoe: safeOptions.isMoe,
    thinkingEnabled: safeOptions.thinkingEnabled,
    thinkingLevel: safeOptions.thinkingLevel,
    reasoningEffort: safeOptions.reasoningEffort
  });

  let tier;
  let rationale;

  if (typeof safeOptions.explicitTier === 'string' && Object.hasOwn(SCALE_TIERS, safeOptions.explicitTier)) {
    tier = SCALE_TIERS[safeOptions.explicitTier];
    rationale = `Explicit tier override (${tier}).`;
  } else if (
    meta.thinkingEnabled === true
    || meta.isNativeReasoningModel === true
    || (meta.totalParamsB !== null && meta.totalParamsB >= 70)
    || isFrontierCloudFamily(meta.normalizedModel)
  ) {
    tier = SCALE_TIERS.FRONTIER_REASONING;
    rationale = 'Frontier or reasoning-enabled model (>=70B, native reasoning, or frontier cloud family); outer 2PC/plan nudges suppressed.';
  } else if (meta.isMoe && meta.totalParamsB !== null && meta.totalParamsB >= 15) {
    if (preferThinkingStepForSmallActive && meta.activeParamsB !== null && meta.activeParamsB < 15) {
      tier = SCALE_TIERS.SMALL_MODEL;
      rationale = `MoE model (${meta.activeParamsB}B active / ${meta.totalParamsB}B total) opted into small-active PLAN->BIND->ACT step.`;
    } else {
      tier = SCALE_TIERS.MID_MODEL;
      rationale = `MoE model (${meta.activeParamsB ?? '?'}B active / ${meta.totalParamsB}B total >=15B) routed to MID_MODEL with serialized tool rescue.`;
    }
  } else if (
    (meta.activeParamsB !== null && meta.activeParamsB < 15)
    || (meta.totalParamsB !== null && meta.totalParamsB < 15)
  ) {
    tier = SCALE_TIERS.SMALL_MODEL;
    rationale = `Compact non-reasoning model (${meta.activeParamsB ?? meta.totalParamsB}B <15B); PLAN->BIND->ACT step and mechanical rescue enabled.`;
  } else {
    tier = SCALE_TIERS.MID_MODEL;
    rationale = 'Mid-scale model (15B-69B or default mid-tier); Turn-0 grounding sufficient without extra plan/2PC nudges.';
  }

  const isSmall = tier === SCALE_TIERS.SMALL_MODEL;
  const isMid = tier === SCALE_TIERS.MID_MODEL;

  return Object.freeze({
    tier,
    model,
    inferredActiveParamsB: meta.activeParamsB,
    inferredTotalParamsB: meta.totalParamsB,
    isMoe: meta.isMoe,
    thinkingEnabled: meta.thinkingEnabled,
    injectPlanBindStep: isSmall,
    rescueSerializedToolCalls: isSmall || isMid,
    softHoldPlaceholdersAndDates: isSmall,
    maxMechanicalVerifyNudges: isSmall ? 1 : 0,
    enforceZeroMutationImperativeNudge: false,
    enforceTwoPhaseAnalyticalNudge: false,
    maxReadStreak: 0,
    rationale
  });
}

/**
 * Builds the deterministic Turn-0 `[PLAN -> BIND -> ACT]` directive solely when
 * `profile.injectPlanBindStep === true` (`SMALL_MODEL`); returns `""` otherwise.
 *
 * @param {object} [profile] - Resolved scale profile.
 * @returns {string}
 */
export function buildScaleAwareDirective(profile) {
  if (!profile || profile.injectPlanBindStep !== true) {
    return '';
  }
  return SMALL_MODEL_PLAN_BIND_DIRECTIVE;
}

/**
 * Execution preset profiles (`arXiv:2612.02442` — Freehand minimal contract vs. scaffolded harness).
 */
export const EXECUTION_PRESETS = Object.freeze({
  SCAFFOLDED: 'scaffolded',
  FREEHAND_MINIMAL: 'freehand_minimal'
});

/**
 * Directed/symmetric relation types in the audited harness component graph (`arXiv:2612.02356`).
 */
export const COMPONENT_RELATIONS = Object.freeze({
  REQUIRES: 'REQUIRES',
  CONFLICTS_WITH: 'CONFLICTS_WITH',
  ALTERNATIVE_TO: 'ALTERNATIVE_TO'
});

/**
 * Resolves the scale-bounded harness execution preset (`arXiv:2612.02442`).
 * Grants the minimal Freehand contract (`shell + memory + meter`, fixed compaction/phase presets
 * removed while retaining `verify-on-stop`) strictly on `FRONTIER_REASONING` models unless
 * `forceScaffolded === true`; keeps `SCAFFOLDED` presets on `SMALL_MODEL` and `MID_MODEL`.
 *
 * @param {object} [profileOrOptions={}] - Resolved scale profile or raw `resolveScaleProfile` options.
 * @returns {Readonly<object>}
 */
export function resolveExecutionPreset(profileOrOptions = {}) {
  const safeInput =
    profileOrOptions && typeof profileOrOptions === 'object' ? profileOrOptions : {};
  const profile =
    typeof safeInput.tier === 'string' && Object.hasOwn(SCALE_TIERS, safeInput.tier)
      ? safeInput
      : resolveScaleProfile(safeInput);

  const forceScaffolded = safeInput.forceScaffolded === true;
  const isFrontier = profile.tier === SCALE_TIERS.FRONTIER_REASONING && !forceScaffolded;

  return Object.freeze({
    preset: isFrontier ? EXECUTION_PRESETS.FREEHAND_MINIMAL : EXECUTION_PRESETS.SCAFFOLDED,
    tier: profile.tier,
    model: profile.model || '',
    fixedPhaseFsm: !isFrontier,
    fixedCompactionThreshold: !isFrontier,
    fixedToolSuitePresets: !isFrontier,
    exposeShellAndMemory: true,
    exposeDeterministicMeter: true,
    enforceVerifyOnStop: true,
    contextMode: isFrontier ? 'model_driven' : 'sliding_window',
    rationale: isFrontier
      ? 'FRONTIER_REASONING tier qualifies for Freehand minimal preset (shell + memory + meter + verify-on-stop; fixed phase/compaction scaffolding removed).'
      : `${profile.tier} retains fixed scaffolded phase/compaction/tool-budget rails plus verify-on-stop.`
  });
}

export const HARNESS_COMPONENT_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS harness_components (
  component_id TEXT PRIMARY KEY,
  slot TEXT NOT NULL,
  label TEXT NOT NULL,
  config_json TEXT NOT NULL DEFAULT '{}',
  audited_safe INTEGER NOT NULL DEFAULT 1,
  priority INTEGER NOT NULL DEFAULT 50,
  created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS harness_component_edges (
  from_id TEXT NOT NULL,
  to_id TEXT NOT NULL,
  relation TEXT NOT NULL,
  rationale TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (from_id, to_id, relation)
);

CREATE TABLE IF NOT EXISTS harness_verified_configs (
  config_id TEXT PRIMARY KEY,
  scale_tier TEXT NOT NULL,
  task_trait TEXT NOT NULL,
  components_json TEXT NOT NULL,
  merged_spec_json TEXT NOT NULL,
  trials_run INTEGER NOT NULL DEFAULT 0,
  trials_passed INTEGER NOT NULL DEFAULT 0,
  avg_prompt_tokens REAL NOT NULL DEFAULT 0,
  avg_wall_ms REAL NOT NULL DEFAULT 0,
  verified INTEGER NOT NULL DEFAULT 0,
  updated_at_ms INTEGER NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_harness_verified_tier_trait
  ON harness_verified_configs (scale_tier, task_trait)
  WHERE verified = 1;
`;

export const DEFAULT_HARNESS_COMPONENTS = Object.freeze([
  Object.freeze({
    componentId: 'gate:verify_on_stop',
    slot: 'stop_gate',
    label: 'Defect-Only Verify-On-Stop Gate',
    config: { verifyOnStop: true, preventZeroStepSuccess: true },
    auditedSafe: true,
    priority: 100
  }),
  Object.freeze({
    componentId: 'guard:spin_and_dup_write',
    slot: 'loop_guard',
    label: 'Spin-Loop & Duplicate-Write Guard',
    config: { blockSpinLoops: true, maxDuplicateWrites: 1 },
    auditedSafe: true,
    priority: 95
  }),
  Object.freeze({
    componentId: 'directive:plan_bind_act',
    slot: 'pre_action',
    label: 'Small-Model PLAN->BIND->ACT Pre-Action Step',
    config: { injectPlanBindStep: true, softHoldPlaceholdersAndDates: true },
    auditedSafe: true,
    priority: 80
  }),
  Object.freeze({
    componentId: 'context:sliding_window',
    slot: 'context_mgmt',
    label: 'Deterministic Sliding-Window Turn Compaction',
    config: { contextMode: 'sliding_window', maxContextTokens: 16384 },
    auditedSafe: true,
    priority: 90
  }),
  Object.freeze({
    componentId: 'context:model_driven',
    slot: 'context_mgmt',
    label: 'Model-Driven Context Management Tool',
    config: { contextMode: 'model_driven', exposeCompactTool: true },
    auditedSafe: true,
    priority: 70
  }),
  Object.freeze({
    componentId: 'preset:scaffolded_2pc',
    slot: 'execution_preset',
    label: 'Scaffolded 2PC Phase & Deferred Tool Preset',
    config: { executionPreset: 'scaffolded', fixedPhaseFsm: true, deferToolsOver12: true },
    auditedSafe: true,
    priority: 90
  }),
  Object.freeze({
    componentId: 'preset:freehand_minimal',
    slot: 'execution_preset',
    label: 'Freehand Minimal Shell + Memory + Meter Preset',
    config: {
      executionPreset: 'freehand_minimal',
      fixedPhaseFsm: false,
      exposeDeterministicMeter: true
    },
    auditedSafe: true,
    priority: 85
  }),
  Object.freeze({
    componentId: 'feedback:first_mismatch',
    slot: 'verify_feedback',
    label: 'TAP First-Mismatch Assertion Feedback',
    config: { verificationFeedbackMode: 'first_mismatch', maxObservationBytes: 4096 },
    auditedSafe: true,
    priority: 85
  }),
  Object.freeze({
    componentId: 'obs:aggressive_head_truncation',
    slot: 'obs_truncation',
    label: 'Aggressive 512B Observation Truncation',
    config: { maxObservationBytes: 512, truncateMiddle: false },
    auditedSafe: true,
    priority: 30
  }),
  Object.freeze({
    componentId: 'gate:write_commit_sql',
    slot: 'transactional_gate',
    label: 'Pre-Commit Write Invariant & SQL-State Post-Condition Gate',
    config: { enableWriteCommitGate: true, enableSqlStateStopOracle: true },
    auditedSafe: true,
    priority: 95
  })
]);

export const DEFAULT_COMPONENT_EDGES = Object.freeze([
  Object.freeze({
    fromId: 'preset:freehand_minimal',
    toId: 'gate:verify_on_stop',
    relation: COMPONENT_RELATIONS.REQUIRES,
    rationale: 'Minimal preset still requires deterministic verify-on-stop safety.'
  }),
  Object.freeze({
    fromId: 'preset:freehand_minimal',
    toId: `tier:${SCALE_TIERS.SMALL_MODEL}`,
    relation: COMPONENT_RELATIONS.CONFLICTS_WITH,
    rationale: 'Compact models regress without scaffolded phase and argument binding.'
  }),
  Object.freeze({
    fromId: 'preset:freehand_minimal',
    toId: `tier:${SCALE_TIERS.MID_MODEL}`,
    relation: COMPONENT_RELATIONS.CONFLICTS_WITH,
    rationale: 'Mid-tier 30B MoE requires scaffolded compaction and tool-budget rails.'
  }),
  Object.freeze({
    fromId: 'preset:freehand_minimal',
    toId: 'directive:plan_bind_act',
    relation: COMPONENT_RELATIONS.CONFLICTS_WITH,
    rationale: 'Freehand minimal preset omits outer pre-action directives.'
  }),
  Object.freeze({
    fromId: 'preset:freehand_minimal',
    toId: 'preset:scaffolded_2pc',
    relation: COMPONENT_RELATIONS.ALTERNATIVE_TO,
    rationale: 'Mutually exclusive execution preset slot.'
  }),
  Object.freeze({
    fromId: 'context:model_driven',
    toId: `tier:${SCALE_TIERS.SMALL_MODEL}`,
    relation: COMPONENT_RELATIONS.CONFLICTS_WITH,
    rationale: 'Model-driven compaction inflates prompt tokens on <15B models.'
  }),
  Object.freeze({
    fromId: 'context:model_driven',
    toId: `tier:${SCALE_TIERS.MID_MODEL}`,
    relation: COMPONENT_RELATIONS.CONFLICTS_WITH,
    rationale: '30B MoE A/B showed +62.9% prompt tokens and 53 emergency fallbacks.'
  }),
  Object.freeze({
    fromId: 'context:model_driven',
    toId: 'context:sliding_window',
    relation: COMPONENT_RELATIONS.ALTERNATIVE_TO,
    rationale: 'Mutually exclusive context management strategy.'
  }),
  Object.freeze({
    fromId: 'directive:plan_bind_act',
    toId: `tier:${SCALE_TIERS.MID_MODEL}`,
    relation: COMPONENT_RELATIONS.CONFLICTS_WITH,
    rationale: 'PLAN->BIND->ACT is reserved for SMALL_MODEL tier.'
  }),
  Object.freeze({
    fromId: 'directive:plan_bind_act',
    toId: `tier:${SCALE_TIERS.FRONTIER_REASONING}`,
    relation: COMPONENT_RELATIONS.CONFLICTS_WITH,
    rationale: 'Frontier reasoning models suppress outer PLAN->BIND->ACT directives.'
  }),
  Object.freeze({
    fromId: 'feedback:first_mismatch',
    toId: 'gate:verify_on_stop',
    relation: COMPONENT_RELATIONS.REQUIRES,
    rationale: 'Assertion feedback depends on ground-truth verification execution.'
  }),
  Object.freeze({
    fromId: 'feedback:first_mismatch',
    toId: 'obs:aggressive_head_truncation',
    relation: COMPONENT_RELATIONS.CONFLICTS_WITH,
    rationale: '512B truncation clips TAP YAML failure blocks needed by first_mismatch.'
  }),
  Object.freeze({
    fromId: 'gate:write_commit_sql',
    toId: 'guard:spin_and_dup_write',
    relation: COMPONENT_RELATIONS.REQUIRES,
    rationale: 'Transactional pre-commit gating layers atop base mutation tracking.'
  })
]);

function assertComponentDbHandle(db) {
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
      'createComponentEcosystemRegistry requires a valid SqliteDbHandle (openSqliteDb)'
    );
  }
}

function safeJsonParseObj(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const clean = {};
      for (const [k, v] of Object.entries(parsed)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
        clean[k] = v;
      }
      return clean;
    }
  } catch {
    // ignore malformed json
  }
  return {};
}

function safeJsonParseStrArray(raw) {
  if (typeof raw !== 'string' || !raw.trim()) return [];
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.map((item) => String(item ?? '').trim()).filter(Boolean);
    }
  } catch {
    // ignore
  }
  return [];
}

/**
 * Creates a SQLite-backed audited harness component registry, compatibility/conflict graph
 * composer, and independent trial evaluator (`arXiv:2612.02356` — Sage-Med-Harness pattern).
 *
 * @param {object} options
 * @param {object} options.db - `SqliteDbHandle` from `openSqliteDb`.
 * @param {boolean} [options.seedDefaults=true] - Seed canonical harness components & edges.
 */
export function createComponentEcosystemRegistry({ db, seedDefaults = true } = {}) {
  assertComponentDbHandle(db);
  db.exec(HARNESS_COMPONENT_SCHEMA_SQL);

  function registerComponent({
    componentId,
    slot,
    label,
    config = {},
    auditedSafe = true,
    priority = 50
  } = {}) {
    const id = String(componentId ?? '').trim();
    const cleanSlot = String(slot ?? '').trim();
    const cleanLabel = String(label ?? id).trim();
    if (!id || !cleanSlot) {
      throw new Error('componentId and slot are required to register a harness component.');
    }
    const cleanConfig = {};
    if (config && typeof config === 'object' && !Array.isArray(config)) {
      for (const [k, v] of Object.entries(config)) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
        cleanConfig[k] = v;
      }
    }
    const safePriority = Number.isFinite(Number(priority)) ? Math.trunc(Number(priority)) : 50;
    db.run(
      `INSERT INTO harness_components (
         component_id, slot, label, config_json, audited_safe, priority, created_at_ms
       ) VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(component_id) DO UPDATE SET
         slot = excluded.slot,
         label = excluded.label,
         config_json = excluded.config_json,
         audited_safe = excluded.audited_safe,
         priority = excluded.priority`,
      [id, cleanSlot, cleanLabel, JSON.stringify(cleanConfig), auditedSafe ? 1 : 0, safePriority, Date.now()]
    );
    return { componentId: id, slot: cleanSlot, auditedSafe: Boolean(auditedSafe), priority: safePriority };
  }

  function addRelationEdge({ fromId, toId, relation, rationale = '' } = {}) {
    const cleanFrom = String(fromId ?? '').trim();
    const cleanTo = String(toId ?? '').trim();
    const cleanRel = String(relation ?? '').trim().toUpperCase();
    if (!cleanFrom || !cleanTo || !Object.hasOwn(COMPONENT_RELATIONS, cleanRel)) {
      throw new Error(`Invalid component edge (${cleanFrom} -[${cleanRel}]-> ${cleanTo}).`);
    }
    db.run(
      `INSERT INTO harness_component_edges (from_id, to_id, relation, rationale)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(from_id, to_id, relation) DO UPDATE SET rationale = excluded.rationale`,
      [cleanFrom, cleanTo, cleanRel, String(rationale ?? '')]
    );
    return { fromId: cleanFrom, toId: cleanTo, relation: cleanRel };
  }

  if (seedDefaults) {
    db.transaction(() => {
      for (const comp of DEFAULT_HARNESS_COMPONENTS) {
        registerComponent(comp);
      }
      for (const edge of DEFAULT_COMPONENT_EDGES) {
        addRelationEdge(edge);
      }
    });
  }

  function loadGraphState() {
    const compRows = db.query(
      'SELECT * FROM harness_components ORDER BY priority DESC, component_id ASC'
    );
    const edgeRows = db.query('SELECT * FROM harness_component_edges');
    const components = new Map();
    for (const row of compRows) {
      components.set(row.component_id, {
        componentId: row.component_id,
        slot: row.slot,
        label: row.label,
        config: safeJsonParseObj(row.config_json),
        auditedSafe: Number(row.audited_safe) === 1,
        priority: Number(row.priority || 0)
      });
    }
    return { components, edges: edgeRows };
  }

  function validateComponentSelection(candidateIds, scaleTier, graph = loadGraphState()) {
    const { components, edges } = graph;
    const tierAnchor = `tier:${scaleTier}`;
    const selected = [];
    const seen = new Set();
    const rejected = [];

    // 1. Seed initial candidates, rejecting unknown or unaudited entries
    const queue = [];
    for (const rawId of candidateIds) {
      const id = String(rawId ?? '').trim();
      if (!id || seen.has(id)) continue;
      const comp = components.get(id);
      if (!comp) {
        rejected.push({ componentId: id, reason: 'UNKNOWN_COMPONENT' });
        continue;
      }
      if (!comp.auditedSafe) {
        rejected.push({ componentId: id, reason: 'UNAUDITED_COMPONENT_BLOCKED' });
        continue;
      }
      seen.add(id);
      selected.push(id);
      queue.push(id);
    }

    // 2. Expand transitive REQUIRES closure (bounded against cycles by `seen`)
    while (queue.length > 0) {
      const current = queue.shift();
      for (const edge of edges) {
        if (edge.relation !== COMPONENT_RELATIONS.REQUIRES || edge.from_id !== current) continue;
        const reqId = edge.to_id;
        if (reqId.startsWith('tier:')) {
          if (reqId !== tierAnchor) {
            rejected.push({
              componentId: current,
              reason: 'REQUIRED_TIER_MISMATCH',
              detail: edge.rationale || `${current} requires ${reqId} (active: ${tierAnchor})`
            });
          }
          continue;
        }
        if (seen.has(reqId)) continue;
        const reqComp = components.get(reqId);
        if (!reqComp || !reqComp.auditedSafe) {
          rejected.push({
            componentId: current,
            reason: 'UNSATISFIED_DEPENDENCY',
            dependency: reqId
          });
          continue;
        }
        seen.add(reqId);
        selected.push(reqId);
        queue.push(reqId);
      }
    }

    // 3. Prune tier conflicts first, then inter-component CONFLICTS_WITH & slot ALTERNATIVE_TO
    const activeSet = new Set(
      selected.filter((id) => !rejected.some((r) => r.componentId === id))
    );

    for (const id of Array.from(activeSet)) {
      for (const edge of edges) {
        if (edge.relation !== COMPONENT_RELATIONS.CONFLICTS_WITH) continue;
        const hitsTier =
          (edge.from_id === id && edge.to_id === tierAnchor)
          || (edge.to_id === id && edge.from_id === tierAnchor);
        if (hitsTier) {
          activeSet.delete(id);
          rejected.push({
            componentId: id,
            reason: 'CONFLICTS_WITH_SCALE_TIER',
            detail: edge.rationale || `${id} conflicts with ${tierAnchor}`
          });
          break;
        }
      }
    }

    // Order surviving candidates by priority DESC, componentId ASC so higher-priority components win conflicts/slots
    const orderedSurvivors = Array.from(activeSet).sort((a, b) => {
      const pa = components.get(a)?.priority ?? 0;
      const pb = components.get(b)?.priority ?? 0;
      if (pb !== pa) return pb - pa;
      return a.localeCompare(b);
    });

    const finalIds = [];
    const occupiedSlots = new Map();
    for (const id of orderedSurvivors) {
      const comp = components.get(id);
      if (!comp) continue;

      if (occupiedSlots.has(comp.slot)) {
        rejected.push({
          componentId: id,
          reason: 'SLOT_ALREADY_OCCUPIED',
          winner: occupiedSlots.get(comp.slot),
          slot: comp.slot
        });
        continue;
      }

      let conflictWinner = null;
      let conflictRationale = '';
      for (const keptId of finalIds) {
        const clashEdge = edges.find(
          (e) =>
            (e.relation === COMPONENT_RELATIONS.CONFLICTS_WITH
              || e.relation === COMPONENT_RELATIONS.ALTERNATIVE_TO)
            && ((e.from_id === id && e.to_id === keptId)
              || (e.from_id === keptId && e.to_id === id))
        );
        if (clashEdge) {
          conflictWinner = keptId;
          conflictRationale = clashEdge.rationale || `${id} conflicts with ${keptId}`;
          break;
        }
      }
      if (conflictWinner) {
        rejected.push({
          componentId: id,
          reason: 'CONFLICTS_WITH_SELECTED_COMPONENT',
          winner: conflictWinner,
          detail: conflictRationale
        });
        continue;
      }

      // Verify all transitive REQUIRES of `id` remain present in activeSet/final candidates
      // and any tier: requirement matches the active scaleTier.
      const tierMismatchReq = edges.find(
        (e) =>
          e.relation === COMPONENT_RELATIONS.REQUIRES
          && e.from_id === id
          && e.to_id.startsWith('tier:')
          && e.to_id !== tierAnchor
      );
      if (tierMismatchReq) {
        rejected.push({
          componentId: id,
          reason: 'REQUIRED_TIER_MISMATCH',
          detail: tierMismatchReq.rationale || `${id} requires ${tierMismatchReq.to_id} (active: ${tierAnchor})`
        });
        continue;
      }

      const missingReq = edges.find(
        (e) =>
          e.relation === COMPONENT_RELATIONS.REQUIRES
          && e.from_id === id
          && !e.to_id.startsWith('tier:')
          && !orderedSurvivors.includes(e.to_id)
      );
      if (missingReq) {
        rejected.push({
          componentId: id,
          reason: 'UNSATISFIED_DEPENDENCY',
          dependency: missingReq.to_id
        });
        continue;
      }

      occupiedSlots.set(comp.slot, id);
      finalIds.push(id);
    }

    // 4. Fixed-point transitive REQUIRES eviction pass: if a lower-priority dependency was evicted
    // by slot collision or conflict after its dependent was tentatively accepted, evict the dependent too.
    let changed = true;
    while (changed) {
      changed = false;
      const finalSet = new Set(finalIds);
      for (let idx = finalIds.length - 1; idx >= 0; idx -= 1) {
        const id = finalIds[idx];
        const brokenTierReq = edges.find(
          (e) =>
            e.relation === COMPONENT_RELATIONS.REQUIRES
            && e.from_id === id
            && e.to_id.startsWith('tier:')
            && e.to_id !== tierAnchor
        );
        if (brokenTierReq) {
          finalIds.splice(idx, 1);
          finalSet.delete(id);
          rejected.push({
            componentId: id,
            reason: 'REQUIRED_TIER_MISMATCH',
            detail: brokenTierReq.rationale || `${id} requires ${brokenTierReq.to_id} (active: ${tierAnchor})`
          });
          changed = true;
          continue;
        }
        const brokenReq = edges.find(
          (e) =>
            e.relation === COMPONENT_RELATIONS.REQUIRES
            && e.from_id === id
            && !e.to_id.startsWith('tier:')
            && !finalSet.has(e.to_id)
        );
        if (brokenReq) {
          finalIds.splice(idx, 1);
          finalSet.delete(id);
          rejected.push({
            componentId: id,
            reason: 'UNSATISFIED_DEPENDENCY',
            dependency: brokenReq.to_id
          });
          changed = true;
        }
      }
    }

    // Merge config in ascending priority order (low -> high, tie-breaking deterministically by id)
    // so higher-priority components win overlapping config keys, while keeping selectedComponents sorted.
    const priorityAscIds = [...finalIds].sort((a, b) => {
      const pa = components.get(a)?.priority ?? 0;
      const pb = components.get(b)?.priority ?? 0;
      if (pa !== pb) return pa - pb;
      return a.localeCompare(b);
    });
    const mergedSpec = {};
    for (const id of priorityAscIds) {
      const comp = components.get(id);
      if (comp) {
        Object.assign(mergedSpec, comp.config);
      }
    }
    finalIds.sort();

    return {
      selectedComponents: finalIds,
      rejectedComponents: rejected,
      mergedSpec
    };
  }

  function getVerifiedConfig({ scaleTier, taskTrait = 'coding_default' } = {}) {
    const cleanTier = String(scaleTier ?? '').trim();
    const cleanTrait = String(taskTrait ?? 'coding_default').trim() || 'coding_default';
    const row = db.queryOne(
      `SELECT *
       FROM harness_verified_configs
       WHERE scale_tier = ? AND task_trait = ? AND verified = 1
       ORDER BY trials_passed DESC, updated_at_ms DESC
       LIMIT 1`,
      [cleanTier, cleanTrait]
    );
    if (!row) return null;
    return {
      configId: row.config_id,
      scaleTier: row.scale_tier,
      taskTrait: row.task_trait,
      selectedComponents: safeJsonParseStrArray(row.components_json),
      mergedSpec: safeJsonParseObj(row.merged_spec_json),
      trialsRun: Number(row.trials_run || 0),
      trialsPassed: Number(row.trials_passed || 0),
      avgPromptTokens: Number(row.avg_prompt_tokens || 0),
      avgWallMs: Number(row.avg_wall_ms || 0),
      verified: true
    };
  }

  function composeConfig(options = {}) {
    const {
      model = '',
      scaleTier = '',
      taskTrait = 'coding_default',
      requestedComponents = null,
      reuseVerified = true
    } = options;
    const hasExplicitPreferFreehand = typeof options.preferFreehandOnFrontier === 'boolean';
    const preferFreehandOnFrontier = hasExplicitPreferFreehand ? options.preferFreehandOnFrontier : true;
    const resolvedTier =
      typeof scaleTier === 'string' && Object.hasOwn(SCALE_TIERS, scaleTier)
        ? SCALE_TIERS[scaleTier]
        : resolveScaleProfile({ model }).tier;
    const cleanTrait = String(taskTrait ?? 'coding_default').trim() || 'coding_default';

    if (reuseVerified && (!Array.isArray(requestedComponents) || requestedComponents.length === 0)) {
      const existing = getVerifiedConfig({ scaleTier: resolvedTier, taskTrait: cleanTrait });
      if (existing) {
        const recheck = validateComponentSelection(existing.selectedComponents, resolvedTier);
        const sameSpec =
          canonicalizeJson(recheck.mergedSpec ?? {}) === canonicalizeJson(existing.mergedSpec ?? {});
        const sameMembers =
          recheck.selectedComponents.length === existing.selectedComponents.length &&
          recheck.selectedComponents.every((c, idx) => c === existing.selectedComponents[idx]);
        const effectivePreset = String(recheck.mergedSpec?.executionPreset ?? '').trim();
        const effectiveContextMode = String(recheck.mergedSpec?.contextMode ?? '').trim();
        const presetCompatible =
          !hasExplicitPreferFreehand
          || resolvedTier !== SCALE_TIERS.FRONTIER_REASONING
          || (preferFreehandOnFrontier
            ? (!recheck.selectedComponents.includes('preset:scaffolded_2pc')
              && !recheck.selectedComponents.includes('context:sliding_window')
              && effectivePreset !== 'scaffolded'
              && effectiveContextMode !== 'sliding_window')
            : (!recheck.selectedComponents.includes('preset:freehand_minimal')
              && !recheck.selectedComponents.includes('context:model_driven')
              && effectivePreset !== 'freehand_minimal'
              && effectiveContextMode !== 'model_driven'));
        if (
          recheck.rejectedComponents.length === 0
          && recheck.selectedComponents.length > 0
          && sameSpec
          && sameMembers
          && presetCompatible
        ) {
          return {
            ...existing,
            reusedVerifiedConfig: true,
            rejectedComponents: []
          };
        }
      }
    }

    const seedCandidates =
      Array.isArray(requestedComponents) && requestedComponents.length > 0
        ? [...requestedComponents]
        : [
            'gate:verify_on_stop',
            'guard:spin_and_dup_write',
            'feedback:first_mismatch',
            ...(resolvedTier === SCALE_TIERS.SMALL_MODEL ? ['directive:plan_bind_act'] : []),
            ...(resolvedTier === SCALE_TIERS.FRONTIER_REASONING && preferFreehandOnFrontier
              ? ['preset:freehand_minimal', 'context:model_driven']
              : ['preset:scaffolded_2pc', 'context:sliding_window']),
            ...(cleanTrait === 'transactional_mutation' ? ['gate:write_commit_sql'] : [])
          ];

    const composed = validateComponentSelection(seedCandidates, resolvedTier);
    const configId = JSON.stringify([
      resolvedTier.toLowerCase(),
      cleanTrait,
      [...composed.selectedComponents].sort()
    ]);

    return {
      configId,
      scaleTier: resolvedTier,
      taskTrait: cleanTrait,
      selectedComponents: composed.selectedComponents,
      rejectedComponents: composed.rejectedComponents,
      mergedSpec: composed.mergedSpec,
      reusedVerifiedConfig: false,
      verified: false
    };
  }

  function canonicalizeJson(value) {
    if (value === null || typeof value !== 'object') {
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
      return `[${Array.from(value, (item) => (
        item === undefined || typeof item === 'function' || typeof item === 'symbol'
          ? 'null'
          : canonicalizeJson(item)
      )).join(',')}]`;
    }
    const keys = Object.keys(value)
      .filter((k) => {
        const v = value[k];
        return v !== undefined && typeof v !== 'function' && typeof v !== 'symbol';
      })
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(value[k])}`).join(',')}}`;
  }

  function recordTrialEvaluation({
    configId,
    scaleTier,
    taskTrait = 'coding_default',
    selectedComponents = [],
    mergedSpec = undefined,
    passedVerifyStop = false,
    spinLoopsBlocked = 0,
    duplicateWritesBlocked = 0,
    writeCommitBlocks = 0,
    promptTokens = 0,
    wallMs = 0,
    minTrialsToVerify = 1
  } = {}) {
    const cleanId = typeof configId === 'string' ? configId.trim() : '';
    const cleanTier = typeof scaleTier === 'string' ? scaleTier.trim() : '';
    const cleanTrait =
      typeof taskTrait === 'string' ? (taskTrait.trim() || 'coding_default') : 'coding_default';
    if (!cleanId || !Object.hasOwn(SCALE_TIERS, cleanTier)) {
      throw new Error('Valid configId and scaleTier are required to record a trial evaluation.');
    }

    const isZeroDefectCounter = (val) => {
      if (val === undefined || val === null) return true;
      if (typeof val === 'boolean') return false;
      if (typeof val === 'string' && val.trim() === '') return false;
      const n = Number(val);
      return Number.isFinite(n) && n === 0;
    };
    const parseNonNegativeMetric = (val) => {
      if (val === undefined || val === null || typeof val === 'boolean') return 0;
      if (typeof val === 'string' && val.trim() === '') return 0;
      const n = Number(val);
      return Number.isFinite(n) && n >= 0 ? n : 0;
    };

    const validation = validateComponentSelection(selectedComponents, cleanTier);
    const graphClean =
      validation.rejectedComponents.length === 0 && validation.selectedComponents.length > 0;
    const hasExplicitMergedSpec = mergedSpec !== undefined;
    const isValidSpecObject =
      mergedSpec !== null && typeof mergedSpec === 'object' && !Array.isArray(mergedSpec);
    const specToStore = hasExplicitMergedSpec
      ? (isValidSpecObject ? mergedSpec : {})
      : validation.mergedSpec;
    const canonicalNextSpec = hasExplicitMergedSpec && !isValidSpecObject
      ? null
      : canonicalizeJson(specToStore);
    const specMatchesGraph =
      canonicalNextSpec !== null && canonicalNextSpec === canonicalizeJson(validation.mergedSpec);
    const trialPassed =
      graphClean
      && specMatchesGraph
      && passedVerifyStop === true
      && isZeroDefectCounter(spinLoopsBlocked)
      && isZeroDefectCounter(duplicateWritesBlocked)
      && isZeroDefectCounter(writeCommitBlocks);

    const safeTokens = parseNonNegativeMetric(promptTokens);
    const safeWall = parseNonNegativeMetric(wallMs);
    const reqTrials =
      typeof minTrialsToVerify !== 'boolean'
      && Number.isFinite(Number(minTrialsToVerify))
      && Number(minTrialsToVerify) >= 1
        ? Math.trunc(Number(minTrialsToVerify))
        : 1;
    const now = Date.now();

    let updatedRow = null;
    let effectiveTrialPassed = trialPassed;
    db.transaction(() => {
      const prev = db.queryOne(
        'SELECT * FROM harness_verified_configs WHERE config_id = ?',
        [cleanId]
      );
      if (prev && (prev.scale_tier !== cleanTier || prev.task_trait !== cleanTrait)) {
        throw new Error(
          `Config "${cleanId}" is already bound to (${prev.scale_tier}, ${prev.task_trait}); cannot rebind to (${cleanTier}, ${cleanTrait}).`
        );
      }
      const canonicalNextComponents = canonicalizeJson(validation.selectedComponents);
      let prevComponentsMatch = false;
      let prevSpecMatch = false;
      if (prev) {
        try {
          prevComponentsMatch = canonicalizeJson(JSON.parse(prev.components_json || '[]')) === canonicalNextComponents;
        } catch {
          prevComponentsMatch = false;
        }
        try {
          prevSpecMatch = canonicalizeJson(JSON.parse(prev.merged_spec_json || '{}')) === canonicalNextSpec;
        } catch {
          prevSpecMatch = false;
        }
      }
      if (
        prev
        && Number(prev.verified || 0) === 1
        && (!graphClean || !specMatchesGraph || !prevComponentsMatch)
      ) {
        updatedRow = prev;
        effectiveTrialPassed = false;
        return;
      }
      const baselinePrev = prev && prevComponentsMatch && prevSpecMatch ? prev : null;

      const nextRun = Number(baselinePrev?.trials_run || 0) + 1;
      const nextPassed = Number(baselinePrev?.trials_passed || 0) + (trialPassed ? 1 : 0);
      const nextAvgTokens = baselinePrev
        ? (Number(baselinePrev.avg_prompt_tokens || 0) * Number(baselinePrev.trials_run || 0) + safeTokens) / nextRun
        : safeTokens;
      const nextAvgWall = baselinePrev
        ? (Number(baselinePrev.avg_wall_ms || 0) * Number(baselinePrev.trials_run || 0) + safeWall) / nextRun
        : safeWall;
      const nextVerified = trialPassed && nextPassed >= reqTrials && nextPassed === nextRun ? 1 : 0;

      if (nextVerified === 1) {
        db.run(
          `UPDATE harness_verified_configs
           SET verified = 0, updated_at_ms = ?
           WHERE scale_tier = ? AND task_trait = ? AND config_id != ?`,
          [now, cleanTier, cleanTrait, cleanId]
        );
      }

      db.run(
        `INSERT INTO harness_verified_configs (
           config_id, scale_tier, task_trait, components_json, merged_spec_json,
           trials_run, trials_passed, avg_prompt_tokens, avg_wall_ms, verified, updated_at_ms
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(config_id) DO UPDATE SET
           components_json = excluded.components_json,
           merged_spec_json = excluded.merged_spec_json,
           trials_run = excluded.trials_run,
           trials_passed = excluded.trials_passed,
           avg_prompt_tokens = excluded.avg_prompt_tokens,
           avg_wall_ms = excluded.avg_wall_ms,
           verified = excluded.verified,
           updated_at_ms = excluded.updated_at_ms`,
        [
          cleanId,
          cleanTier,
          cleanTrait,
          JSON.stringify(validation.selectedComponents),
          JSON.stringify(specToStore),
          nextRun,
          nextPassed,
          Number(nextAvgTokens.toFixed(2)),
          Number(nextAvgWall.toFixed(2)),
          nextVerified,
          now
        ]
      );

      updatedRow = db.queryOne(
        'SELECT * FROM harness_verified_configs WHERE config_id = ?',
        [cleanId]
      );
    });

    return {
      configId: cleanId,
      trialPassed: effectiveTrialPassed,
      graphClean,
      rejectedComponents: validation.rejectedComponents,
      trialsRun: Number(updatedRow?.trials_run || 1),
      trialsPassed: Number(updatedRow?.trials_passed || 0),
      avgPromptTokens: Number(updatedRow?.avg_prompt_tokens || 0),
      avgWallMs: Number(updatedRow?.avg_wall_ms || 0),
      verified: Number(updatedRow?.verified || 0) === 1
    };
  }

  function listComponents() {
    const { components, edges } = loadGraphState();
    return {
      components: Array.from(components.values()),
      edges
    };
  }

  return {
    registerComponent,
    addRelationEdge,
    validateComponentSelection,
    composeConfig,
    recordTrialEvaluation,
    getVerifiedConfig,
    listComponents
  };
}
