import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  createApiServer,
  attachGracefulShutdown,
  okEnvelope,
  errorEnvelope,
  createCompositeReadinessCheck
} from '@krusch/toolkit/http';
import { createSecretValueMasker } from '@krusch/toolkit/security';
import {
  routeMidTurnMessage,
  redactAndBoundSummary,
  lintAgentScriptPreflight,
  evaluatePerfBudgetGate
} from '@krusch/toolkit/grounded-harness';
import {
  buildDocumentFrequencyIndex,
  evaluatePremiseGate,
  applyEpistemicPostproc,
  displaceEvidenceTokenNeutral
} from '@krusch/toolkit/raw-rag';
import { setupLogging } from '@krusch/toolkit/log';
import { config } from './config.js';
import {
  SCALE_TIERS,
  resolveExecutionPreset,
  buildScaleAwareDirective,
  createComponentEcosystemRegistry,
  validateToolOutputContract,
  evaluateWriteCommitGate,
  createGroundedHarness
} from './index.js';

function statusForErrorEnvelope(envelope) {
  const code = envelope?.error?.code || '';
  if (code === 'NOT_FOUND') return 404;
  if (code === 'PATH_OUTSIDE_WORKSPACE') return 403;
  if (code === 'VALIDATION_ERROR' || code === 'INVALID_ARGS') return 400;
  return 500;
}

function isWithinCanonicalRoot(rootReal, targetReal) {
  const rel = path.relative(rootReal, targetReal);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

function resolveContainedWorkspaceBody(rawBody, workspaceRoot, toolName) {
  const safeBody =
    rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody) ? { ...rawBody } : {};
  const resolvedRoot = path.resolve(workspaceRoot || process.cwd());
  let canonicalRoot = resolvedRoot;
  try {
    canonicalRoot = fs.realpathSync(resolvedRoot);
  } catch {
    canonicalRoot = resolvedRoot;
  }

  for (const dirKey of ['workspaceDir', 'workspace_dir']) {
    if (typeof safeBody[dirKey] === 'string' && safeBody[dirKey].trim()) {
      const candidateAbs = path.resolve(canonicalRoot, safeBody[dirKey].trim());
      if (!isWithinCanonicalRoot(canonicalRoot, candidateAbs)) {
        return {
          ok: false,
          envelope: errorEnvelope(
            'PATH_OUTSIDE_WORKSPACE',
            `${dirKey} must stay within workspaceRoot`,
            { field: dirKey },
            toolName
          )
        };
      }
      let candidateReal = candidateAbs;
      if (fs.existsSync(candidateAbs)) {
        try {
          candidateReal = fs.realpathSync(candidateAbs);
        } catch {
          return {
            ok: false,
            envelope: errorEnvelope(
              'PATH_OUTSIDE_WORKSPACE',
              `${dirKey} could not be resolved safely within workspaceRoot`,
              { field: dirKey },
              toolName
            )
          };
        }
        if (!isWithinCanonicalRoot(canonicalRoot, candidateReal)) {
          return {
            ok: false,
            envelope: errorEnvelope(
              'PATH_OUTSIDE_WORKSPACE',
              `${dirKey} resolves outside workspaceRoot via symlink`,
              { field: dirKey },
              toolName
            )
          };
        }
      }
      safeBody[dirKey] = candidateReal;
    }
  }

  // Normalize workspaceDir / workspace_dir aliases into a single canonical field after containment checks.
  const hasCanonicalDir = typeof safeBody.workspaceDir === 'string' && safeBody.workspaceDir.trim().length > 0;
  const hasSnakeDir = typeof safeBody.workspace_dir === 'string' && safeBody.workspace_dir.trim().length > 0;
  if (hasCanonicalDir && hasSnakeDir) {
    if (safeBody.workspaceDir !== safeBody.workspace_dir) {
      return {
        ok: false,
        envelope: errorEnvelope(
          'VALIDATION_ERROR',
          'workspaceDir and workspace_dir must resolve to the same canonical path',
          { field: 'workspaceDir', workspaceDir: safeBody.workspaceDir, workspace_dir: safeBody.workspace_dir },
          toolName
        )
      };
    }
  } else if (!hasCanonicalDir && hasSnakeDir) {
    safeBody.workspaceDir = safeBody.workspace_dir;
  } else if (hasCanonicalDir && !hasSnakeDir) {
    safeBody.workspace_dir = safeBody.workspaceDir;
  }

  return { ok: true, body: safeBody };
}

function respondEnvelope(ctx, envelope, successStatus = 200) {
  if (!envelope || typeof envelope !== 'object') {
    ctx.sendJson(500, errorEnvelope('INTERNAL_ERROR', 'Empty engine response', null, 'krusch-grounded-harness'));
    return;
  }
  const status = envelope.ok === false ? statusForErrorEnvelope(envelope) : successStatus;
  ctx.sendJson(status, envelope);
}

export function buildServer({
  dbPath = config.dbPath,
  serviceName = config.serviceName,
  workspaceRoot = config.workspaceRoot || process.cwd(),
  logger = null,
  protectedPaths = [],
  extraFloorRules = [],
  prismEndpoint = '',
  allowedPrismHosts = []
} = {}) {
  const activeLogger = logger || setupLogging(serviceName, { logDir: config.logDir, console: false });
  const harness = createGroundedHarness({
    dbPath,
    protectedPaths,
    extraFloorRules,
    prismEndpoint,
    allowedPrismHosts
  });
  const componentRegistry = createComponentEcosystemRegistry({ db: harness.db });

  let lastSessionCount = 0;
  const readinessCheck = createCompositeReadinessCheck(
    [
      {
        name: 'sqlite',
        required: true,
        check: () => {
          const row = harness.db.queryOne('SELECT COUNT(*) AS count FROM grounded_sessions');
          lastSessionCount = Number(row?.count ?? 0);
          return { ok: true, sessions: lastSessionCount };
        }
      },
      {
        name: 'workspace',
        required: true,
        check: () => {
          const resolved = path.resolve(workspaceRoot || process.cwd());
          fs.accessSync(resolved, fs.constants.R_OK);
          return { ok: true, readable: true };
        }
      }
    ],
    { tool: 'krusch_grounded_readiness' }
  );

  const server = createApiServer({
    serviceName,
    version: '0.2.2',
    logger: activeLogger,
    healthCheck: async () => {
      const readiness = await readinessCheck();
      const checks = readiness.data?.checks ?? {};
      return {
        ...readiness.data,
        db: checks.sqlite === true ? 'ok' : 'error',
        sessions: lastSessionCount
      };
    },
    routes: {
      'GET /api/scale-tiers': () =>
        okEnvelope('krusch_scale_tiers', 'Returned monotonic scale-aware harness tiers', {
          tiers: SCALE_TIERS
        }),

      'POST /api/scale-profile': (ctx) => {
        const profile = harness.resolveScaleProfile(ctx.body || {});
        const directive = buildScaleAwareDirective(profile);
        return okEnvelope(
          'krusch_resolve_scale_profile',
          `Resolved ${profile.tier} profile for "${profile.model || 'default'}"`,
          { profile, directive }
        );
      },

      'POST /api/ground': async (ctx) => {
        const guarded = resolveContainedWorkspaceBody(ctx.body, workspaceRoot, 'krusch_ground_workspace');
        if (!guarded.ok) {
          respondEnvelope(ctx, guarded.envelope, 403);
          return;
        }
        const res = await harness.compileTurnZeroGrounding(guarded.body);
        respondEnvelope(ctx, res, 200);
      },

      'POST /api/ground-and-start': async (ctx) => {
        const guarded = resolveContainedWorkspaceBody(ctx.body, workspaceRoot, 'krusch_ground_and_start');
        if (!guarded.ok) {
          respondEnvelope(ctx, guarded.envelope, 403);
          return;
        }
        const res = await harness.groundAndStartSession(guarded.body);
        respondEnvelope(ctx, res, res.ok ? 201 : 400);
      },

      'POST /api/session/start': async (ctx) => {
        const guarded = resolveContainedWorkspaceBody(ctx.body, workspaceRoot, 'krusch_grounded_session_start');
        if (!guarded.ok) {
          respondEnvelope(ctx, guarded.envelope, 403);
          return;
        }
        const res = await harness.engine.startSession(guarded.body);
        respondEnvelope(ctx, res, res.ok ? 201 : 400);
      },

      'POST /api/session/evaluate-turn': (ctx) => {
        const res = harness.engine.evaluateTurn(ctx.body || {});
        respondEnvelope(ctx, res, 200);
      },

      'POST /api/session/intercept': async (ctx) => {
        const rawBody = ctx.body && typeof ctx.body === 'object' && !Array.isArray(ctx.body) ? ctx.body : {};
        const {
          fetchImpl: _dropFetch,
          allowedPrismHosts: _dropHostsA,
          allowed_prism_hosts: _dropHostsB,
          _precomputedPrismVerdict: _dropPre,
          ...safeBody
        } = rawBody;
        const wantsAsyncPrism = Boolean(
          String(
            safeBody.prism_endpoint
              || safeBody.prismEndpoint
              || prismEndpoint
              || process.env.PRISM_GUARD_ENDPOINT
              || ''
          ).trim()
        );
        const res = wantsAsyncPrism
          ? await harness.engine.interceptToolCallAsync(safeBody)
          : harness.engine.interceptToolCall(safeBody);
        respondEnvelope(ctx, res, 200);
      },

      'POST /api/session/outcome': (ctx) => {
        const res = harness.engine.recordToolOutcome(ctx.body || {});
        respondEnvelope(ctx, res, 200);
      },

      'POST /api/session/verify-stop': (ctx) => {
        const guarded = resolveContainedWorkspaceBody(ctx.body, workspaceRoot, 'krusch_grounded_verify_stop');
        if (!guarded.ok) {
          respondEnvelope(ctx, guarded.envelope, 403);
          return;
        }
        const res = harness.engine.verifyStop(guarded.body);
        respondEnvelope(ctx, res, 200);
      },

      'POST /api/session/summary': (ctx) => {
        const res = harness.engine.sessionSummary(ctx.body || {});
        respondEnvelope(ctx, res, 200);
      },

      'GET /api/session/summary': (ctx) => {
        const res = harness.engine.sessionSummary({
          session_id: ctx.query?.session_id ?? ctx.query?.sessionId ?? ''
        });
        respondEnvelope(ctx, res, 200);
      },

      'POST /api/session/route-turn': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' ? ctx.body : {};
        const decision = routeMidTurnMessage(body.incoming || {}, body.liveTurn ?? null, body.prefs || {});
        respondEnvelope(
          ctx,
          okEnvelope('krusch_grounded_route_turn', `Routed incoming message as ${decision.action}`, decision),
          200
        );
      },

      'POST /api/summary/redact': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' ? ctx.body : {};
        const maxChars = body.maxChars ?? body.max_chars ?? 500;
        if (typeof maxChars !== 'number' || !Number.isInteger(maxChars) || maxChars < 1) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'maxChars must be a positive integer', { field: 'maxChars' }, 'krusch_grounded_redact_summary'),
            400
          );
          return;
        }
        const masker = body.secretEnv ? createSecretValueMasker(body.secretEnv) : null;
        const result = redactAndBoundSummary(body.text ?? '', masker, maxChars);
        respondEnvelope(
          ctx,
          okEnvelope('krusch_grounded_redact_summary', 'Redacted and bounded approval summary', result),
          200
        );
      },

      'POST /api/script/preflight': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' && !Array.isArray(ctx.body) ? ctx.body : {};
        if (typeof body.source !== 'string') {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'source must be a string', { field: 'source' }, 'krusch_grounded_script_preflight'),
            400
          );
          return;
        }
        const rawOpts = body.options && typeof body.options === 'object' && !Array.isArray(body.options) ? body.options : body;
        const safeOpts = {};
        if (Array.isArray(rawOpts.allowedImports) && rawOpts.allowedImports.every((v) => typeof v === 'string')) {
          safeOpts.allowedImports = rawOpts.allowedImports;
        }
        if (typeof rawOpts.checkDefaultForbidden === 'boolean') safeOpts.checkDefaultForbidden = rawOpts.checkDefaultForbidden;
        if (typeof rawOpts.requiredImportFrom === 'string') safeOpts.requiredImportFrom = rawOpts.requiredImportFrom;
        if (typeof rawOpts.requiredImportSymbol === 'string') safeOpts.requiredImportSymbol = rawOpts.requiredImportSymbol;
        if (Array.isArray(rawOpts.allowedKinds) && rawOpts.allowedKinds.every((v) => typeof v === 'string')) {
          safeOpts.allowedKinds = rawOpts.allowedKinds;
        }
        if (rawOpts.kitNamespaces && typeof rawOpts.kitNamespaces === 'object' && !Array.isArray(rawOpts.kitNamespaces)) {
          safeOpts.kitNamespaces = rawOpts.kitNamespaces;
        }
        if (typeof rawOpts.kitModule === 'string') safeOpts.kitModule = rawOpts.kitModule;
        if (typeof rawOpts.requireKitImport === 'boolean') safeOpts.requireKitImport = rawOpts.requireKitImport;
        if (typeof rawOpts.skipArrayPrototype === 'boolean') safeOpts.skipArrayPrototype = rawOpts.skipArrayPrototype;
        if (typeof rawOpts.referenceHint === 'string') safeOpts.referenceHint = rawOpts.referenceHint;
        if (Array.isArray(rawOpts.validCommands) && rawOpts.validCommands.every((v) => typeof v === 'string')) {
          safeOpts.validCommands = rawOpts.validCommands;
        }
        if (rawOpts.reads && typeof rawOpts.reads === 'object' && !Array.isArray(rawOpts.reads)) {
          safeOpts.reads = rawOpts.reads;
        }
        const report = lintAgentScriptPreflight(body.source, safeOpts);
        respondEnvelope(
          ctx,
          okEnvelope('krusch_grounded_script_preflight', report.summary, report),
          200
        );
      },

      'POST /api/perf/budget-gate': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' && !Array.isArray(ctx.body) ? ctx.body : {};
        if (!body.budgets || typeof body.budgets !== 'object' || Array.isArray(body.budgets) || !body.budgets.metrics || typeof body.budgets.metrics !== 'object') {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'budgets.metrics object is required', { field: 'budgets' }, 'krusch_grounded_perf_budget_gate'),
            400
          );
          return;
        }
        try {
          const report = evaluatePerfBudgetGate(body);
          respondEnvelope(
            ctx,
            okEnvelope(
              'krusch_grounded_perf_budget_gate',
              report.ok ? `Perf budget gate PASSED (${report.mode})` : `Perf budget gate FAILED (${report.failures.length} failure(s))`,
              report
            ),
            200
          );
        } catch (err) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', err?.message || 'Invalid perf budget gate input', null, 'krusch_grounded_perf_budget_gate'),
            400
          );
        }
      },

      'POST /api/epistemic/premise-gate': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' && !Array.isArray(ctx.body) ? ctx.body : {};
        if (typeof body.question !== 'string' || !body.question.trim()) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'question must be a non-empty string', { field: 'question' }, 'krusch_grounded_premise_gate'),
            400
          );
          return;
        }
        if (Array.isArray(body.documents) && body.documents.length > 2000) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'documents array must contain at most 2000 entries', { field: 'documents' }, 'krusch_grounded_premise_gate'),
            400
          );
          return;
        }
        const dfIndex = Array.isArray(body.documents)
          ? buildDocumentFrequencyIndex(body.documents)
          : (body.dfIndex && typeof body.dfIndex === 'object' && !Array.isArray(body.dfIndex) ? body.dfIndex : { docCount: 0, byToken: {} });
        const premiseGate = evaluatePremiseGate(body.question, dfIndex, {
          intent: typeof body.intent === 'string' ? body.intent : ''
        });
        let postproc = null;
        if (typeof body.answer === 'string') {
          try {
            postproc = applyEpistemicPostproc(
              {
                question: body.question,
                answer: body.answer,
                premiseGate,
                allowRefusal: body.allowRefusal !== false
              },
              {
                rules: body.rules,
                canonicalRefusal: typeof body.canonicalRefusal === 'string' ? body.canonicalRefusal : undefined
              }
            );
          } catch (err) {
            respondEnvelope(
              ctx,
              errorEnvelope('VALIDATION_ERROR', err?.message || 'Invalid postproc rules', { field: 'rules' }, 'krusch_grounded_premise_gate'),
              400
            );
            return;
          }
        }
        respondEnvelope(
          ctx,
          okEnvelope(
            'krusch_grounded_premise_gate',
            premiseGate.premiseRisk
              ? `Premise gate flagged ${premiseGate.absentSubjects.length} unseen subject(s)`
              : 'Premise gate passed',
            { premiseGate, postproc }
          ),
          200
        );
      },

      'POST /api/evidence/displace': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' && !Array.isArray(ctx.body) ? ctx.body : {};
        if (!Array.isArray(body.existingRows) || !Array.isArray(body.incomingRows)) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'existingRows and incomingRows arrays are required', { field: 'existingRows' }, 'krusch_grounded_evidence_displace'),
            400
          );
          return;
        }
        if (body.existingRows.length > 500) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'existingRows array must contain at most 500 entries', { field: 'existingRows' }, 'krusch_grounded_evidence_displace'),
            400
          );
          return;
        }
        if (body.incomingRows.length > 100) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'incomingRows array must contain at most 100 entries', { field: 'incomingRows' }, 'krusch_grounded_evidence_displace'),
            400
          );
          return;
        }
        const result = displaceEvidenceTokenNeutral(
          body.existingRows,
          body.incomingRows,
          {
            tokenCap: typeof body.tokenCap === 'number' ? body.tokenCap : 0,
            strictSwap: typeof body.strictSwap === 'boolean' ? body.strictSwap : undefined,
            enforceHardCap: typeof body.enforceHardCap === 'boolean' ? body.enforceHardCap : true,
            maxIncoming: typeof body.maxIncoming === 'number' ? body.maxIncoming : 8,
            rowOverheadTokens: typeof body.rowOverheadTokens === 'number' ? body.rowOverheadTokens : 8,
            chronologicalOrder: body.chronologicalOrder === true
          }
        );
        respondEnvelope(
          ctx,
          okEnvelope(
            'krusch_grounded_evidence_displace',
            `Displaced ${result.droppedIds.length} row(s) to admit ${result.addedIds.length} row(s) (${result.totalTokens} tokens)`,
            result
          ),
          200
        );
      },

      'POST /api/tool/validate-output': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' && !Array.isArray(ctx.body) ? ctx.body : {};
        if (!body.contract || typeof body.contract !== 'object' || Array.isArray(body.contract)) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'contract must be a plain JSON object', { field: 'contract' }, 'krusch_grounded_validate_tool_output'),
            400
          );
          return;
        }
        const payload = Object.prototype.hasOwnProperty.call(body, 'payload')
          ? body.payload
          : body.toolOutput ?? body.tool_output ?? null;
        const report = validateToolOutputContract(payload, body.contract);
        respondEnvelope(
          ctx,
          okEnvelope(
            'krusch_grounded_validate_tool_output',
            report.valid
              ? 'Tool output contract passed'
              : `Tool output contract rejected (${report.status}, ${report.defects.length} defect(s))`,
            report
          ),
          200
        );
      },

      'POST /api/tool/validate-write-commit': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' && !Array.isArray(ctx.body) ? ctx.body : {};
        const rawToolName = body.toolName !== undefined ? body.toolName : body.tool_name;
        const toolName = typeof rawToolName === 'string' ? rawToolName.trim() : '';
        if (!toolName) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'toolName must be a non-empty string', { field: 'toolName' }, 'krusch_grounded_validate_write_commit'),
            400
          );
          return;
        }
        if (!Array.isArray(body.rules) || body.rules.length === 0) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'rules must be a non-empty array', { field: 'rules' }, 'krusch_grounded_validate_write_commit'),
            400
          );
          return;
        }
        if (body.rules.length > 64) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'rules array must contain at most 64 rules', { field: 'rules' }, 'krusch_grounded_validate_write_commit'),
            400
          );
          return;
        }
        // HTTP callers evaluate strictly against `stateSnapshot` (never expose internal `harness.db` tables to untrusted rule SQL)
        const report = evaluateWriteCommitGate({
          toolName,
          args: body.args ?? {},
          rules: body.rules,
          stateSnapshot:
            body.stateSnapshot && typeof body.stateSnapshot === 'object' && !Array.isArray(body.stateSnapshot)
              ? body.stateSnapshot
              : body.state_snapshot && typeof body.state_snapshot === 'object' && !Array.isArray(body.state_snapshot)
                ? body.state_snapshot
                : null
        });
        respondEnvelope(
          ctx,
          okEnvelope(
            'krusch_grounded_validate_write_commit',
            report.allowed
              ? `Pre-commit write gate passed for "${toolName}"`
              : `Pre-commit write gate blocked "${toolName}" (${report.defects.length} violation(s))`,
            report
          ),
          200
        );
      },

      'POST /api/preset/resolve': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' && !Array.isArray(ctx.body) ? ctx.body : {};
        const preset = resolveExecutionPreset(body);
        respondEnvelope(
          ctx,
          okEnvelope(
            'krusch_grounded_resolve_preset',
            `Resolved ${preset.preset} execution preset (${preset.tier})`,
            preset
          ),
          200
        );
      },

      'POST /api/components/compose': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' && !Array.isArray(ctx.body) ? ctx.body : {};
        if (
          body.requestedComponents !== undefined
          && (!Array.isArray(body.requestedComponents) || body.requestedComponents.length > 64)
        ) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'requestedComponents must be an array of at most 64 IDs', { field: 'requestedComponents' }, 'krusch_grounded_compose_components'),
            400
          );
          return;
        }
        try {
          const composed = componentRegistry.composeConfig({
            model: typeof body.model === 'string' ? body.model : '',
            scaleTier: typeof body.scaleTier === 'string' ? body.scaleTier : (typeof body.scale_tier === 'string' ? body.scale_tier : ''),
            taskTrait: typeof body.taskTrait === 'string' ? body.taskTrait : (typeof body.task_trait === 'string' ? body.task_trait : 'coding_default'),
            requestedComponents: body.requestedComponents ?? null,
            preferFreehandOnFrontier:
              typeof body.preferFreehandOnFrontier === 'boolean' ? body.preferFreehandOnFrontier : undefined,
            reuseVerified: body.reuseVerified !== false
          });
          respondEnvelope(
            ctx,
            okEnvelope(
              'krusch_grounded_compose_components',
              `Composed ${composed.selectedComponents.length} compatible component(s) for ${composed.scaleTier}`,
              composed
            ),
            200
          );
        } catch (err) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', err?.message || 'Invalid component composition input', null, 'krusch_grounded_compose_components'),
            400
          );
        }
      },

      'POST /api/components/evaluate-trial': (ctx) => {
        const body = ctx.body && typeof ctx.body === 'object' && !Array.isArray(ctx.body) ? ctx.body : {};
        const rawConfigId = body.configId !== undefined ? body.configId : body.config_id;
        const rawScaleTier = body.scaleTier !== undefined ? body.scaleTier : body.scale_tier;
        const configId = typeof rawConfigId === 'string' ? rawConfigId.trim() : '';
        const scaleTier = typeof rawScaleTier === 'string' ? rawScaleTier.trim() : '';
        if (!configId || !Object.hasOwn(SCALE_TIERS, scaleTier)) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'Valid configId and scaleTier are required', { field: 'configId' }, 'krusch_grounded_evaluate_component_trial'),
            400
          );
          return;
        }
        if (
          !Array.isArray(body.selectedComponents)
          || body.selectedComponents.length === 0
          || body.selectedComponents.length > 4096
          || !body.selectedComponents.every((item) => typeof item === 'string' && item.trim().length > 0)
        ) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', 'selectedComponents must be a non-empty array of component IDs (<= 4096)', { field: 'selectedComponents' }, 'krusch_grounded_evaluate_component_trial'),
            400
          );
          return;
        }
        try {
          const outcome = componentRegistry.recordTrialEvaluation({
            configId,
            scaleTier,
            taskTrait: typeof body.taskTrait === 'string' ? body.taskTrait : (typeof body.task_trait === 'string' ? body.task_trait : 'coding_default'),
            selectedComponents: body.selectedComponents,
            mergedSpec: Object.prototype.hasOwnProperty.call(body, 'mergedSpec') ? body.mergedSpec : undefined,
            passedVerifyStop: body.passedVerifyStop === true,
            spinLoopsBlocked: body.spinLoopsBlocked ?? 0,
            duplicateWritesBlocked: body.duplicateWritesBlocked ?? 0,
            writeCommitBlocks: body.writeCommitBlocks ?? 0,
            promptTokens: body.promptTokens ?? 0,
            wallMs: body.wallMs ?? 0,
            minTrialsToVerify: body.minTrialsToVerify ?? 1
          });
          respondEnvelope(
            ctx,
            okEnvelope(
              'krusch_grounded_evaluate_component_trial',
              outcome.verified ? `Verified component config ${configId}` : `Recorded trial ${outcome.trialsRun} for ${configId}`,
              outcome
            ),
            200
          );
        } catch (err) {
          respondEnvelope(
            ctx,
            errorEnvelope('VALIDATION_ERROR', err?.message || 'Invalid trial evaluation payload', null, 'krusch_grounded_evaluate_component_trial'),
            400
          );
        }
      }
    }
  });

  return {
    server,
    harness,
    close: () => harness.close()
  };
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === path.resolve(process.argv[1]);
if (isMain) {
  const logger = setupLogging(config.serviceName, { logDir: config.logDir });
  const { server, close } = buildServer({ logger });
  server.listen(config.port, config.host, () => {
    logger.info(`${config.serviceName} listening on ${config.host}:${config.port}`);
  });
  attachGracefulShutdown(server, [close], { logger });
}
