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
import { setupLogging } from '@krusch/toolkit/log';
import { config } from './config.js';
import {
  SCALE_TIERS,
  buildScaleAwareDirective,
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
  extraFloorRules = []
} = {}) {
  const activeLogger = logger || setupLogging(serviceName, { logDir: config.logDir, console: false });
  const harness = createGroundedHarness({ dbPath, protectedPaths, extraFloorRules });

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

      'POST /api/session/intercept': (ctx) => {
        const res = harness.engine.interceptToolCall(ctx.body || {});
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
