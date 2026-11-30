import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { config } from '../src/config.js';
import { buildServer } from '../src/server.js';
import { startGroundedMcpServer } from '../src/mcp.js';
import {
  execCommandWithPartialStdout,
  lintAgentScriptPreflight,
  evaluatePerfBudgetGate
} from '../src/index.js';
import { cli } from '../bin/krusch-grounded-harness.js';

test('krusch-grounded-harness HTTP API (/health, /doctor, scale-profile, session lifecycle)', async (t) => {
  const { server, close } = buildServer({ dbPath: ':memory:' });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    close();
  });

  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  const healthRes = await fetch(`${baseUrl}/health`);
  assert.equal(healthRes.status, 200);
  const healthBody = await healthRes.json();
  assert.equal(healthBody.ok, true);
  assert.equal(healthBody.data.db, 'ok');

  const scaleRes = await fetch(`${baseUrl}/api/scale-profile`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ model: 'qwen2.5-coder:7b' })
  });
  assert.equal(scaleRes.status, 200);
  const scaleBody = await scaleRes.json();
  assert.equal(scaleBody.ok, true);
  assert.equal(scaleBody.data.profile.tier, 'SMALL_MODEL');
  assert.equal(scaleBody.data.profile.injectPlanBindStep, true);

  const startRes = await fetch(`${baseUrl}/api/session/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      session_id: 'smoke_sess_1',
      goal: 'Query customer retention metrics',
      model: 'gemini-4-argon'
    })
  });
  assert.equal(startRes.status, 201);
  const startBody = await startRes.json();
  assert.equal(startBody.ok, true);
  assert.equal(startBody.data.scaleProfile.tier, 'FRONTIER_REASONING');

  const stopRes = await fetch(`${baseUrl}/api/session/verify-stop`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      session_id: 'smoke_sess_1',
      assistant_text: 'Net retention is 114.2%.'
    })
  });
  assert.equal(stopRes.status, 200);
  const stopBody = await stopRes.json();
  assert.equal(stopBody.ok, true);
  assert.equal(stopBody.data.allowStop, true);
  assert.equal(stopBody.data.shouldNudge, false);

  const summaryRes = await fetch(`${baseUrl}/api/session/summary?session_id=smoke_sess_1`);
  assert.equal(summaryRes.status, 200);
  const summaryBody = await summaryRes.json();
  assert.equal(summaryBody.ok, true);
  assert.equal(summaryBody.data.session.status, 'COMPLETED');
});

test('SEC-01: HTTP server defaults host to 127.0.0.1 and blocks workspaceDir escapes & symlinks with 403 PATH_OUTSIDE_WORKSPACE', async (t) => {
  assert.equal(config.host, '127.0.0.1');
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gh-sec01-root-'));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gh-sec01-out-'));
  const insideSubdir = path.join(rootDir, 'sub');
  fs.mkdirSync(insideSubdir);
  fs.writeFileSync(path.join(insideSubdir, 'notes.md'), '# Inside\n');
  fs.writeFileSync(path.join(outsideDir, 'secret.txt'), 'top-secret');
  const symlinkSubdir = path.join(rootDir, 'escape-link');
  fs.symlinkSync(outsideDir, symlinkSubdir);

  const { server, close } = buildServer({ dbPath: ':memory:', workspaceRoot: rootDir });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    close();
    fs.rmSync(rootDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  });

  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  // 1. Traversal outside workspaceRoot -> 403
  const travRes = await fetch(`${baseUrl}/api/ground`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ goal: 'Probe outside', workspaceDir: outsideDir })
  });
  assert.equal(travRes.status, 403);
  const travBody = await travRes.json();
  assert.equal(travBody.ok, false);
  assert.equal(travBody.error.code, 'PATH_OUTSIDE_WORKSPACE');

  // 2. Symlink escape inside workspaceRoot -> 403 on verify-stop
  await fetch(`${baseUrl}/api/session/start`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      session_id: 'sec01_sess',
      goal: 'Verify stop containment',
      file_digests: { 'secret.txt': '0'.repeat(64) }
    })
  });
  const symRes = await fetch(`${baseUrl}/api/session/verify-stop`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      session_id: 'sec01_sess',
      workspace_dir: 'escape-link',
      assistant_text: 'Done.'
    })
  });
  assert.equal(symRes.status, 403);
  const symBody = await symRes.json();
  assert.equal(symBody.error.code, 'PATH_OUTSIDE_WORKSPACE');

  // 3. Valid contained subdirectory -> 200
  const okRes = await fetch(`${baseUrl}/api/ground`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ goal: 'Ground sub', workspaceDir: 'sub' })
  });
  assert.equal(okRes.status, 200);
  const okBody = await okRes.json();
  assert.equal(okBody.ok, true);
});

test('krusch-grounded-harness MCP server exposes 7 4-boolean-annotated tools and CLI doctor/bench succeed', async () => {
  const mcp = await startGroundedMcpServer({ dbPath: ':memory:', connect: false });
  try {
    const listed = await mcp.listTools();
    assert.equal(listed.tools.length, 7);
    for (const tool of listed.tools) {
      assert.equal(typeof tool.annotations.readOnlyHint, 'boolean');
      assert.equal(typeof tool.annotations.destructiveHint, 'boolean');
      assert.equal(typeof tool.annotations.idempotentHint, 'boolean');
      assert.equal(typeof tool.annotations.openWorldHint, 'boolean');
    }

    const callRes = await mcp.callTool({
      params: {
        name: 'krusch_resolve_scale_profile',
        arguments: { model: 'gemma4:31b' }
      }
    });
    const parsed = JSON.parse(callRes.content[0].text);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.data.profile.tier, 'MID_MODEL');

    // Full 7/7 MCP tool dispatch lifecycle coverage
    const groundRes = await mcp.callTool({
      params: {
        name: 'krusch_ground_workspace',
        arguments: { goal: 'Inspect schema', model: 'gemini-4-argon' }
      }
    });
    assert.equal(JSON.parse(groundRes.content[0].text).ok, true);

    const startMcp = await mcp.callTool({
      params: {
        name: 'krusch_grounded_session_start',
        arguments: { session_id: 'mcp_cov_1', goal: 'Verify 7 MCP tools', model: 'gemini-4-argon' }
      }
    });
    assert.equal(JSON.parse(startMcp.content[0].text).ok, true);

    const interceptMcp = await mcp.callTool({
      params: {
        name: 'krusch_grounded_intercept',
        arguments: { session_id: 'mcp_cov_1', step: 1, tool_name: 'read_file', args: { path: 'README.md' } }
      }
    });
    const interceptData = JSON.parse(interceptMcp.content[0].text);
    assert.equal(interceptData.ok, true);

    const outcomeMcp = await mcp.callTool({
      params: {
        name: 'krusch_grounded_outcome',
        arguments: { session_id: 'mcp_cov_1', event_id: interceptData.data.eventId, ok: true, result_preview: '# README' }
      }
    });
    assert.equal(JSON.parse(outcomeMcp.content[0].text).ok, true);

    const stopMcp = await mcp.callTool({
      params: {
        name: 'krusch_grounded_verify_stop',
        arguments: { session_id: 'mcp_cov_1', assistant_text: 'Verified cleanly.' }
      }
    });
    assert.equal(JSON.parse(stopMcp.content[0].text).ok, true);

    const summaryMcp = await mcp.callTool({
      params: {
        name: 'krusch_grounded_summary',
        arguments: { session_id: 'mcp_cov_1' }
      }
    });
    assert.equal(JSON.parse(summaryMcp.content[0].text).ok, true);
  } finally {
    mcp.close();
  }

  const lines = [];
  const docRun = await cli.run(['doctor', '--json'], { stdout: (l) => lines.push(l), stderr: () => {} });
  assert.equal(docRun.exitCode, 0);
  assert.equal(docRun.result.ok, true);
  assert.equal(docRun.result.data.ok, true);

  const benchRun = await cli.run(['bench', '--json'], { stdout: () => {}, stderr: () => {} });
  assert.equal(benchRun.exitCode, 0);
  assert.equal(benchRun.result.ok, true);
  assert.equal(benchRun.result.data.profiles.length, 3);
});

test('QM + NVIDIA toolkit integration: composite readiness, route-turn, summary/redact, and load-probed secret-masked exec', async (t) => {
  const { server, close } = buildServer({ dbPath: ':memory:' });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    close();
  });

  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  // Composite readiness preserves db='ok' and exposes structured checks
  const healthRes = await fetch(`${baseUrl}/health`);
  assert.equal(healthRes.status, 200);
  const healthBody = await healthRes.json();
  assert.equal(healthBody.data.db, 'ok');
  assert.equal(healthBody.data.ready, true);
  assert.equal(healthBody.data.checks.sqlite, true);
  assert.equal(healthBody.data.checks.workspace, true);

  // Ring-0 mid-turn steering route
  const routeRes = await fetch(`${baseUrl}/api/session/route-turn`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      incoming: { origin: 'human', text: '@harness, stop!', selfHandle: 'harness' },
      liveTurn: { kind: 'run', origin: 'human', actorId: 'u1', bot: false }
    })
  });
  assert.equal(routeRes.status, 200);
  const routeBody = await routeRes.json();
  assert.equal(routeBody.ok, true);
  assert.equal(routeBody.data.action, 'abort_tree');
  assert.equal(routeBody.data.keepChildrenRunning, false);

  // Honest masked approval-summary truncation route
  const sampleSecret = 'tok_sample_deploy_secret_887766';
  const redactRes = await fetch(`${baseUrl}/api/summary/redact`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      text: `deploy --token ${sampleSecret} ` + 'a'.repeat(120),
      secretEnv: { DEPLOY_SECRET: sampleSecret },
      maxChars: 80
    })
  });
  assert.equal(redactRes.status, 200);
  const redactBody = await redactRes.json();
  assert.equal(redactBody.ok, true);
  assert.equal(redactBody.data.masked, true);
  assert.equal(redactBody.data.truncated, true);
  assert.ok(!redactBody.data.text.includes(sampleSecret));
  assert.ok(redactBody.data.text.includes('<redacted:DEPLOY_SECRET>'));
  assert.match(redactBody.data.text, /\[TRUNCATED: \d+ chars omitted\]$/);

  // Invalid maxChars returns 400 VALIDATION_ERROR
  const badRedact = await fetch(`${baseUrl}/api/summary/redact`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text: 'hi', maxChars: 0 })
  });
  assert.equal(badRedact.status, 400);

  // Live execCommandWithPartialStdout with probeLoad + multi-encoding secret masking
  const execRes = await execCommandWithPartialStdout(
    `printf 'ok-line token=${sampleSecret} b64=%s\\n' "$(printf '%s' '${sampleSecret}' | base64 | tr -d '=')"`,
    [],
    { shell: true, probeLoad: true, secretEnv: { DEPLOY_SECRET: sampleSecret } }
  );
  assert.equal(execRes.ok, true);
  assert.equal(execRes.exitCode, 0);
  assert.ok(!execRes.stdout.includes(sampleSecret));
  assert.ok(execRes.stdout.includes('<redacted:DEPLOY_SECRET>'));
  assert.ok(execRes.loadSample && execRes.loadSample.memTotalMb > 0);
  assert.ok(typeof execRes.commandMs === 'number' && execRes.commandMs >= 0);
});

test('MutinyBIM toolkit integration: POST /api/script/preflight & POST /api/perf/budget-gate + barrel re-exports', async (t) => {
  assert.equal(typeof lintAgentScriptPreflight, 'function');
  assert.equal(typeof evaluatePerfBudgetGate, 'function');

  const { server, close } = buildServer({ dbPath: ':memory:' });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    close();
  });

  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  // 1. Clean agent script passes pre-flight lint
  const okLintRes = await fetch(`${baseUrl}/api/script/preflight`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      source: 'import { kit } from "@app/kit";\nexport default { kind: "read", run() { return kit.listWalls(); } };\n',
      options: {
        allowedImports: ['@app/kit'],
        allowedKinds: ['read', 'write'],
        kitModule: '@app/kit',
        kitNamespaces: { kit: ['listWalls', 'createWall'] }
      }
    })
  });
  assert.equal(okLintRes.status, 200);
  const okLintBody = await okLintRes.json();
  assert.equal(okLintBody.ok, true);
  assert.equal(okLintBody.data.ok, true);
  assert.equal(okLintBody.data.errors.length, 0);

  // 2. Typo in kit call + forbidden eval caught with closest-name suggestion
  const badLintRes = await fetch(`${baseUrl}/api/script/preflight`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      source: 'import { kit } from "@app/kit";\nexport default { kind: "read", run() { eval("1"); return kit.listWall(); } };\n',
      options: {
        allowedImports: ['@app/kit'],
        allowedKinds: ['read', 'write'],
        kitModule: '@app/kit',
        kitNamespaces: { kit: ['listWalls', 'createWall'] }
      }
    })
  });
  assert.equal(badLintRes.status, 200);
  const badLintBody = await badLintRes.json();
  assert.equal(badLintBody.ok, true);
  assert.equal(badLintBody.data.ok, false);
  assert.ok(badLintBody.data.errors.some((e) => e.rule === 'source'));
  const kitWarn = badLintBody.data.warnings.find((w) => w.rule === 'kit');
  assert.ok(kitWarn);
  assert.ok(kitWarn.suggestions.includes('kit.listWalls'));

  // 3. Missing source fails with 400 VALIDATION_ERROR
  const invalidLintRes = await fetch(`${baseUrl}/api/script/preflight`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: 42 })
  });
  assert.equal(invalidLintRes.status, 400);

  // 4. Perf budget gate passes healthy run and flags exceeded budget
  const budgets = {
    regression: { defaults: { ms: { rel: { p50: 0.25, p95: 0.5 }, absFloor: 5 } } },
    metrics: { 'ground.turn0': { unit: 'ms', p50: 50, p95: 100 } }
  };
  const passGateRes = await fetch(`${baseUrl}/api/perf/budget-gate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      budgets,
      mode: 'absolute',
      host: { cpu: 'Xeon', cores: 16, memoryGB: 64, freeMemoryGB: 32, loadAvg1m: 1.0, hardwareClass: 'xeon-16c-64g', noisy: false },
      runs: { 'ground.turn0': [{ p50: 18, p95: 32, n: 5 }] }
    })
  });
  assert.equal(passGateRes.status, 200);
  const passGateBody = await passGateRes.json();
  assert.equal(passGateBody.ok, true);
  assert.equal(passGateBody.data.ok, true);
  assert.equal(passGateBody.data.metrics['ground.turn0'].verdict, 'PASS');

  const failGateRes = await fetch(`${baseUrl}/api/perf/budget-gate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      budgets,
      mode: 'absolute',
      host: { cpu: 'Xeon', cores: 16, memoryGB: 64, freeMemoryGB: 32, loadAvg1m: 1.0, hardwareClass: 'xeon-16c-64g', noisy: false },
      runs: { 'ground.turn0': [{ p50: 95, p95: 140, n: 5 }] }
    })
  });
  assert.equal(failGateRes.status, 200);
  const failGateBody = await failGateRes.json();
  assert.equal(failGateBody.ok, true);
  assert.equal(failGateBody.data.ok, false);
  assert.equal(failGateBody.data.metrics['ground.turn0'].blocking, true);

  // 5. Missing budgets fails with 400 VALIDATION_ERROR
  const badGateRes = await fetch(`${baseUrl}/api/perf/budget-gate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({})
  });
  assert.equal(badGateRes.status, 400);
});
