import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { openSqliteDb } from '@krusch/toolkit/sqlite';
import { estimateTokenCount } from '@krusch/toolkit/raw-rag';
import {
  SCALE_TIERS,
  createComponentEcosystemRegistry,
  buildGeminiInteractionsTools,
  validateGeminiStatelessToolHistory,
  introspectWorkspaceSchemas,
  compileTurnZeroGrounding,
  evaluateSourceFingerprintDrift,
  createGroundedHarness
} from '../src/index.js';
import { buildServer } from '../src/server.js';
import { cli } from '../bin/krusch-grounded-harness.js';

const BIN_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../bin/krusch-grounded-harness.js');

function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krusch-gh-l3-'));
  return Promise.resolve()
    .then(() => fn(dir))
    .finally(() => fs.rmSync(dir, { recursive: true, force: true }));
}

describe('Dual Audit Round 1 — Lens 3 P0/P1 regressions', () => {
  test('P0-1: component configuration IDs use canonical JSON tuple and never collide on "+"', () => {
    const db = openSqliteDb(':memory:');
    try {
      const reg = createComponentEcosystemRegistry({ db, seedDefaults: false });
      reg.registerComponent({ componentId: 'a', slot: 's1', label: 'A', config: { kA: 1 } });
      reg.registerComponent({ componentId: 'b', slot: 's2', label: 'B', config: { kB: 2 } });
      reg.registerComponent({ componentId: 'a+b', slot: 's3', label: 'AB', config: { kAB: 3 } });

      const c1 = reg.composeConfig({
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'coding_default',
        requestedComponents: ['a', 'b'],
        reuseVerified: false
      });
      const c2 = reg.composeConfig({
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'coding_default',
        requestedComponents: ['a+b'],
        reuseVerified: false
      });

      assert.notEqual(c1.configId, c2.configId);
      assert.deepEqual(JSON.parse(c1.configId), ['mid_model', 'coding_default', ['a', 'b']]);
      assert.deepEqual(JSON.parse(c2.configId), ['mid_model', 'coding_default', ['a+b']]);

      const t1a = reg.recordTrialEvaluation({
        configId: c1.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        selectedComponents: c1.selectedComponents,
        mergedSpec: c1.mergedSpec,
        passedVerifyStop: true,
        minTrialsToVerify: 3
      });
      const t2a = reg.recordTrialEvaluation({
        configId: c2.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        selectedComponents: c2.selectedComponents,
        mergedSpec: c2.mergedSpec,
        passedVerifyStop: true,
        minTrialsToVerify: 3
      });
      const t1b = reg.recordTrialEvaluation({
        configId: c1.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        selectedComponents: c1.selectedComponents,
        mergedSpec: c1.mergedSpec,
        passedVerifyStop: true,
        minTrialsToVerify: 3
      });

      assert.equal(t1a.trialsRun, 1);
      assert.equal(t2a.trialsRun, 1);
      assert.equal(t1b.trialsRun, 2);
    } finally {
      db.close();
    }
  });

  test('P0-2: deferred MCP schemas are strictly scoped by type, server identity, and tool name', () => {
    const crossServer = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 's1', signature: 'sig_call_1' },
        {
          type: 'tool_search_result',
          call_id: 's1',
          signature: 'sig_res_1',
          result: [{ type: 'mcp_server_tool', server_name: 'billing', name: 'lookup' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'billing', name: 'lookup' },
        { type: 'mcp_server_tool_call', server_name: 'travel', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['billing', 'travel'] }
    );
    assert.equal(crossServer.valid, false);
    assert.equal(crossServer.defects.length, 1);
    assert.equal(crossServer.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
    assert.equal(crossServer.defects[0].toolName, 'travel:lookup');

    const localFnVsMcp = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 's2', signature: 'sig_call_2' },
        {
          type: 'tool_search_result',
          call_id: 's2',
          signature: 'sig_res_2',
          result: [{ type: 'function', name: 'lookup' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel'] }
    );
    assert.equal(localFnVsMcp.valid, false);
    assert.equal(localFnVsMcp.defects[0].toolName, 'travel:lookup');

    const fnNamedLikeQualified = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 's3', signature: 'sig_call_3' },
        {
          type: 'tool_search_result',
          call_id: 's3',
          signature: 'sig_res_3',
          result: [{ type: 'function', name: 'travel:lookup' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel'] }
    );
    assert.equal(fnNamedLikeQualified.valid, false);

    const exactMatch = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 's4', signature: 'sig_call_4' },
        {
          type: 'tool_search_result',
          call_id: 's4',
          signature: 'sig_res_4',
          result: [{ type: 'mcp_server_tool', server_name: 'travel', name: 'lookup' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel'] }
    );
    assert.equal(exactMatch.valid, true);
  });

  test('P1-3 & P1-4: quoted empty CSV records kept and numeric columns preserve literal NA', async () => {
    await withTempDir((dir) => {
      fs.writeFileSync(path.join(dir, 'quoted_empty.csv'), 'x\r\n""\r\nNA\r\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'num_na.csv'), 'region\n1\nNA\n', 'utf8');
      fs.writeFileSync(path.join(dir, 'quoted_eof.csv'), 'x\r\n""', 'utf8');
      fs.writeFileSync(path.join(dir, 'blank_line.csv'), 'x\r\n\r\nNA\r\n', 'utf8');

      const schema = introspectWorkspaceSchemas(dir);

      const quotedEmpty = schema.files.find((f) => f.relPath === 'quoted_empty.csv');
      assert.equal(quotedEmpty.rowCount, 2);
      assert.equal(quotedEmpty.columns[0].nullable, true);
      assert.equal(quotedEmpty.columns[0].hasLiteralNaString, true);

      const quotedEof = schema.files.find((f) => f.relPath === 'quoted_eof.csv');
      assert.equal(quotedEof.rowCount, 1);
      assert.equal(quotedEof.columns[0].nullable, true);

      const blankLine = schema.files.find((f) => f.relPath === 'blank_line.csv');
      assert.equal(blankLine.rowCount, 1);

      const numNa = schema.files.find((f) => f.relPath === 'num_na.csv');
      const col = numNa.columns[0];
      assert.equal(col.inferredType, 'string');
      assert.equal(col.nullable, false);
      assert.equal(col.hasLiteralNaString, true);
      assert.ok(col.sampleValues.includes('1'));
      assert.ok(col.sampleValues.includes('NA'));
    });
  });

  test('P1-5: hazard detection scans beyond presentation caps (CSV col 31, JSON 501, JSONL 201, JSON obj key 31)', async () => {
    await withTempDir((dir) => {
      // 31-column CSV with NA exclusively in col 31
      const headers = Array.from({ length: 31 }, (_, i) => `c${i + 1}`).join(',');
      const row = Array.from({ length: 31 }, (_, i) => (i === 30 ? 'NA' : '1')).join(',');
      fs.writeFileSync(path.join(dir, 'wide.csv'), `${headers}\n${row}\n`, 'utf8');

      // 501-record JSON array with null and [] exclusively in record 501
      const arr = Array.from({ length: 500 }, (_, i) => ({ id: i, tag: 'ok' }));
      arr.push({ id: 500, tag: null, filters: [] });
      fs.writeFileSync(path.join(dir, 'many.json'), JSON.stringify(arr), 'utf8');

      // 201-line JSONL with null and [] exclusively in line 201
      const lines = Array.from({ length: 200 }, (_, i) => JSON.stringify({ id: i, note: 'ok' }));
      lines.push(JSON.stringify({ id: 200, note: null, scopes: [] }));
      fs.writeFileSync(path.join(dir, 'many.jsonl'), lines.join('\n') + '\n', 'utf8');

      // 32-key JSON object with null and [] beyond key 30
      const obj = {};
      for (let i = 1; i <= 30; i += 1) obj[`k${i}`] = i;
      obj.late_null = null;
      obj.late_empty = [];
      fs.writeFileSync(path.join(dir, 'wide_obj.json'), JSON.stringify(obj), 'utf8');

      const schema = introspectWorkspaceSchemas(dir);

      const wideCsv = schema.files.find((f) => f.relPath === 'wide.csv');
      assert.equal(wideCsv.columns.length, 30);
      assert.equal(wideCsv.hasLiteralNaHazard, true);
      assert.deepEqual(wideCsv.naHazardColumns, ['c31']);
      assert.equal(wideCsv.hazardScanIncomplete, false);

      const manyJson = schema.files.find((f) => f.relPath === 'many.json');
      assert.ok(manyJson.nullFields.includes('tag'));
      assert.ok(manyJson.emptyArrayFields.includes('filters'));
      assert.equal(manyJson.hazardScanIncomplete, false);

      const manyJsonl = schema.files.find((f) => f.relPath === 'many.jsonl');
      assert.ok(manyJsonl.nullFields.includes('note'));
      assert.ok(manyJsonl.emptyArrayFields.includes('scopes'));
      assert.equal(manyJsonl.hazardScanIncomplete, false);

      const wideObj = schema.files.find((f) => f.relPath === 'wide_obj.json');
      assert.equal(wideObj.topLevelKeys.length, 30);
      assert.ok(wideObj.nullFields.includes('late_null'));
      assert.ok(wideObj.emptyArrayFields.includes('late_empty'));
      assert.equal(wideObj.hazardScanIncomplete, false);
    });
  });

  test('P1-6 & P1-7: SQLite keeps user table sqliteData and renders failed COUNT(*) as null / unknown rows', async () => {
    await withTempDir((dir) => {
      const dbPath = path.join(dir, 'test.sqlite');
      const sq = openSqliteDb(dbPath);
      sq.exec(`
        CREATE TABLE sqliteData (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
        INSERT INTO sqliteData (id, label) VALUES (1, 'alpha'), (2, 'beta');
        CREATE VIEW broken_view AS SELECT nonexistent_custom_fn(id) AS v FROM sqliteData;
      `);
      sq.close();

      const schema = introspectWorkspaceSchemas(dir);
      const sqliteFile = schema.files.find((f) => f.relPath === 'test.sqlite');
      assert.equal(sqliteFile.validSqlite, true);

      const userTbl = sqliteFile.tables.find((t) => t.name === 'sqliteData');
      assert.ok(userTbl, 'sqliteData must not be filtered out by LIKE wildcard');
      assert.equal(userTbl.rowCount, 2);

      const brokenView = sqliteFile.tables.find((t) => t.name === 'broken_view');
      assert.ok(brokenView);
      assert.equal(brokenView.rowCount, null);
      assert.ok(brokenView.rowCountError);

      assert.match(schema.schemaSummaryText, /sqliteData \(table, 2 rows:/);
      assert.match(schema.schemaSummaryText, /broken_view \(view, unknown rows:/);
    });
  });

  test('P1-8 (CB-09): large-file (>64 MiB) prefix SHA-256 is invariant to options.maxDocBytes', async () => {
    await withTempDir((dir) => {
      const bigPath = path.join(dir, 'big.bin');
      const fd = fs.openSync(bigPath, 'w');
      fs.writeSync(fd, Buffer.alloc(140000, 0x41));
      fs.ftruncateSync(fd, 65 * 1024 * 1024);
      fs.closeSync(fd);

      const s64 = introspectWorkspaceSchemas(dir, { maxDocBytes: 65536 });
      const s128 = introspectWorkspaceSchemas(dir, { maxDocBytes: 131072 });
      const s256 = introspectWorkspaceSchemas(dir, { maxDocBytes: 262144 });

      assert.equal(s64.fileDigests['big.bin'], s128.fileDigests['big.bin']);
      assert.equal(s256.fileDigests['big.bin'], s128.fileDigests['big.bin']);

      const noDrift = evaluateSourceFingerprintDrift({
        baselineDigests: { 'big.bin': s64.fileDigests['big.bin'] },
        workspaceDir: dir
      });
      assert.equal(noDrift.drifted, false);
    });
  });

  test('P1-9: oversized single-line task goal is truncated independently and flagged', async () => {
    const giantGoal = `Compute settlement adjustment ${Array.from({ length: 200 }, (_, i) => `item${i}`).join(' ')}`;
    const res = await compileTurnZeroGrounding({
      goal: giantGoal,
      maxGroundingTokens: 120
    });
    assert.equal(res.ok, true);
    assert.equal(res.data.goalTruncated, true);
    assert.ok(res.data.compiledContextBlock.includes('Compute settlement adjustment'));
    assert.match(res.summary, /goal truncated/);
    assert.ok(res.data.tokenStats.totalGroundingTokens <= 120);
  });

  test('P1-10: retrievedChunks and seenChunkIds strictly match chunks rendered in compiledContextBlock', async () => {
    const extraDocs = Array.from({ length: 12 }, (_, i) => ({
      id: `doc_${i}`,
      text: `Rule ${i}: settlement discount policy applies tier coefficient ${i}.`
    }));
    const res = await compileTurnZeroGrounding({
      goal: 'settlement discount policy tier',
      extraDocs,
      maxGroundingTokens: 703,
      maxDocEvidenceTokens: 703,
      topKChunks: 6
    });
    assert.equal(res.ok, true);
    assert.deepEqual(
      res.data.seenChunkIds,
      res.data.retrievedChunks.map((c) => c.chunkId)
    );
    for (const chunkId of res.data.seenChunkIds) {
      assert.ok(
        res.data.compiledContextBlock.includes(`[${chunkId}]`),
        `Chunk ${chunkId} must appear in compiledContextBlock`
      );
    }
    assert.ok(res.data.tokenStats.totalGroundingTokens <= 703);
  });

  test('P1-11: dynamic extraDocs do not alter static prefix allocation or prefixHash', async () => {
    const standingInvariants = Array.from(
      { length: 20 },
      (_, i) => `Invariant ${i}: always validate ledger balance equations and preserve literal strings before output.`
    );
    const rWithout = await compileTurnZeroGrounding({
      goal: 'Summarize status',
      standingInvariants,
      extraDocs: [],
      maxGroundingTokens: 300,
      maxDocEvidenceTokens: 0
    });
    const rWith = await compileTurnZeroGrounding({
      goal: 'Summarize status',
      standingInvariants,
      extraDocs: ['a'],
      maxGroundingTokens: 300,
      maxDocEvidenceTokens: 0
    });
    assert.equal(rWithout.ok, true);
    assert.equal(rWith.ok, true);
    assert.equal(rWithout.data.prefixHash, rWith.data.prefixHash);
    assert.equal(rWithout.data.compiledSystemPrompt, rWith.data.compiledSystemPrompt);
  });

  test('P1-12: explicit maxGroundingTokens ceilings are honored and invalid values fail validation', async () => {
    const smallBudget = await compileTurnZeroGrounding({
      goal: 'hi',
      maxGroundingTokens: 10
    });
    assert.equal(smallBudget.ok, true);
    assert.equal(smallBudget.data.tokenStats.maxGroundingTokens, 10);
    assert.ok(smallBudget.data.tokenStats.totalGroundingTokens <= 10);
    assert.ok(estimateTokenCount(smallBudget.data.compiledSystemPrompt) <= 10);

    for (const bad of [0, -5, 12.5, 'abc', '', false, {}]) {
      const errRes = await compileTurnZeroGrounding({
        goal: 'hi',
        maxGroundingTokens: bad
      });
      assert.equal(errRes.ok, false, `Expected validation failure for ${JSON.stringify(bad)}`);
      assert.equal(errRes.error.code, 'VALIDATION_ERROR');
    }

    const harness = createGroundedHarness({ dbPath: ':memory:' });
    try {
      const gsErr = await harness.groundAndStartSession({
        goal: 'hi',
        maxGroundingTokens: 0
      });
      assert.equal(gsErr.ok, false);
      assert.equal(gsErr.error.code, 'VALIDATION_ERROR');
    } finally {
      harness.close();
    }

    const stdoutLines = [];
    const stderrLines = [];
    const cliErr = await cli.run(['ground', '--json', '--max-tokens', '0'], {
      stdout: (l) => stdoutLines.push(l),
      stderr: (l) => stderrLines.push(l)
    });
    assert.notEqual(cliErr.exitCode, 0);
    assert.equal(cliErr.result?.ok, false);
    assert.equal(cliErr.result?.error?.code, 'VALIDATION_ERROR');
  });

  test('P1-13, P1-14, P1-15 & P1-16: scale-policy canonical reuse, spec guard, >64 dep tier check, preset preference', () => {
    const db = openSqliteDb(':memory:');
    try {
      const reg = createComponentEcosystemRegistry({ db });

      // P1-13: key-order-insensitive verified reuse
      const composed = reg.composeConfig({
        model: 'gemini-4-argon',
        taskTrait: 'coding_default',
        reuseVerified: false
      });
      const reversedSpec = {};
      for (const k of Object.keys(composed.mergedSpec).reverse()) {
        reversedSpec[k] = composed.mergedSpec[k];
      }
      const verified = reg.recordTrialEvaluation({
        configId: composed.configId,
        scaleTier: composed.scaleTier,
        taskTrait: 'coding_default',
        selectedComponents: composed.selectedComponents,
        mergedSpec: reversedSpec,
        passedVerifyStop: true,
        minTrialsToVerify: 1
      });
      assert.equal(verified.verified, true);

      const reused = reg.composeConfig({
        model: 'gemini-4-argon',
        taskTrait: 'coding_default',
        reuseVerified: true
      });
      assert.equal(reused.reusedVerifiedConfig, true);
      assert.equal(reused.verified, true);

      // P1-16: explicit preferFreehandOnFrontier: false does not reuse verified Freehand config
      const scaffoldedForced = reg.composeConfig({
        model: 'gemini-4-argon',
        taskTrait: 'coding_default',
        preferFreehandOnFrontier: false,
        reuseVerified: true
      });
      assert.equal(scaffoldedForced.reusedVerifiedConfig, false);
      assert.ok(scaffoldedForced.selectedComponents.includes('preset:scaffolded_2pc'));
      assert.ok(!scaffoldedForced.selectedComponents.includes('preset:freehand_minimal'));

      // P1-14: incompatible trial mergedSpec cannot promote or displace valid verified config
      const bogusTrial = reg.recordTrialEvaluation({
        configId: 'bogus_incompatible_spec',
        scaleTier: composed.scaleTier,
        taskTrait: 'coding_default',
        selectedComponents: composed.selectedComponents,
        mergedSpec: { contextMode: 'test' },
        passedVerifyStop: true,
        minTrialsToVerify: 1
      });
      assert.equal(bogusTrial.trialPassed, false);
      assert.equal(bogusTrial.verified, false);
      const stillVerified = reg.getVerifiedConfig({
        scaleTier: composed.scaleTier,
        taskTrait: 'coding_default'
      });
      assert.equal(stillVerified.configId, composed.configId);

      // P1-15: dependency expansion beyond 64 entries still enforces tier requirements
      const manyIds = [];
      for (let i = 0; i < 64; i += 1) {
        const id = `bulk:c${String(i).padStart(2, '0')}`;
        reg.registerComponent({ componentId: id, slot: `slot_${i}`, label: id, config: {} });
        manyIds.push(id);
      }
      reg.registerComponent({
        componentId: 'dep:small_only',
        slot: 'slot_dep',
        label: 'Small Only Dep',
        config: {}
      });
      reg.addRelationEdge({
        fromId: manyIds[63],
        toId: 'dep:small_only',
        relation: 'REQUIRES',
        rationale: 'last component needs small_only'
      });
      reg.addRelationEdge({
        fromId: 'dep:small_only',
        toId: `tier:${SCALE_TIERS.SMALL_MODEL}`,
        relation: 'REQUIRES',
        rationale: 'only allowed on SMALL_MODEL'
      });

      const expandedMid = reg.composeConfig({
        scaleTier: SCALE_TIERS.MID_MODEL,
        requestedComponents: manyIds,
        reuseVerified: false
      });
      assert.ok(!expandedMid.selectedComponents.includes('dep:small_only'));
      assert.ok(!expandedMid.selectedComponents.includes(manyIds[63]));
      assert.ok(
        expandedMid.rejectedComponents.some(
          (r) => r.componentId === 'dep:small_only' && r.reason === 'REQUIRED_TIER_MISMATCH'
        )
      );
    } finally {
      db.close();
    }
  });

  test('P1-17 & P1-18: client search default name validates replay and pinned tools do not crowd out deferred hits', () => {
    const tools = [
      ...Array.from({ length: 12 }, (_, i) => ({
        name: `pinned_billing_${i}`,
        description: `Billing invoice helper number ${i}.`,
        inputSchema: { type: 'object', properties: {} }
      })),
      {
        name: 'deferred_archive_helper',
        description: 'Archive billing invoice statements for compliance.',
        inputSchema: { type: 'object', properties: {} }
      }
    ];
    const pinnedNames = tools.slice(0, 12).map((t) => t.name);

    const built = buildGeminiInteractionsTools(tools, {
      mode: 'client',
      model: 'gemini-4-argon',
      pinnedToolNames: pinnedNames,
      deferThreshold: 5
    });

    const hit = built.resolveClientSearchResult({
      id: 'fc_search_1',
      arguments: { query: 'billing invoice', limit: 5 }
    });
    assert.equal(hit.name, 'search_tool_registry');
    assert.ok(hit.result.some((r) => r.name === 'deferred_archive_helper'));

    const replay = validateGeminiStatelessToolHistory(
      [
        { type: 'function_call', name: 'search_tool_registry', id: 'fc_search_1' },
        hit,
        { type: 'function_call', name: 'deferred_archive_helper', id: 'fc_def_1' }
      ],
      { deferredToolNames: built.deferredToolNames }
    );
    assert.equal(replay.valid, true);

    const customBuilt = buildGeminiInteractionsTools(tools, {
      mode: 'client',
      model: 'gemini-4-argon',
      pinnedToolNames: pinnedNames,
      deferThreshold: 5,
      clientSearchName: 'lookup_custom_tools'
    });
    const customHit = customBuilt.resolveClientSearchResult({
      id: 'fc_search_2',
      arguments: { query: 'billing invoice', limit: 5 }
    });
    const customReplay = validateGeminiStatelessToolHistory(
      [
        { type: 'function_call', name: 'lookup_custom_tools', id: 'fc_search_2' },
        customHit,
        { type: 'function_call', name: 'deferred_archive_helper', id: 'fc_def_2' }
      ],
      {
        deferredToolNames: customBuilt.deferredToolNames,
        clientSearchName: 'lookup_custom_tools'
      }
    );
    assert.equal(customReplay.valid, true);
  });

  test('P1-19: snake_case workspace_dir works on /api/ground, /api/ground-and-start, and direct compileTurnZeroGrounding', async () => {
    await withTempDir(async (rootDir) => {
      const subDir = path.join(rootDir, 'sub');
      fs.mkdirSync(subDir, { recursive: true });
      fs.writeFileSync(path.join(subDir, 'items.csv'), 'id,name\n1,widget\n', 'utf8');

      const direct = await compileTurnZeroGrounding({
        goal: 'inspect items',
        workspace_dir: subDir
      });
      assert.equal(direct.ok, true);
      assert.equal(direct.data.workspace.fileCount, 1);

      const { server, close } = buildServer({ dbPath: ':memory:', workspaceRoot: rootDir });
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      try {
        const { port } = server.address();
        const base = `http://127.0.0.1:${port}`;

        const gResp = await fetch(`${base}/api/ground`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ goal: 'inspect items', workspace_dir: 'sub' })
        });
        assert.equal(gResp.status, 200);
        const gJson = await gResp.json();
        assert.equal(gJson.data.workspace.fileCount, 1);

        const gsResp = await fetch(`${base}/api/ground-and-start`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ goal: 'inspect items', workspace_dir: 'sub' })
        });
        assert.equal(gsResp.status, 201);
        const gsJson = await gsResp.json();
        assert.equal(gsJson.data.grounding.workspace.fileCount, 1);
      } finally {
        await new Promise((resolve) => server.close(resolve));
        close();
      }
    });
  });

  test('P1-20: serve --json emits pure JSON stdout without plain-text listening banner', () => {
    const script = `
      import { cli } from ${JSON.stringify(BIN_PATH)};
      const lines = [];
      const res = await cli.run(['serve', '--json', '--port', '0', '--db-path', ':memory:'], {
        stdout: (line) => lines.push(line),
        stderr: () => {}
      });
      process.stdout.write(JSON.stringify({ exitCode: res.exitCode, lines }));
      process.exit(0);
    `;
    const proc = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8',
      timeout: 10000
    });
    assert.equal(proc.status, 0, proc.stderr);
    const payload = JSON.parse(proc.stdout.trim());
    assert.equal(payload.exitCode, 0);
    assert.equal(payload.lines.length, 1);
    const envelope = JSON.parse(payload.lines[0]);
    assert.equal(envelope.ok, true);
    assert.equal(envelope.tool, 'krusch_grounded_serve');
  });
});

describe('Dual Audit Round 2 — Lens 3 P0/P1 regressions', () => {
  test('R2-1 (P0): MCP tuple identity prevents colon collisions across server/tool boundaries', () => {
    const res = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 's1', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 's1',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', server_name: 'travel', name: 'east:lookup' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel', name: 'east:lookup' },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel', 'travel:east'] }
    );
    assert.equal(res.valid, false);
    assert.equal(res.defects.length, 1);
    assert.equal(res.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
    assert.equal(res.defects[0].toolName, 'travel:east:lookup');
  });

  test('R2-2 (P1): deferred local functions do not gate eager MCP tools', () => {
    const built = buildGeminiInteractionsTools(
      [{ name: 'lookup', description: 'Local lookup function', inputSchema: { type: 'object', properties: {} } }],
      {
        mode: 'server',
        model: 'gemini-4-argon',
        forceDefer: true,
        mcpServers: [{ name: 'travel', url: 'https://example.com/mcp', deferLoading: false }]
      }
    );
    assert.deepEqual(built.deferredMcpServerNames, []);
    assert.ok(built.deferredToolNames.includes('lookup'));

    const res = validateGeminiStatelessToolHistory(
      [{ type: 'mcp_server_tool_call', server_name: 'travel', name: 'lookup' }],
      {
        deferredToolNames: built.deferredToolNames,
        deferredMcpServerNames: built.deferredMcpServerNames
      }
    );
    assert.equal(res.valid, true);
    assert.equal(res.defects.length, 0);

    // Explicit qualified MCP name still gates the MCP tool.
    const explicitGate = validateGeminiStatelessToolHistory(
      [{ type: 'mcp_server_tool_call', server_name: 'travel', name: 'lookup' }],
      { deferredToolNames: ['travel:lookup'], deferredMcpServerNames: [] }
    );
    assert.equal(explicitGate.valid, false);
    assert.equal(explicitGate.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
  });

  test('R2-3 (P1): truncated >1 MiB JSON array scans all complete prefix objects past 25', async () => {
    await withTempDir((dir) => {
      const normalObjs = Array.from({ length: 25 }, (_, i) => ({ id: i, ok: true }));
      const hazardObj = { id: 25, bar: null, foo: [] };
      const prefix = `[${[...normalObjs, hazardObj].map((o) => JSON.stringify(o)).join(',')},`;
      const padCount = Math.ceil((1024 * 1024 + 4096) / 64);
      const padItem = JSON.stringify({ id: 99, text: 'x'.repeat(48) });
      const content = prefix + Array.from({ length: padCount }, () => padItem).join(',') + ']';
      fs.writeFileSync(path.join(dir, 'large_arr.json'), content, 'utf8');

      const schema = introspectWorkspaceSchemas(dir);
      const file = schema.files.find((f) => f.relPath === 'large_arr.json');
      assert.equal(file.rootType, 'array');
      assert.equal(file.hazardScanIncomplete, true);
      assert.ok(file.nullFields.includes('bar'));
      assert.ok(file.emptyArrayFields.includes('foo'));
      assert.ok(file.wildcardCandidateFields.includes('bar'));
      assert.ok(file.wildcardCandidateFields.includes('foo'));
    });
  });

  test('R2-4 (P1): truncated >1 MiB JSON object sets hazardScanIncomplete and extracts top-level hazards', async () => {
    await withTempDir((dir) => {
      const prefix = '{"nested":{"innerNull":null,"innerEmpty":[]},"bar":null,"foo":[],"pad":"';
      const content = prefix + 'A'.repeat(1024 * 1024 + 4096) + '"}';
      fs.writeFileSync(path.join(dir, 'large_obj.json'), content, 'utf8');

      const schema = introspectWorkspaceSchemas(dir);
      const file = schema.files.find((f) => f.relPath === 'large_obj.json');
      assert.equal(file.rootType, 'object');
      assert.equal(file.hazardScanIncomplete, true);
      assert.deepEqual(file.nullFields, ['bar']);
      assert.deepEqual(file.emptyArrayFields, ['foo']);
      assert.ok(!file.nullFields.includes('innerNull'));
      assert.ok(!file.emptyArrayFields.includes('innerEmpty'));
    });
  });

  test('R2-5 (P1): CB-09 >64 MiB prefix SHA-256 holds even when maxDocBytes/maxSampleBytes exceed file size', async () => {
    await withTempDir((dir) => {
      const bigPath = path.join(dir, 'huge.bin');
      const fd = fs.openSync(bigPath, 'w');
      fs.writeSync(fd, Buffer.alloc(140000, 0x42));
      fs.ftruncateSync(fd, 65 * 1024 * 1024);
      fs.closeSync(fd);

      const baseline = introspectWorkspaceSchemas(dir, { maxDocBytes: 65536, maxSampleBytes: 65536 });
      const oversized = introspectWorkspaceSchemas(dir, {
        maxDocBytes: 68157440,
        maxSampleBytes: 68157440
      });

      assert.equal(oversized.fileDigests['huge.bin'], baseline.fileDigests['huge.bin']);

      const noDrift = evaluateSourceFingerprintDrift({
        baselineDigests: { 'huge.bin': oversized.fileDigests['huge.bin'] },
        workspaceDir: dir
      });
      assert.equal(noDrift.drifted, false);
    });
  });

  test('R2-6 (P1): goal header does not force unnecessary truncation or false goalTruncated flag', async () => {
    const goal = 'Check invoice status for pending deliveries';
    const r55 = await compileTurnZeroGrounding({
      goal,
      maxGroundingTokens: 55
    });
    assert.equal(r55.ok, true);
    assert.equal(r55.data.goalTruncated, false);
    assert.ok(r55.data.compiledContextBlock.includes(goal));
    assert.ok(r55.data.tokenStats.totalGroundingTokens <= 55);

    const r2 = await compileTurnZeroGrounding({
      goal: 'hi',
      maxGroundingTokens: 2
    });
    assert.equal(r2.ok, true);
    assert.ok(r2.data.tokenStats.totalGroundingTokens <= 2);
    if (r2.data.compiledContextBlock.includes('hi')) {
      assert.equal(r2.data.goalTruncated, false);
    }
  });

  test('R2-7 & R2-8 (P1): explicit empty mergedSpec fails agreement and same-ID mismatch preserves verified state', async () => {
    const db = openSqliteDb(':memory:');
    try {
      const reg = createComponentEcosystemRegistry({ db, seedDefaults: false });
      reg.registerComponent({ componentId: 'cmp:core', slot: 'core', label: 'Core', config: {} });

      const initial = reg.composeConfig({
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'coding_default',
        requestedComponents: ['cmp:core'],
        reuseVerified: false
      });
      assert.deepEqual(initial.mergedSpec, {});

      // Component config evolves to { mode: "new" } before trial arrives with explicit mergedSpec: {}
      reg.registerComponent({ componentId: 'cmp:core', slot: 'core', label: 'Core', config: { mode: 'new' } });
      const staleEmpty = reg.recordTrialEvaluation({
        configId: initial.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'coding_default',
        selectedComponents: initial.selectedComponents,
        mergedSpec: {},
        passedVerifyStop: true,
        minTrialsToVerify: 1
      });
      assert.equal(staleEmpty.trialPassed, false);
      assert.equal(staleEmpty.verified, false);
      assert.equal(reg.getVerifiedConfig({ scaleTier: SCALE_TIERS.MID_MODEL, taskTrait: 'coding_default' }), null);

      // Now verify the valid { mode: "new" } config
      const okTrial = reg.recordTrialEvaluation({
        configId: initial.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'coding_default',
        selectedComponents: initial.selectedComponents,
        mergedSpec: { mode: 'new' },
        passedVerifyStop: true,
        minTrialsToVerify: 1
      });
      assert.equal(okTrial.verified, true);
      assert.equal(okTrial.trialsRun, 1);
      assert.equal(okTrial.trialsPassed, 1);

      // R2-8: incompatible same-ID trial must preserve verified record and counters untouched
      const badSameId = reg.recordTrialEvaluation({
        configId: initial.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'coding_default',
        selectedComponents: initial.selectedComponents,
        mergedSpec: { mode: 'other' },
        passedVerifyStop: true,
        minTrialsToVerify: 1
      });
      assert.equal(badSameId.trialPassed, false);
      assert.equal(badSameId.verified, true);
      assert.equal(badSameId.trialsRun, 1);
      assert.equal(badSameId.trialsPassed, 1);

      const preserved = reg.getVerifiedConfig({ scaleTier: SCALE_TIERS.MID_MODEL, taskTrait: 'coding_default' });
      assert.ok(preserved);
      assert.equal(preserved.configId, initial.configId);
      assert.deepEqual(preserved.mergedSpec, { mode: 'new' });

      // Genuine failed trial against matching spec MUST still revoke verification
      const realFail = reg.recordTrialEvaluation({
        configId: initial.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'coding_default',
        selectedComponents: initial.selectedComponents,
        mergedSpec: { mode: 'new' },
        passedVerifyStop: false,
        minTrialsToVerify: 1
      });
      assert.equal(realFail.trialPassed, false);
      assert.equal(realFail.verified, false);
      assert.equal(reg.getVerifiedConfig({ scaleTier: SCALE_TIERS.MID_MODEL, taskTrait: 'coding_default' }), null);
    } finally {
      db.close();
    }

    // HTTP endpoint must forward explicit mergedSpec: {} distinctly from omission
    const { server, harness, close } = buildServer({ dbPath: ':memory:' });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const reg = createComponentEcosystemRegistry({ db: harness.db });
      reg.registerComponent({ componentId: 'cmp:http_e', slot: 'http_e', label: 'HTTP E', config: { mode: 'new' } });
      const { port } = server.address();
      const base = `http://127.0.0.1:${port}`;
      const compRes = await fetch(`${base}/api/components/compose`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scaleTier: SCALE_TIERS.MID_MODEL,
          taskTrait: 'http_empty_spec',
          requestedComponents: ['cmp:http_e'],
          reuseVerified: false
        })
      });
      assert.equal(compRes.status, 200);
      const compJson = await compRes.json();

      const evalRes = await fetch(`${base}/api/components/evaluate-trial`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          configId: compJson.data.configId,
          scaleTier: compJson.data.scaleTier,
          taskTrait: 'http_empty_spec',
          selectedComponents: compJson.data.selectedComponents,
          mergedSpec: {},
          passedVerifyStop: true
        })
      });
      assert.equal(evalRes.status, 200);
      const evalJson = await evalRes.json();
      assert.equal(evalJson.data.trialPassed, false);
      assert.equal(evalJson.data.verified, false);
    } finally {
      await new Promise((resolve) => server.close(resolve));
      close();
    }
  });

  test('R2-9 (P1): >64 expanded dependency closure round-trips through /api/components/evaluate-trial', async () => {
    const { server, harness, close } = buildServer({ dbPath: ':memory:' });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const reg = createComponentEcosystemRegistry({ db: harness.db });
      for (let i = 0; i < 66; i += 1) {
        reg.registerComponent({
          componentId: `chain:n${String(i).padStart(2, '0')}`,
          slot: `chain_slot_${i}`,
          label: `Node ${i}`,
          config: i === 65 ? { leaf: true } : {}
        });
        if (i > 0) {
          reg.addRelationEdge({
            fromId: `chain:n${String(i - 1).padStart(2, '0')}`,
            toId: `chain:n${String(i).padStart(2, '0')}`,
            relation: 'REQUIRES',
            rationale: 'linear chain'
          });
        }
      }

      const { port } = server.address();
      const base = `http://127.0.0.1:${port}`;
      const compRes = await fetch(`${base}/api/components/compose`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          scaleTier: SCALE_TIERS.MID_MODEL,
          taskTrait: 'long_chain',
          requestedComponents: ['chain:n00'],
          reuseVerified: false
        })
      });
      assert.equal(compRes.status, 200);
      const compJson = await compRes.json();
      assert.equal(compJson.data.selectedComponents.length, 66);

      const evalRes = await fetch(`${base}/api/components/evaluate-trial`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          configId: compJson.data.configId,
          scaleTier: compJson.data.scaleTier,
          taskTrait: 'long_chain',
          selectedComponents: compJson.data.selectedComponents,
          mergedSpec: compJson.data.mergedSpec,
          passedVerifyStop: true,
          minTrialsToVerify: 1
        })
      });
      assert.equal(evalRes.status, 200);
      const evalJson = await evalRes.json();
      assert.equal(evalJson.data.trialPassed, true);
      assert.equal(evalJson.data.verified, true);
    } finally {
      await new Promise((resolve) => server.close(resolve));
      close();
    }
  });

  test('R2-10 (P1): explicit preferFreehandOnFrontier checks effective custom preset/contextMode', () => {
    const db = openSqliteDb(':memory:');
    try {
      const reg = createComponentEcosystemRegistry({ db });
      reg.registerComponent({
        componentId: 'preset:manual',
        slot: 'custom_preset',
        label: 'Manual Freehand Equivalent',
        config: { executionPreset: 'freehand_minimal', contextMode: 'model_driven' }
      });

      const manual = reg.composeConfig({
        model: 'gemini-4-argon',
        taskTrait: 'custom_preset_trait',
        requestedComponents: ['preset:manual'],
        reuseVerified: false
      });
      const v = reg.recordTrialEvaluation({
        configId: manual.configId,
        scaleTier: manual.scaleTier,
        taskTrait: 'custom_preset_trait',
        selectedComponents: manual.selectedComponents,
        mergedSpec: manual.mergedSpec,
        passedVerifyStop: true,
        minTrialsToVerify: 1
      });
      assert.equal(v.verified, true);

      const forcedScaffolded = reg.composeConfig({
        model: 'gemini-4-argon',
        taskTrait: 'custom_preset_trait',
        preferFreehandOnFrontier: false,
        reuseVerified: true
      });
      assert.equal(forcedScaffolded.reusedVerifiedConfig, false);
      assert.equal(forcedScaffolded.mergedSpec.executionPreset, 'scaffolded');
    } finally {
      db.close();
    }
  });

  test('R2-11 (P1): conflicting workspaceDir and workspace_dir aliases are rejected with 400 / VALIDATION_ERROR', async () => {
    await withTempDir(async (rootDir) => {
      const dirA = path.join(rootDir, 'a');
      const dirB = path.join(rootDir, 'b');
      fs.mkdirSync(dirA, { recursive: true });
      fs.mkdirSync(dirB, { recursive: true });

      const directConflict = await compileTurnZeroGrounding({
        goal: 'check conflict',
        workspaceDir: dirA,
        workspace_dir: dirB
      });
      assert.equal(directConflict.ok, false);
      assert.equal(directConflict.error.code, 'VALIDATION_ERROR');

      const directSame = await compileTurnZeroGrounding({
        goal: 'check identical',
        workspaceDir: dirA,
        workspace_dir: path.join(rootDir, '.', 'a')
      });
      assert.equal(directSame.ok, true);

      const { server, close } = buildServer({ dbPath: ':memory:', workspaceRoot: rootDir });
      await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
      try {
        const { port } = server.address();
        const base = `http://127.0.0.1:${port}`;

        const conflictResp = await fetch(`${base}/api/ground`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ goal: 'conflict', workspaceDir: 'a', workspace_dir: 'b' })
        });
        assert.equal(conflictResp.status, 400);
        const conflictJson = await conflictResp.json();
        assert.equal(conflictJson.error.code, 'VALIDATION_ERROR');

        const sameResp = await fetch(`${base}/api/ground`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ goal: 'same', workspaceDir: 'a', workspace_dir: './a' })
        });
        assert.equal(sameResp.status, 200);
      } finally {
        await new Promise((resolve) => server.close(resolve));
        close();
      }
    });
  });
});

describe('Dual Audit Round 3 — Lens 3 P0/P1 regressions', () => {
  test('R3-1 (P0): truncated >1 MiB JSON array with 10,000 nested arrays does not overflow stack', async () => {
    await withTempDir((dir) => {
      const normalObjs = Array.from({ length: 25 }, (_, i) => ({ id: i, ok: true }));
      const deepArrays = `${'['.repeat(10000)}${']'.repeat(10000)}`;
      const deepObj = `{"id":25,"n":${deepArrays}}`;
      const tailHazard = JSON.stringify({ id: 26, lateNull: null, lateEmpty: [] });
      const prefix = `[${normalObjs.map((o) => JSON.stringify(o)).join(',')},${deepObj},${tailHazard},`;
      const padItem = JSON.stringify({ id: 99, text: 'x'.repeat(48) });
      const padCount = Math.ceil((1024 * 1024 + 4096) / 64);
      const content = prefix + Array.from({ length: padCount }, () => padItem).join(',') + ']';
      fs.writeFileSync(path.join(dir, 'deep_arr.json'), content, 'utf8');

      const schema = introspectWorkspaceSchemas(dir);
      const file = schema.files.find((f) => f.relPath === 'deep_arr.json');
      assert.equal(file.rootType, 'array');
      assert.equal(file.hazardScanIncomplete, true);
      assert.equal(file.recordCountEstimated, true);
      assert.ok(file.nullFields.includes('lateNull'));
      assert.ok(file.emptyArrayFields.includes('lateEmpty'));
    });
  });

  test('R3-2 (P1): qualified MCP fallback uses known server identities and rejects ambiguous splits', () => {
    // Unambiguous colon-containing server name via deferredMcpServerNames
    const colonServer = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 's1', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 's1',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', name: 'travel:east:lookup' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel:east'] }
    );
    assert.equal(colonServer.valid, true);
    assert.equal(colonServer.defects.length, 0);

    // Ambiguous split across two known servers must not register either tuple
    const ambiguous = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 's2', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 's2',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', name: 'travel:east:lookup' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel', name: 'east:lookup' },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel', 'travel:east'] }
    );
    assert.equal(ambiguous.valid, false);
    assert.equal(ambiguous.defects.length, 2);
    assert.ok(ambiguous.defects.every((d) => d.code === 'MISSING_CIRCULATED_TOOL_CONTEXT'));

    // Qualified-only call is gated when unloaded and allowed when explicitly loaded
    const qualUnloaded = validateGeminiStatelessToolHistory(
      [{ type: 'mcp_server_tool_call', name: 'travel:lookup' }],
      { deferredMcpServerNames: ['travel'] }
    );
    assert.equal(qualUnloaded.valid, false);
    assert.equal(qualUnloaded.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
    assert.equal(qualUnloaded.defects[0].toolName, 'travel:lookup');

    const qualLoaded = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 's3', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 's3',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', server_name: 'travel', name: 'lookup' }]
        },
        { type: 'mcp_server_tool_call', name: 'travel:lookup' }
      ],
      { deferredMcpServerNames: ['travel'] }
    );
    assert.equal(qualLoaded.valid, true);

    // Ambiguous qualified-only call fails closed even if explicit tuple was loaded
    const ambiguousCall = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 's4', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 's4',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', server_name: 'travel:east', name: 'lookup' }]
        },
        { type: 'mcp_server_tool_call', name: 'travel:east:lookup' }
      ],
      { deferredMcpServerNames: ['travel', 'travel:east'] }
    );
    assert.equal(ambiguousCall.valid, false);
    assert.equal(ambiguousCall.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');

    // mcp_server entry appearing after mcp_server_tool in same result batch resolves identity
    const outOfOrder = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 's5', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 's5',
          signature: 'sig_2',
          result: [
            { type: 'mcp_server_tool', name: 'travel:east:lookup' },
            { type: 'mcp_server', name: 'travel:east' }
          ]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' }
      ],
      { deferredToolNames: ['travel:east:lookup'] }
    );
    assert.equal(outOfOrder.valid, true);
  });

  test('R3-3 (P1): mixed truncated >1 MiB JSON arrays skip non-object elements without losing hazards', async () => {
    await withTempDir((dir) => {
      const pad = 'P'.repeat(1024 * 1024 + 4096);
      const nullMixed = `[{"id":1},null,{"zone":null,"tags":[]},{"pad":"${pad}"}]`;
      fs.writeFileSync(path.join(dir, 'mixed_null.json'), nullMixed, 'utf8');

      const complexMixed = `[{"id":1},[1,2,{"inner":null}],true,false,42,"str",{"zone2":null,"tags2":[]},{"pad":"${pad}"}]`;
      fs.writeFileSync(path.join(dir, 'mixed_complex.json'), complexMixed, 'utf8');

      const malformedMixed = `[{"id":1},bogus,{"bad":null},{"pad":"${pad}"}]`;
      fs.writeFileSync(path.join(dir, 'mixed_malformed.json'), malformedMixed, 'utf8');

      const schema = introspectWorkspaceSchemas(dir);

      const fNull = schema.files.find((f) => f.relPath === 'mixed_null.json');
      assert.equal(fNull.hazardScanIncomplete, true);
      assert.deepEqual(fNull.nullFields, ['zone']);
      assert.deepEqual(fNull.emptyArrayFields, ['tags']);

      const fComplex = schema.files.find((f) => f.relPath === 'mixed_complex.json');
      assert.equal(fComplex.hazardScanIncomplete, true);
      assert.deepEqual(fComplex.nullFields, ['zone2']);
      assert.deepEqual(fComplex.emptyArrayFields, ['tags2']);
      assert.ok(!fComplex.nullFields.includes('inner'));

      const fMalformed = schema.files.find((f) => f.relPath === 'mixed_malformed.json');
      assert.equal(fMalformed.hazardScanIncomplete, true);
      assert.deepEqual(fMalformed.nullFields, []);
    });
  });

  test('R3-4 (P1): complete fixed literals at exact prefix boundary are detected while truncated numbers are skipped', async () => {
    await withTempDir((dir) => {
      const suffix = ',"zone":null';
      const padLen = 65536 - '{"pad":"'.length - '"'.length - suffix.length;
      const content = `{"pad":"${'a'.repeat(padLen)}"${suffix},"num":123456,"tail":"${'z'.repeat(1024 * 1024)}"}`;
      assert.equal(content.slice(0, 65536).endsWith('"zone":null'), true);
      assert.equal(content[65536], ',');
      fs.writeFileSync(path.join(dir, 'boundary_null.json'), content, 'utf8');

      const s65536 = introspectWorkspaceSchemas(dir, { maxSampleBytes: 65536 });
      const s65537 = introspectWorkspaceSchemas(dir, { maxSampleBytes: 65537 });
      assert.deepEqual(s65536.files.find((f) => f.relPath === 'boundary_null.json').nullFields, ['zone']);
      assert.deepEqual(s65537.files.find((f) => f.relPath === 'boundary_null.json').nullFields, ['zone']);

      // Terminal true/false accepted at boundary; truncated nul and bare trailing number rejected
      const partialContent = `{"ok":true,"off":false,"half":nul,"pad":"${'b'.repeat(1024 * 1024)}"}`;
      const okTrueLen = '{"ok":true'.length;
      fs.rmSync(path.join(dir, 'boundary_null.json'));
      fs.writeFileSync(path.join(dir, 'boundary_lits.json'), partialContent, 'utf8');
      assert.equal(introspectWorkspaceSchemas(dir, { maxSampleBytes: okTrueLen }).files[0].valueTypes.ok, 'boolean');
      assert.equal(introspectWorkspaceSchemas(dir, { maxSampleBytes: '{"ok":true,"off":false'.length }).files[0].valueTypes.off, 'boolean');
      assert.equal(introspectWorkspaceSchemas(dir, { maxSampleBytes: '{"ok":true,"off":false,"half":nul'.length }).files[0].nullFields.length, 0);

      fs.rmSync(path.join(dir, 'boundary_lits.json'));
      const numContent = `{"n":12345,"pad":"${'c'.repeat(1024 * 1024)}"}`;
      fs.writeFileSync(path.join(dir, 'boundary_num.json'), numContent, 'utf8');
      const fNumCut = introspectWorkspaceSchemas(dir, { maxSampleBytes: '{"n":123'.length }).files[0];
      assert.equal(fNumCut.valueTypes.n, undefined);
      const fNumDone = introspectWorkspaceSchemas(dir, { maxSampleBytes: '{"n":12345,'.length }).files[0];
      assert.equal(fNumDone.valueTypes.n, 'integer');
    });
  });

  test('R3-5 (P1): verified same-ID rows stay intact on rejected or mismatched component membership', () => {
    const db = openSqliteDb(':memory:');
    try {
      const reg = createComponentEcosystemRegistry({ db, seedDefaults: false });
      reg.registerComponent({ componentId: 'cmp:a', slot: 's1', label: 'A', config: { shared: 1 }, priority: 10 });
      reg.registerComponent({ componentId: 'cmp:b', slot: 's2', label: 'B', config: { shared: 1 }, priority: 20 });
      reg.registerComponent({ componentId: 'cmp:c', slot: 's3', label: 'C', config: { other: 2 }, priority: 10 });

      // Astra #5: verify [A, B] twice with overlapping spec { shared: 1 }
      const ab = reg.composeConfig({
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'r3_overlap',
        requestedComponents: ['cmp:a', 'cmp:b'],
        reuseVerified: false
      });
      const v1 = reg.recordTrialEvaluation({
        configId: ab.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'r3_overlap',
        selectedComponents: ab.selectedComponents,
        mergedSpec: ab.mergedSpec,
        passedVerifyStop: true,
        minTrialsToVerify: 2
      });
      assert.equal(v1.verified, false);
      const v2 = reg.recordTrialEvaluation({
        configId: ab.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'r3_overlap',
        selectedComponents: ab.selectedComponents,
        mergedSpec: ab.mergedSpec,
        passedVerifyStop: true,
        minTrialsToVerify: 2
      });
      assert.equal(v2.verified, true);
      assert.equal(v2.trialsRun, 2);
      assert.equal(v2.trialsPassed, 2);

      // Mark A unaudited so [A, B] collapses to [B] while mergedSpec still equals { shared: 1 }
      reg.registerComponent({
        componentId: 'cmp:a',
        slot: 's1',
        label: 'A',
        config: { shared: 1 },
        priority: 10,
        auditedSafe: false
      });
      const rejectedReplay = reg.recordTrialEvaluation({
        configId: ab.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'r3_overlap',
        selectedComponents: ab.selectedComponents,
        mergedSpec: ab.mergedSpec,
        passedVerifyStop: true,
        minTrialsToVerify: 2
      });
      assert.equal(rejectedReplay.trialPassed, false);
      assert.equal(rejectedReplay.graphClean, false);
      assert.equal(rejectedReplay.verified, true);
      assert.equal(rejectedReplay.trialsRun, 2);
      assert.equal(rejectedReplay.trialsPassed, 2);
      const afterAstra = reg.getVerifiedConfig({ scaleTier: SCALE_TIERS.MID_MODEL, taskTrait: 'r3_overlap' });
      assert.deepEqual(afterAstra.selectedComponents, ['cmp:a', 'cmp:b']);

      // Carbon #1: invalid extra component with valid spec must preserve verified row untouched
      const bc = reg.composeConfig({
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'r3_invalid_member',
        requestedComponents: ['cmp:b'],
        reuseVerified: false
      });
      const vb = reg.recordTrialEvaluation({
        configId: bc.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'r3_invalid_member',
        selectedComponents: ['cmp:b'],
        mergedSpec: { shared: 1 },
        passedVerifyStop: true,
        minTrialsToVerify: 1
      });
      assert.equal(vb.verified, true);

      const unknownReplay = reg.recordTrialEvaluation({
        configId: bc.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'r3_invalid_member',
        selectedComponents: ['cmp:b', 'cmp:does_not_exist'],
        mergedSpec: { shared: 1 },
        passedVerifyStop: true,
        minTrialsToVerify: 1
      });
      assert.equal(unknownReplay.trialPassed, false);
      assert.equal(unknownReplay.graphClean, false);
      assert.equal(unknownReplay.verified, true);
      assert.equal(unknownReplay.trialsRun, 1);
      assert.equal(unknownReplay.trialsPassed, 1);

      // Carbon #2: different valid component set + matching spec under verified configId must preserve row
      const rebindReplay = reg.recordTrialEvaluation({
        configId: bc.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'r3_invalid_member',
        selectedComponents: ['cmp:c'],
        mergedSpec: { other: 2 },
        passedVerifyStop: true,
        minTrialsToVerify: 1
      });
      assert.equal(rebindReplay.trialPassed, false);
      assert.equal(rebindReplay.verified, true);
      assert.equal(rebindReplay.trialsRun, 1);
      assert.equal(rebindReplay.trialsPassed, 1);
      const preservedB = reg.getVerifiedConfig({ scaleTier: SCALE_TIERS.MID_MODEL, taskTrait: 'r3_invalid_member' });
      assert.deepEqual(preservedB.selectedComponents, ['cmp:b']);
      assert.deepEqual(preservedB.mergedSpec, { shared: 1 });

      // Genuine failed trial against matching membership and spec still revokes verification
      const realFail = reg.recordTrialEvaluation({
        configId: bc.configId,
        scaleTier: SCALE_TIERS.MID_MODEL,
        taskTrait: 'r3_invalid_member',
        selectedComponents: ['cmp:b'],
        mergedSpec: { shared: 1 },
        passedVerifyStop: false,
        minTrialsToVerify: 1
      });
      assert.equal(realFail.trialPassed, false);
      assert.equal(realFail.verified, false);
      assert.equal(realFail.trialsRun, 2);
      assert.equal(realFail.trialsPassed, 1);
    } finally {
      db.close();
    }
  });
});

describe('Dual Audit Round 4 — Lens 3 P1 regressions', () => {
  test('R4-1 (P1): explicit MCP tool schemas establish known server identities without granting server-wide access', () => {
    // Same batch, order A: explicit tuple before qualified-only entry
    const sameBatchExplicitFirst = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r4_s1', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s1',
          signature: 'sig_2',
          result: [
            { type: 'mcp_server_tool', server_name: 'travel', name: 'east:hotels' },
            { type: 'mcp_server_tool', name: 'travel:east:lookup' }
          ]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel:east'] }
    );
    assert.equal(sameBatchExplicitFirst.valid, false);
    assert.equal(sameBatchExplicitFirst.defects.length, 1);
    assert.equal(sameBatchExplicitFirst.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
    assert.equal(sameBatchExplicitFirst.defects[0].toolName, 'travel:east:lookup');
    assert.ok(!sameBatchExplicitFirst.loadedToolNames.includes('travel'));
    assert.ok(sameBatchExplicitFirst.loadedToolNames.includes('travel:east:hotels'));

    // Same batch, order B: qualified-only entry before explicit tuple
    const sameBatchQualifiedFirst = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r4_s2', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s2',
          signature: 'sig_2',
          result: [
            { type: 'mcp_server_tool', name: 'travel:east:lookup' },
            { type: 'mcp_server_tool', server_name: 'travel', name: 'east:hotels' }
          ]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel:east'] }
    );
    assert.equal(sameBatchQualifiedFirst.valid, false);
    assert.equal(sameBatchQualifiedFirst.defects.length, 1);
    assert.equal(sameBatchQualifiedFirst.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
    assert.equal(sameBatchQualifiedFirst.defects[0].toolName, 'travel:east:lookup');
    assert.ok(!sameBatchQualifiedFirst.loadedToolNames.includes('travel'));

    // Cross-batch, order A: explicit tuple in earlier batch, qualified-only in later batch
    const crossBatchExplicitFirst = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r4_s3a', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s3a',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', server_name: 'travel', name: 'east:hotels' }]
        },
        { type: 'tool_search_call', id: 'r4_s3b', signature: 'sig_3' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s3b',
          signature: 'sig_4',
          result: [{ type: 'mcp_server_tool', name: 'travel:east:lookup' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel:east'] }
    );
    assert.equal(crossBatchExplicitFirst.valid, false);
    assert.equal(crossBatchExplicitFirst.defects.length, 1);
    assert.equal(crossBatchExplicitFirst.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
    assert.equal(crossBatchExplicitFirst.defects[0].toolName, 'travel:east:lookup');

    // Cross-batch, order B: qualified-only in earlier batch, explicit tuple in later batch, qualified-only replay
    const crossBatchQualifiedFirst = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r4_s4a', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s4a',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', name: 'travel:east:lookup' }]
        },
        { type: 'tool_search_call', id: 'r4_s4b', signature: 'sig_3' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s4b',
          signature: 'sig_4',
          result: [{ type: 'mcp_server_tool', server_name: 'travel', name: 'east:hotels' }]
        },
        { type: 'mcp_server_tool_call', name: 'travel:east:lookup' }
      ],
      { deferredMcpServerNames: ['travel:east'] }
    );
    assert.equal(crossBatchQualifiedFirst.valid, false);
    assert.equal(crossBatchQualifiedFirst.defects.length, 1);
    assert.equal(crossBatchQualifiedFirst.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
    assert.equal(crossBatchQualifiedFirst.defects[0].toolName, 'travel:east:lookup');

    // Reverse direction: deferredToolNames with explicit tuple schema allows unambiguous qualified replay
    const qualifiedReplayWithExplicitTuple = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r4_s5', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s5',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', server_name: 'travel:east', name: 'lookup' }]
        },
        { type: 'mcp_server_tool_call', name: 'travel:east:lookup' }
      ],
      { deferredToolNames: ['travel:east:lookup'] }
    );
    assert.equal(qualifiedReplayWithExplicitTuple.valid, true);
    assert.equal(qualifiedReplayWithExplicitTuple.defects.length, 0);
    assert.ok(qualifiedReplayWithExplicitTuple.loadedToolNames.includes('travel:east:lookup'));
    assert.ok(!qualifiedReplayWithExplicitTuple.loadedToolNames.includes('travel:east'));

    // Explicit tuple schema must never grant server-wide access to other tools on the same server
    const noServerWideGrant = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r4_s6', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s6',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', server_name: 'travel:east', name: 'hotels' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel:east'] }
    );
    assert.equal(noServerWideGrant.valid, false);
    assert.equal(noServerWideGrant.defects.length, 1);
    assert.equal(noServerWideGrant.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
    assert.equal(noServerWideGrant.defects[0].toolName, 'travel:east:lookup');
    assert.ok(!noServerWideGrant.loadedToolNames.includes('travel:east'));
  });
});

describe('Dual Audit Round 5 — Lens 3 P1 regressions', () => {
  test('R5-1 (P1): qualified-only MCP schemas re-resolve against current known servers across batches', () => {
    // Direction A: deferred "travel:east", Batch 1 qualified-only "travel:east:lookup",
    // Batch 2 explicit ("travel", "east:hotels"), followed by explicit replay ("travel:east", "lookup").
    const qualFirstExplicitReplayA = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r5_a1', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r5_a1',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', name: 'travel:east:lookup' }]
        },
        { type: 'tool_search_call', id: 'r5_a2', signature: 'sig_3' },
        {
          type: 'tool_search_result',
          call_id: 'r5_a2',
          signature: 'sig_4',
          result: [{ type: 'mcp_server_tool', server_name: 'travel', name: 'east:hotels' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' }
      ],
      { deferredMcpServerNames: ['travel:east'] }
    );
    assert.equal(qualFirstExplicitReplayA.valid, false);
    assert.equal(qualFirstExplicitReplayA.defects.length, 1);
    assert.equal(qualFirstExplicitReplayA.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
    assert.equal(qualFirstExplicitReplayA.defects[0].toolName, 'travel:east:lookup');
    assert.ok(!qualFirstExplicitReplayA.loadedToolNames.includes('travel:east:lookup'));
    assert.ok(qualFirstExplicitReplayA.loadedToolNames.includes('travel:east:hotels'));
    assert.ok(!qualFirstExplicitReplayA.loadedToolNames.includes('travel'));

    // Direction B (reverse): deferred "travel", Batch 1 qualified-only "travel:east:lookup",
    // Batch 2 explicit ("travel:east", "hotels"), explicit replay ("travel", "east:lookup") rejected
    // while explicit replay ("travel:east", "hotels") stays valid.
    const qualFirstExplicitReplayB = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r5_b1', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r5_b1',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', name: 'travel:east:lookup' }]
        },
        { type: 'tool_search_call', id: 'r5_b2', signature: 'sig_3' },
        {
          type: 'tool_search_result',
          call_id: 'r5_b2',
          signature: 'sig_4',
          result: [{ type: 'mcp_server_tool', server_name: 'travel:east', name: 'hotels' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel', name: 'east:lookup' },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'hotels' }
      ],
      { deferredMcpServerNames: ['travel'] }
    );
    assert.equal(qualFirstExplicitReplayB.valid, false);
    assert.equal(qualFirstExplicitReplayB.defects.length, 1);
    assert.equal(qualFirstExplicitReplayB.defects[0].code, 'MISSING_CIRCULATED_TOOL_CONTEXT');
    assert.equal(qualFirstExplicitReplayB.defects[0].toolName, 'travel:east:lookup');
    assert.ok(!qualFirstExplicitReplayB.loadedToolNames.includes('travel:east:lookup'));
    assert.ok(qualFirstExplicitReplayB.loadedToolNames.includes('travel:east:hotels'));
    assert.ok(!qualFirstExplicitReplayB.loadedToolNames.includes('travel:east'));

    // Independently loaded explicit tuple remains valid even if another server later shares a prefix.
    const explicitStaysValid = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r5_c1', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r5_c1',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', server_name: 'travel:east', name: 'lookup' }]
        },
        { type: 'tool_search_call', id: 'r5_c2', signature: 'sig_3' },
        {
          type: 'tool_search_result',
          call_id: 'r5_c2',
          signature: 'sig_4',
          result: [{ type: 'mcp_server_tool', server_name: 'travel', name: 'east:hotels' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' },
        { type: 'mcp_server_tool_call', server_name: 'travel', name: 'east:hotels' }
      ],
      { deferredMcpServerNames: ['travel:east', 'travel'] }
    );
    assert.equal(explicitStaysValid.valid, true);
    assert.equal(explicitStaysValid.defects.length, 0);
    assert.ok(explicitStaysValid.loadedToolNames.includes('travel:east:lookup'));
    assert.ok(explicitStaysValid.loadedToolNames.includes('travel:east:hotels'));

    // Batch-order symmetry (Astra r4_s4a/r4_s4b vs explicit-first): both reject explicit
    // and qualified-only replays identically and emit identical loadedToolNames.
    const batchQualFirst = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r4_s4a', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s4a',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', name: 'travel:east:lookup' }]
        },
        { type: 'tool_search_call', id: 'r4_s4b', signature: 'sig_3' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s4b',
          signature: 'sig_4',
          result: [{ type: 'mcp_server_tool', server_name: 'travel', name: 'east:hotels' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' },
        { type: 'mcp_server_tool_call', name: 'travel:east:lookup' }
      ],
      { deferredMcpServerNames: ['travel:east'] }
    );
    const batchExplicitFirst = validateGeminiStatelessToolHistory(
      [
        { type: 'tool_search_call', id: 'r4_s4a', signature: 'sig_1' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s4a',
          signature: 'sig_2',
          result: [{ type: 'mcp_server_tool', server_name: 'travel', name: 'east:hotels' }]
        },
        { type: 'tool_search_call', id: 'r4_s4b', signature: 'sig_3' },
        {
          type: 'tool_search_result',
          call_id: 'r4_s4b',
          signature: 'sig_4',
          result: [{ type: 'mcp_server_tool', name: 'travel:east:lookup' }]
        },
        { type: 'mcp_server_tool_call', server_name: 'travel:east', name: 'lookup' },
        { type: 'mcp_server_tool_call', name: 'travel:east:lookup' }
      ],
      { deferredMcpServerNames: ['travel:east'] }
    );
    assert.equal(batchQualFirst.valid, false);
    assert.equal(batchExplicitFirst.valid, false);
    assert.equal(batchQualFirst.defects.length, 2);
    assert.deepEqual(
      batchQualFirst.defects.map((d) => ({ code: d.code, toolName: d.toolName })),
      batchExplicitFirst.defects.map((d) => ({ code: d.code, toolName: d.toolName }))
    );
    assert.deepEqual(batchQualFirst.loadedToolNames, batchExplicitFirst.loadedToolNames);
    assert.deepEqual(batchQualFirst.loadedToolNames, ['travel:east:hotels']);
  });
});
