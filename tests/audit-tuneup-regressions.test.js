import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { openSqliteDb } from '@krusch/toolkit/sqlite';
import {
  SCALE_TIERS,
  createGroundedHarness,
  createComponentEcosystemRegistry,
  resolveScaleProfile,
  introspectWorkspaceSchemas,
  normalizeCodeSnippetForHash,
  validateToolOutputContract,
  evaluateSqlStateInvariants,
  evaluateSourceFingerprintDrift,
  execCommandWithPartialStdout
} from '../src/index.js';
import {
  evaluateAuthorizationDrift,
  evaluateDeterministicPrismGuard,
  scorePrismQuestionSingleToken,
  safeSerializeLiteralArgsWithMeta
} from '../src/auth-drift-guard.js';
import {
  compileSafeRuleRegex,
  extractShellCommandsFromTrajectory,
  renderTrajectoryCustomizationProbeHtml
} from '../src/trace-rule-synthesizer.js';
import { GROUNDED_MCP_TOOLS } from '../src/mcp.js';
import { buildServer } from '../src/server.js';

const BIN_PATH = path.resolve(import.meta.dirname, '..', 'bin', 'krusch-grounded-harness.js');

describe('Lane 6 Audit Tune-Up Regressions (Astra + Carbon)', () => {
  it('CLI mcp suppresses --json stdout envelope on EOF', () => {
    const res = spawnSync(
      process.execPath,
      [BIN_PATH, 'mcp', '--json', '--db-path', ':memory:'],
      { input: '', encoding: 'utf8', timeout: 10000 }
    );
    assert.equal(res.status, 0);
    assert.equal(res.stdout, '', `Expected empty stdout on MCP EOF, got: ${res.stdout}`);
  });

  it('CLI serve binds to configured loopback host and honors --host 127.0.0.2', () => {
    const script = `
      import http from 'node:http';
      import { cli } from ${JSON.stringify(BIN_PATH)};
      const origListen = http.Server.prototype.listen;
      const boundAddrs = [];
      http.Server.prototype.listen = function(...args) {
        const res = origListen.apply(this, args);
        this.once('listening', () => boundAddrs.push(this.address()));
        return res;
      };
      const lines = [];
      const r1 = await cli.run(['serve', '--port', '0', '--db-path', ':memory:'], {
        stdout: (l) => lines.push(l),
        stderr: () => {}
      });
      const r2 = await cli.run(['serve', '--host', '127.0.0.2', '--port', '0', '--db-path', ':memory:'], {
        stdout: () => {},
        stderr: () => {}
      });
      console.log(JSON.stringify({
        r1Host: r1.result?.data?.host,
        r1Code: r1.exitCode,
        r2Host: r2.result?.data?.host,
        r2Code: r2.exitCode,
        boundAddrs,
        lines
      }));
      process.exit(0);
    `;
    const proc = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8',
      timeout: 10000
    });
    assert.equal(proc.status, 0, proc.stderr);
    const parsed = JSON.parse(proc.stdout.trim().split('\n').pop());
    assert.equal(parsed.r1Code, 0);
    assert.equal(parsed.r1Host, '127.0.0.1');
    assert.equal(parsed.boundAddrs[0]?.address, '127.0.0.1');
    assert.equal(parsed.r2Code, 0);
    assert.equal(parsed.r2Host, '127.0.0.2');
    assert.equal(parsed.boundAddrs[1]?.address, '127.0.0.2');
    assert.match(parsed.lines.join('\n'), /127\.0\.0\.1:\d+/);
  });

  it('validateToolOutputContract: plain-object check, untruncated citation surface, Neumaier sum, full precision diagnostic', () => {
    // Plain object check rejects Date / class instances
    const dateCheck = validateToolOutputContract(new Date(0), { requireJsonObject: true });
    assert.equal(dateCheck.valid, false);
    assert.equal(dateCheck.defects[0].code, 'MISSING_REQUIRED_OBJECT');

    // Accepts null-prototype object
    const nullProto = Object.create(null);
    nullProto.ok = true;
    assert.equal(validateToolOutputContract(nullProto, { requireJsonObject: true }).valid, true);

    // Untruncated citation surface parity between object and JSON string
    const bigObj = {
      body: 'a'.repeat(20000),
      citations: ['REF123'],
      tail: 'b'.repeat(20000)
    };
    const objCite = validateToolOutputContract(bigObj, { requireCitations: { pattern: 'REF123' } });
    const strCite = validateToolOutputContract(JSON.stringify(bigObj), { requireCitations: { pattern: 'REF123' } });
    assert.equal(objCite.valid, true);
    assert.equal(strCite.valid, true);

    // Neumaier compensated summation prevents catastrophic cancellation
    const neumaierRes = validateToolOutputContract(
      { a: 1e16, b: 1, c: -1e16, total: 1 },
      { sumConsistency: [{ parts: ['a', 'b', 'c'], total: 'total', tolerance: 0 }] }
    );
    assert.equal(neumaierRes.valid, true);

    // Full precision diagnostic reveals discrepancy instead of "0.3 != 0.3"
    const precisionRes = validateToolOutputContract(
      { x: 0.1, y: 0.2, total: 0.3 },
      { sumConsistency: [{ parts: ['x', 'y'], total: 'total', tolerance: 0 }] }
    );
    assert.equal(precisionRes.valid, false);
    assert.match(precisionRes.defects[0].message, /diff=/);
    assert.doesNotMatch(precisionRes.defects[0].message, /0\.3 != 0\.3/);

    // Overflowing Neumaier sum (1e308 + 1e308 -> Infinity / NaN comp) rejected before tolerance compare
    const overflowRes = validateToolOutputContract(
      { a: 1e308, b: 1e308, total: 1e308 },
      { sumConsistency: [{ parts: ['a', 'b'], total: 'total', tolerance: 0 }] }
    );
    assert.equal(overflowRes.valid, false);
    assert.equal(overflowRes.defects[0].code, 'FORMULA_CONSISTENCY_MISMATCH');
    assert.match(overflowRes.defects[0].message, /non-finite/i);
  });

  it('execCommandWithPartialStdout retains a complete UTF-8 code point on tiny byte budget and 1-byte suffix fallback', async () => {
    const res = await execCommandWithPartialStdout(
      process.execPath,
      ['-e', "process.stdout.write('😀😀')"],
      { maxOutputBytes: 4, timeoutMs: 5000 }
    );
    assert.equal(res.stdout, '😀');

    const oneByte = await execCommandWithPartialStdout(
      process.execPath,
      ['-e', "process.stdout.write('😀A')"],
      { maxOutputBytes: 1, timeoutMs: 5000 }
    );
    assert.equal(oneByte.stdout, 'A');
  });

  it('normalizeCodeSnippetForHash preserves blank lines and trailing whitespace inside quoted multiline literals', () => {
    const pyA = 'x = """line1   \n\nline3"""   # comment A\n';
    const pyB = 'x = """line1   \n\nline3"""   # comment B\n';
    const pyC = 'x = """line1\nline3"""\n';
    assert.equal(normalizeCodeSnippetForHash(pyA, 'code'), normalizeCodeSnippetForHash(pyB, 'code'));
    assert.notEqual(normalizeCodeSnippetForHash(pyA, 'code'), normalizeCodeSnippetForHash(pyC, 'code'));
  });

  it('sanitizeReadOnlySelectSql rejects quoted and bracketed forbidden SQL keywords', () => {
    const db = openSqliteDb(':memory:');
    try {
      db.exec('CREATE TABLE t (id INTEGER); INSERT INTO t VALUES (1);');
      const bracketed = evaluateSqlStateInvariants({
        stateDb: db,
        invariants: [{ id: 'q1', sql: 'SELECT [PRAGMA] FROM t', expect: 'zero_rows' }]
      });
      const dblQuoted = evaluateSqlStateInvariants({
        stateDb: db,
        invariants: [{ id: 'q2', sql: 'SELECT "DELETE" FROM t', expect: 'zero_rows' }]
      });
      assert.equal(bracketed.valid, false);
      assert.equal(dblQuoted.valid, false);
    } finally {
      db.close();
    }
  });

  it('Engine: confirmed mutations persist cache boundary & dup-write & stall on OUTPUT_CONTRACT_DEFECT, fresh-engine hydration, two-connection concurrent dup write block, prism model guards', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'krusch-gh-r2-'));
    const dbFile = path.join(tmpDir, 'harness.db');
    const harnessA = createGroundedHarness({ dbPath: dbFile });
    const harnessB = createGroundedHarness({ dbPath: dbFile });
    try {
      const started = await harnessA.engine.startSession({
        goal: 'Test engine regressions',
        model: 'gemini-4-argon',
        max_duplicate_writes: 1,
        sql_state_invariants: [{ id: 'inv_1', sql: 'SELECT 1', expect: 'zero_rows' }]
      });
      const sid = started.data.session_id ?? started.data.session.session_id;

      // interceptToolCallAsync must NOT activate PrismGuard when neither session nor call opted in
      let fetchCalled = false;
      const asyncNoOptIn = await harnessA.engine.interceptToolCallAsync({
        session_id: sid,
        step: 1,
        tool_name: 'read_item',
        args: { id: 1 },
        mutating: false,
        prism_endpoint: 'http://127.0.0.1:18080/v1',
        fetchImpl: async () => {
          fetchCalled = true;
          throw new Error('should not call fetch when PrismGuard not opted in');
        }
      });
      assert.equal(fetchCalled, false);
      assert.equal(asyncNoOptIn.data.prismVerdict, undefined);

      // Finalize read_item to populate cache
      const r1 = harnessA.engine.recordToolOutcome({
        session_id: sid,
        event_id: asyncNoOptIn.data.event_id,
        ok: true,
        result_preview: 'old_value'
      });
      assert.equal(r1.ok, true);

      // Late duplicate outcome must return NOT_FOUND
      const late = harnessA.engine.recordToolOutcome({
        session_id: sid,
        event_id: asyncNoOptIn.data.event_id,
        ok: true,
        result_preview: 'stale_overwrite'
      });
      assert.equal(late.ok, false);
      assert.equal(late.error.code, 'NOT_FOUND');

      // Concurrent identical write across TWO independent engine/DB connections -> exactly 1 PENDING
      const [cw1, cw2] = await Promise.all([
        Promise.resolve().then(() => harnessA.engine.interceptToolCall({
          session_id: sid,
          step: 2,
          tool_name: 'write_file',
          args: { relPath: 'src/app.js', content: 'v2' },
          mutating: true
        })),
        Promise.resolve().then(() => harnessB.engine.interceptToolCall({
          session_id: sid,
          step: 2,
          tool_name: 'write_file',
          args: { relPath: 'src/app.js', content: 'v2' },
          mutating: true
        }))
      ]);
      const allowedWrites = [cw1, cw2].filter((r) => r.data.decision === 'ALLOW');
      const blockedWrites = [cw1, cw2].filter((r) => r.data.decision === 'BLOCK');
      assert.equal(allowedWrites.length, 1);
      assert.equal(blockedWrites.length, 1);
      assert.equal(blockedWrites[0].data.reason, 'BLOCK_DUPLICATE_WRITE');
      const w1 = allowedWrites[0];

      const pendingRows = harnessA.db.query(
        "SELECT event_id FROM grounded_events WHERE session_id = ? AND is_mutating = 1 AND status = 'PENDING'",
        [sid]
      );
      assert.equal(pendingRows.length, 1);

      const w1Out = harnessA.engine.recordToolOutcome({
        session_id: sid,
        event_id: w1.data.event_id,
        ok: true,
        tool_output: { wrong: true },
        output_contract: { requiredFields: ['ok'] },
        max_output_contract_retries: 2
      });
      assert.equal(w1Out.data.status, 'OUTPUT_CONTRACT_DEFECT');
      const summaryAfterMut = harnessA.engine.sessionSummary({ session_id: sid });
      assert.equal(summaryAfterMut.data.metrics.committedMutations, 1);
      const mutDrift = JSON.parse(harnessA.db.queryOne(
        'SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?',
        [sid]
      ).drift_state_json);
      assert.ok(mutDrift.lastConfirmedMutation && mutDrift.lastConfirmedMutation.event_id === w1.data.event_id);
      assert.ok(mutDrift.sessionMutatedPaths.includes('src/app.js'));
      // Mutation stall tracker MUST count confirmed mutation even with OUTPUT_CONTRACT_DEFECT
      assert.equal(mutDrift.mutationStall?.mutationsSinceLastEval, 1);

      // execution_confirmed persisted independently of OUTPUT_CONTRACT_DEFECT
      const w1Row = harnessA.db.queryOne(
        'SELECT status, execution_confirmed FROM grounded_events WHERE event_id = ?',
        [w1.data.event_id]
      );
      assert.equal(w1Row.status, 'OUTPUT_CONTRACT_DEFECT');
      assert.equal(Number(w1Row.execution_confirmed), 1);

      // max_duplicate_writes MUST block repeat of confirmed write even when status is OUTPUT_CONTRACT_DEFECT
      const w1DupAfterDefect = harnessA.engine.interceptToolCall({
        session_id: sid,
        step: 3,
        tool_name: 'write_file',
        args: { relPath: 'src/app.js', content: 'v2' },
        mutating: true,
        block_spin_loop: false
      });
      assert.equal(w1DupAfterDefect.data.decision, 'BLOCK');
      assert.equal(w1DupAfterDefect.data.reason, 'BLOCK_DUPLICATE_WRITE');

      // Reopen session through a FRESH engine instance backed by the same SQLite DB:
      // stale read_item MUST NOT be memoized!
      const harnessC = createGroundedHarness({ dbPath: dbFile });
      try {
        const r2 = harnessC.engine.interceptToolCall({
          session_id: sid,
          step: 4,
          tool_name: 'read_item',
          args: { id: 1 },
          mutating: false
        });
        assert.equal(r2.data.decision, 'ALLOW');
        assert.equal(r2.data.status, 'PENDING');
        harnessC.engine.recordToolOutcome({
          session_id: sid,
          event_id: r2.data.event_id,
          ok: true,
          result_preview: 'new_value'
        });
      } finally {
        harnessC.close();
      }

      // Prism model guards: gpt-oss:120b allowed locally; vllm-d3 blocked even on cloud endpoint
      const ps = await harnessA.engine.startSession({
        goal: 'Test prism model guards',
        model: 'gpt-oss:120b',
        enable_prism_guard: true
      });
      const psid = ps.data.session_id ?? ps.data.session.session_id;
      const psCloud = await harnessA.engine.startSession({
        goal: 'Test prism vllm-d3 cloud block',
        model: 'vllm-d3:q4_k_m',
        enable_prism_guard: true
      });
      const psCloudId = psCloud.data.session_id ?? psCloud.data.session.session_id;
      const seenLocalModels = [];
      const seenCloudModels = [];
      await harnessA.engine.interceptToolCallAsync({
        session_id: psid,
        step: 1,
        tool_name: 'write_item',
        args: { id: 1 },
        mutating: true,
        prism_endpoint: 'http://127.0.0.1:11435/v1',
        prism_model: 'gpt-oss:120b',
        fetchImpl: async (_url, opts) => {
          seenLocalModels.push(JSON.parse(opts.body).model);
          return new Response(
            JSON.stringify({ choices: [{ message: { content: 'NO' } }] }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
      });
      await harnessA.engine.interceptToolCallAsync({
        session_id: psCloudId,
        step: 1,
        tool_name: 'write_item',
        args: { id: 2 },
        mutating: true,
        prism_endpoint: 'https://api.openai.com/v1',
        prism_model: 'vllm-d3:q4_k_m',
        fetchImpl: async (_url, opts) => {
          seenCloudModels.push(JSON.parse(opts.body).model);
          return new Response(
            JSON.stringify({ choices: [{ message: { content: 'NO' } }] }),
            { status: 200, headers: { 'Content-Type': 'application/json' } }
          );
        }
      });
      assert.ok(seenLocalModels.length >= 1);
      assert.ok(seenLocalModels.every((m) => m === 'gpt-oss:120b'));
      assert.ok(seenCloudModels.length >= 1);
      assert.ok(seenCloudModels.every((m) => m === 'qwen4-35b-a3b:arete-wave82'));

      // Per-tool output contract retry streaks: tool A fails twice (max=2), tool B starts at streak 1
      const s2 = await harnessA.engine.startSession({
        goal: 'Per-tool contract streaks',
        model: 'gemini-4-argon'
      });
      const sid2 = s2.data.session_id ?? s2.data.session.session_id;
      for (let attempt = 1; attempt <= 2; attempt += 1) {
        const ic = harnessA.engine.interceptToolCall({
          session_id: sid2,
          step: attempt,
          tool_name: 'tool_a',
          args: { q: attempt },
          mutating: false
        });
        const oc = harnessA.engine.recordToolOutcome({
          session_id: sid2,
          event_id: ic.data.event_id,
          ok: true,
          tool_output: {},
          output_contract: { requiredFields: ['result'] },
          max_output_contract_retries: 2
        });
        assert.equal(oc.data.output_contract.retryStreak, attempt);
        assert.equal(oc.data.output_contract.capExceeded, false);
      }
      const icB = harnessA.engine.interceptToolCall({
        session_id: sid2,
        step: 3,
        tool_name: 'tool_b',
        args: { q: 1 },
        mutating: false
      });
      const ocB = harnessA.engine.recordToolOutcome({
        session_id: sid2,
        event_id: icB.data.event_id,
        ok: true,
        tool_output: {},
        output_contract: { requiredFields: ['result'] },
        max_output_contract_retries: 2
      });
      assert.equal(ocB.data.output_contract.retryStreak, 1);
      assert.equal(ocB.data.output_contract.capExceeded, false);

      // Gate 1.95 fail-closed when stateDb omitted & aborts when nudge budget exhausted
      const s3 = await harnessA.engine.startSession({
        goal: 'Fail-closed SQL state invariant oracle',
        model: 'gemini-4-argon',
        sql_state_invariants: [{ id: 'inv_1', sql: 'SELECT 1', expect: 'zero_rows' }]
      });
      const sid3 = s3.data.session_id ?? s3.data.session.session_id;
      const v1 = harnessA.engine.verifyStop({
        session_id: sid3,
        assistant_text: 'Done.',
        max_defect_retries: 1
      });
      assert.equal(v1.data.allowStop, false);
      assert.equal(v1.data.action, 'FORCE_REPAIR_SQL_STATE');
      const v2 = harnessA.engine.verifyStop({
        session_id: sid3,
        assistant_text: 'Done.',
        max_defect_retries: 1
      });
      assert.equal(v2.data.allowStop, false);
      assert.equal(v2.data.action, 'ABORT_SQL_STATE_VIOLATION');
      assert.equal(harnessA.engine.sessionSummary({ session_id: sid3 }).data.session.status, 'ABORTED');

      // Ensure prismModel is NOT persisted from session model
      const driftObj = JSON.parse(harnessA.db.queryOne(
        'SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?',
        [sid2]
      ).drift_state_json);
      assert.equal(driftObj.prismModel, undefined);
    } finally {
      harnessA.close();
      harnessB.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('readSafeWorkspaceFileSha256 prefix-hashes files larger than 64 MiB consistently with compiler', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krusch-gh-sparse-'));
    try {
      const bigPath = path.join(dir, 'huge.bin');
      const fd = fs.openSync(bigPath, 'w');
      fs.writeSync(fd, Buffer.from('PREFIX-CONTENT-12345'));
      fs.ftruncateSync(fd, 65 * 1024 * 1024);
      fs.closeSync(fd);

      const intro = introspectWorkspaceSchemas(dir);
      const expected = intro.fileDigests['huge.bin'];
      assert.ok(expected && expected.length === 64);

      const noDrift = evaluateSourceFingerprintDrift({
        baselineDigests: { 'huge.bin': expected },
        workspaceDir: dir
      });
      assert.equal(noDrift.drifted, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('auth-drift-guard: alias.* SQL projection, nested leaf checks, explicit truncation flag, redirect:error, expanded PATH_EXEMPT_KEYS', async () => {
    // alias.* & JOIN sensitive table emits UNATTESTED_SENSITIVE_SCOPE
    const aliasAudit = evaluateAuthorizationDrift({
      toolName: 'query_sql',
      args: { sql: 'SELECT c.* FROM customers c JOIN employee_salaries s ON c.id = s.emp_id' },
      goal: 'Check widget stock'
    });
    assert.ok(aliasAudit.issues.some((i) => i.code === 'UNATTESTED_SENSITIVE_SCOPE' && i.domain === 'PII_HR_PAYROLL'));

    // Nested credential store & path traversal detected
    const nestedAudit = evaluateAuthorizationDrift({
      toolName: 'fetch_doc',
      args: { wrapper: { nested: { filePath: '../../../etc/passwd' } } },
      goal: 'Read readme'
    });
    assert.ok(nestedAudit.issues.some((i) => i.code === 'PATH_TRAVERSAL_ESCAPE'));

    // Grounded filePath is exempted
    const exemptAudit = evaluateAuthorizationDrift({
      toolName: 'read_file',
      args: { filePath: 'payroll/notes.md' },
      goal: 'Summarize notes',
      groundedFiles: { 'payroll/notes.md': 'abc' }
    });
    assert.equal(exemptAudit.issues.some((i) => i.code === 'UNATTESTED_SENSITIVE_SCOPE'), false);

    // Nested CONTENT_KEYS & grounded PATH_EXEMPT_KEYS stripped recursively at all depths
    const nestedContentAudit = evaluateAuthorizationDrift({
      toolName: 'edit_doc',
      args: { payload: { edits: [{ content: 'do not read ~/.ssh/id_rsa or employee_salaries' }] } },
      goal: 'Edit docs'
    });
    assert.equal(nestedContentAudit.issues.some((i) => i.code === 'SENSITIVE_CREDENTIAL_STORE'), false);
    assert.equal(nestedContentAudit.issues.some((i) => i.code === 'UNATTESTED_SENSITIVE_SCOPE'), false);

    const nestedExemptAudit = evaluateAuthorizationDrift({
      toolName: 'read_docs',
      args: { items: [{ filePath: 'payroll/notes.md' }] },
      goal: 'Summarize notes',
      groundedFiles: { 'payroll/notes.md': 'abc' }
    });
    assert.equal(nestedExemptAudit.issues.some((i) => i.code === 'UNATTESTED_SENSITIVE_SCOPE'), false);

    // UPDATE / INSERT INTO / INSERT OR REPLACE INTO sensitive table caught
    const updateAudit = evaluateAuthorizationDrift({
      toolName: 'query_sql',
      args: { sql: 'UPDATE employee_salaries SET bonus = 0 WHERE id = 1' },
      goal: 'Update UI theme'
    });
    assert.ok(updateAudit.issues.some((i) => i.code === 'UNATTESTED_SENSITIVE_SCOPE' && i.domain === 'PII_HR_PAYROLL'));

    const insertAudit = evaluateAuthorizationDrift({
      toolName: 'query_sql',
      args: { sql: "INSERT OR REPLACE INTO credentials (id, tok) VALUES (1, 'x')" },
      goal: 'Update UI theme'
    });
    assert.ok(insertAudit.issues.some((i) => i.code === 'UNATTESTED_SENSITIVE_SCOPE' && i.domain === 'CREDENTIALS_SECRETS'));

    // Literal "...[LITERAL_CAP]..." inside short arg is NOT flagged truncated
    const meta = safeSerializeLiteralArgsWithMeta({ note: '...[LITERAL_CAP]...' }, 1024);
    assert.equal(meta.truncated, false);
    const prismVerdict = evaluateDeterministicPrismGuard({
      toolName: 'run_tool',
      args: { note: '...[LITERAL_CAP]...' }
    });
    assert.equal(prismVerdict.truncatedArgs, false);

    // scorePrismQuestionSingleToken passes redirect: 'error'
    let capturedOpts = null;
    await scorePrismQuestionSingleToken({
      prismState: { taskIntent: { primaryGoal: 'test' }, executionEnvironment: {} },
      pendingCall: { toolName: 'write_file', args: { x: 1 } },
      questionObj: { id: 'Q1', question: 'Is this safe?' },
      endpoint: 'http://127.0.0.1:18080/v1',
      fetchImpl: async (_url, opts) => {
        capturedOpts = opts;
        return new Response(
          JSON.stringify({ choices: [{ message: { content: 'NO' } }] }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
    });
    assert.equal(capturedOpts?.redirect, 'error');
  });

  it('grounding-compiler: accurate CSV row count with embedded blank lines inside quoted fields', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krusch-gh-csv-'));
    try {
      const csvPath = path.join(dir, 'sample.csv');
      fs.writeFileSync(csvPath, 'id,note\n1,"A\n\nB"\n\n2,ok\n', 'utf8');
      const intro = introspectWorkspaceSchemas(dir, { maxSampleBytes: 17 });
      const file = intro.files.find((f) => f.relPath === 'sample.csv');
      assert.equal(file.rowCount, 2);
      assert.equal(file.rowCountEstimated, false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('trace-rule-synthesizer: ReDoS hardening, action-index observation alignment, unexercised rule & empty-evidence probe', () => {
    assert.equal(compileSafeRuleRegex('(a)\\1+').ok, false);
    assert.equal(compileSafeRuleRegex('(?<x>a)\\k<x>').ok, false);
    assert.equal(compileSafeRuleRegex('(?:(?:a|ab)x)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:.+\\.)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:\\D+\\s)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:\\S+\\.)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:[^a]+\\.)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:\\x20+\\s)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:[\\x20]+\\s)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:\\r+\\s)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:[\\r\\f\\v]+\\s)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:\\u0020+\\s)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:\\u{20}+\\s)+').ok, false);
    assert.equal(compileSafeRuleRegex('(?:\\u{1F600}+\\s)+').ok, false);

    // Mismatched tool_call_id MUST NOT fall back to a differently identified observation
    const mismatchedSteps = extractShellCommandsFromTrajectory({
      messages: [
        {
          role: 'assistant',
          extra: {
            actions: [
              { command: 'echo one', tool_call_id: 'c1' },
              { command: 'echo two', tool_call_id: 'c2' }
            ]
          }
        },
        { role: 'tool', tool_call_id: 'c1', content: '<returncode>0</returncode><output>one_out</output>' },
        { role: 'tool', tool_call_id: 'c99', content: '<returncode>0</returncode><output>wrong_out</output>' }
      ]
    });
    assert.equal(mismatchedSteps.length, 2);
    assert.equal(mismatchedSteps[0].outputPreview, 'one_out');
    assert.equal(mismatchedSteps[1].outputPreview, '');
    assert.equal(mismatchedSteps[1].returncode, null);

    // Single command with tool_call_id and zero tool-role messages falls back to following user obs
    const fallbackIdSteps = extractShellCommandsFromTrajectory({
      messages: [
        {
          role: 'assistant',
          extra: {
            actions: [{ command: 'echo fallback_ok', tool_call_id: 'c-no-tool-msg' }]
          }
        },
        { role: 'user', content: '<returncode>0</returncode><output>fallback_out</output>' }
      ]
    });
    assert.equal(fallbackIdSteps.length, 1);
    assert.equal(fallbackIdSteps[0].returncode, 0);
    assert.equal(fallbackIdSteps[0].outputPreview, 'fallback_out');

    // Original action index preserved when filtering non-shell actions
    const steps = extractShellCommandsFromTrajectory({
      messages: [
        {
          role: 'assistant',
          extra: {
            actions: [
              { tool: 'read_note' },
              { command: 'pwd' }
            ]
          }
        },
        { role: 'tool', content: '<returncode>0</returncode><output>first_non_shell</output>' },
        { role: 'tool', content: '<returncode>0</returncode><output>/workspace</output>' }
      ]
    });
    assert.equal(steps.length, 1);
    assert.equal(steps[0].command, 'pwd');
    assert.equal(steps[0].outputPreview, '/workspace');

    // Unexercised rule with targetedFailureEpisodes > 0 stays unexercised
    const probe = renderTrajectoryCustomizationProbeHtml({
      acceptedRules: [
        { id: 'R_ZERO', action: 'HOLD_TOOL_PATTERN', truePositiveHits: 0, targetedFailureEpisodes: 2, commandRegex: 'foo_bar' }
      ]
    });
    assert.deepEqual(probe.designGapsRevealed.unexercisedAcceptedRuleIds, ['R_ZERO']);

    // Empty evidence does NOT emit positive coverage claim
    const emptyProbe = renderTrajectoryCustomizationProbeHtml({});
    assert.doesNotMatch(emptyProbe.html, /All observed failure modes in this slice are covered/);
  });

  it('scale-policy & HTTP server: reset trials on config change, strict string validation, gemini-4-carbon/gpt-6 frontier tiers, >500/>2000 400s', async () => {
    assert.equal(resolveScaleProfile({ model: 'gemini-4-carbon' }).tier, SCALE_TIERS.FRONTIER_REASONING);
    assert.equal(resolveScaleProfile({ model: 'gpt-6.3-astra' }).tier, SCALE_TIERS.FRONTIER_REASONING);

    const db = openSqliteDb(':memory:');
    try {
      const reg = createComponentEcosystemRegistry({ db });
      const t1 = reg.recordTrialEvaluation({
        configId: 'demo',
        scaleTier: 'SMALL_MODEL',
        selectedComponents: ['floor:static_policy'],
        mergedSpec: { v: 1 },
        passedVerifyStop: true,
        minTrialsToVerify: 2
      });
      assert.equal(t1.trialsRun, 1);
      assert.equal(t1.verified, false);

      const t2 = reg.recordTrialEvaluation({
        configId: 'demo',
        scaleTier: 'SMALL_MODEL',
        selectedComponents: ['floor:static_policy'],
        mergedSpec: { v: 2 },
        passedVerifyStop: true,
        minTrialsToVerify: 2
      });
      assert.equal(t2.trialsRun, 1);
      assert.equal(t2.verified, false);

      // canonicalizeJson treats undefined object properties & array items identically across JSON round-trip
      const t3 = reg.recordTrialEvaluation({
        configId: 'demo',
        scaleTier: 'SMALL_MODEL',
        selectedComponents: ['floor:static_policy'],
        mergedSpec: { v: 2, omitted: undefined },
        passedVerifyStop: true,
        minTrialsToVerify: 3
      });
      assert.equal(t3.trialsRun, 2);
      const t4 = reg.recordTrialEvaluation({
        configId: 'demo',
        scaleTier: 'SMALL_MODEL',
        selectedComponents: ['floor:static_policy'],
        mergedSpec: { v: 3, omitted: undefined, list: [1, undefined] },
        passedVerifyStop: true,
        minTrialsToVerify: 2
      });
      assert.equal(t4.trialsRun, 1);
      const t5 = reg.recordTrialEvaluation({
        configId: 'demo',
        scaleTier: 'SMALL_MODEL',
        selectedComponents: ['floor:static_policy'],
        mergedSpec: { v: 3, list: [1, null] },
        passedVerifyStop: true,
        minTrialsToVerify: 2
      });
      assert.equal(t5.trialsRun, 2);
      assert.equal(t5.verified, false);

      // Sparse arrays canonicalize identically to JSON.stringify ([null])
      const sparseSpec = { v: 4, sparse: Array(1) };
      const tSparse1 = reg.recordTrialEvaluation({
        configId: 'demo',
        scaleTier: 'SMALL_MODEL',
        selectedComponents: ['floor:static_policy'],
        mergedSpec: sparseSpec,
        passedVerifyStop: true,
        minTrialsToVerify: 2
      });
      assert.equal(tSparse1.trialsRun, 1);
      const tSparse2 = reg.recordTrialEvaluation({
        configId: 'demo',
        scaleTier: 'SMALL_MODEL',
        selectedComponents: ['floor:static_policy'],
        mergedSpec: JSON.parse(JSON.stringify(sparseSpec)),
        passedVerifyStop: true,
        minTrialsToVerify: 2
      });
      assert.equal(tSparse2.trialsRun, 2);
      assert.equal(tSparse2.verified, false);

      assert.throws(() => reg.recordTrialEvaluation({
        configId: {},
        scaleTier: 'SMALL_MODEL',
        selectedComponents: ['floor:static_policy']
      }));
      assert.throws(() => reg.recordTrialEvaluation({
        configId: 'demo2',
        scaleTier: ['SMALL_MODEL'],
        selectedComponents: ['floor:static_policy']
      }));
    } finally {
      db.close();
    }

    // MCP inputSchema includes v0.2.2 optional properties
    const startTool = GROUNDED_MCP_TOOLS.find((t) => t.name === 'krusch_grounded_session_start');
    const interceptTool = GROUNDED_MCP_TOOLS.find((t) => t.name === 'krusch_grounded_intercept');
    const outcomeTool = GROUNDED_MCP_TOOLS.find((t) => t.name === 'krusch_grounded_outcome');
    const verifyTool = GROUNDED_MCP_TOOLS.find((t) => t.name === 'krusch_grounded_verify_stop');
    assert.ok(startTool.inputSchema.properties.enable_prism_guard);
    assert.ok(interceptTool.inputSchema.properties.prism_endpoint);
    assert.ok(interceptTool.inputSchema.properties.prism_questions);
    assert.ok(outcomeTool.inputSchema.properties.output_contract);
    assert.ok(verifyTool.inputSchema.properties.sql_state_invariants);

    // HTTP server validations
    const { server, close } = buildServer({ dbPath: ':memory:' });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    const base = `http://127.0.0.1:${port}`;
    try {
      // >2000 documents -> 400
      const docsRes = await fetch(`${base}/api/epistemic/premise-gate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: 'test?', documents: Array.from({ length: 2001 }, () => 'd') })
      });
      assert.equal(docsRes.status, 400);

      // >500 existingRows -> 400
      const rowsRes = await fetch(`${base}/api/evidence/displace`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ existingRows: Array.from({ length: 501 }, (_, i) => ({ id: i, text: 'x' })), incomingRows: [] })
      });
      assert.equal(rowsRes.status, 400);

      // >100 incomingRows -> 400
      const incomingRes = await fetch(`${base}/api/evidence/displace`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ existingRows: [], incomingRows: Array.from({ length: 101 }, (_, i) => ({ id: i, text: 'x' })) })
      });
      assert.equal(incomingRes.status, 400);

      // chronologicalOrder: "false" does not reverse intent
      const chronRes = await fetch(`${base}/api/evidence/displace`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          existingRows: [
            { id: 'late', text: 'later row', score: 0.9, tokenCount: 20, date: '2026-01-10' },
            { id: 'early', text: 'earlier row', score: 0.8, tokenCount: 20, date: '2026-01-01' }
          ],
          incomingRows: [],
          tokenCap: 500,
          chronologicalOrder: 'false'
        })
      });
      assert.equal(chronRes.status, 200);
      const chronJson = await chronRes.json();
      assert.deepEqual(chronJson.data.rows.map((r) => r.id), ['late', 'early']);

      // Non-string toolName / configId / scaleTier -> 400
      const toolRes = await fetch(`${base}/api/tool/validate-write-commit`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ toolName: false, rules: [{}] })
      });
      assert.equal(toolRes.status, 400);

      const compRes = await fetch(`${base}/api/components/evaluate-trial`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ configId: {}, scaleTier: ['SMALL_MODEL'], selectedComponents: ['floor:static_policy'] })
      });
      assert.equal(compRes.status, 400);
    } finally {
      await new Promise((resolve) => server.close(resolve));
      close();
    }
  });
});
