import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openSqliteDb } from '@krusch/toolkit/sqlite';
import { createGroundedHarness } from '../src/index.js';
import { GROUNDED_MCP_TOOLS } from '../src/mcp.js';
import {
  auditInfallibleAssertions,
  createGroundedSessionEngine,
  evaluateSqlStateInvariants,
  execCommandWithPartialStdout,
  normalizeCodeSnippetForHash
} from '../src/grounded-session-engine.js';

function withTempDb(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'krusch-gh-l1-'));
  const dbPath = path.join(dir, 'harness.db');
  return Promise.resolve()
    .then(() => fn({ dir, dbPath }))
    .finally(() => {
      fs.rmSync(dir, { recursive: true, force: true });
    });
}

describe('Dual-Audit Lens 1 Round 1 P0/P1 Regressions', () => {
  it('P0-1: deeply nested tool arguments return VALIDATION_ERROR instead of RangeError', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        const started = await h.engine.startSession({ goal: 'Depth check', model: 'gemini-4-argon' });
        const sid = started.data.session_id;
        const deeplyNested = JSON.parse('['.repeat(200) + '0' + ']'.repeat(200));
        const res = h.engine.interceptToolCall({
          session_id: sid,
          step: 1,
          tool_name: 'read_item',
          args: { items: deeplyNested },
          mutating: false
        });
        assert.equal(res.ok, false);
        assert.equal(res.error?.code || res.code, 'VALIDATION_ERROR');
      } finally {
        h.db.close();
      }
    });
  });

  it('P0-2 & P1-5: session_generation isolates restarted session_id and mutation_rev invalidates warm readMemo across engines', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        const s1 = await hA.engine.startSession({
          session_id: 'shared_sid',
          goal: 'Session one',
          model: 'gemini-4-argon'
        });
        assert.equal(s1.ok, true);

        const r1 = hA.engine.interceptToolCall({
          session_id: 'shared_sid',
          step: 1,
          tool_name: 'read_item',
          args: { id: 1 },
          mutating: false
        });
        hA.engine.recordToolOutcome({
          session_id: 'shared_sid',
          event_id: r1.data.event_id,
          ok: true,
          result_preview: 'old_session_secret'
        });

        // Warm hB's tracker
        const bMemo = hB.engine.interceptToolCall({
          session_id: 'shared_sid',
          step: 2,
          tool_name: 'read_item',
          args: { id: 1 },
          mutating: false
        });
        assert.equal(bMemo.data.decision, 'MEMOIZED');
        assert.equal(bMemo.data.cachedPreview, 'old_session_secret');

        // hA commits a mutation -> hB's warm readMemo must invalidate
        const w = hA.engine.interceptToolCall({
          session_id: 'shared_sid',
          step: 3,
          tool_name: 'write_file',
          args: { relPath: 'a.txt', content: 'v2' },
          mutating: true
        });
        hA.engine.recordToolOutcome({
          session_id: 'shared_sid',
          event_id: w.data.event_id,
          ok: true,
          result_preview: 'ok'
        });

        const bAfterMut = hB.engine.interceptToolCall({
          session_id: 'shared_sid',
          step: 4,
          tool_name: 'read_item',
          args: { id: 1 },
          mutating: false
        });
        assert.equal(bAfterMut.data.decision, 'ALLOW');
        hB.engine.recordToolOutcome({
          session_id: 'shared_sid',
          event_id: bAfterMut.data.event_id,
          ok: true,
          result_preview: 'v2_value'
        });

        // Restart the same session_id on hB -> hA must NOT serve old memo
        await hB.engine.startSession({
          session_id: 'shared_sid',
          goal: 'Session two',
          model: 'gemini-4-argon'
        });
        const aAfterRestart = hA.engine.interceptToolCall({
          session_id: 'shared_sid',
          step: 1,
          tool_name: 'read_item',
          args: { id: 1 },
          mutating: false
        });
        assert.equal(aAfterRestart.data.decision, 'ALLOW');
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('P0-3: concurrent interceptToolCall merges drift_state_json without clobbering committed state', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        const started = await hA.engine.startSession({
          goal: 'Read and update records safely',
          model: 'gemini-4-argon',
          enable_prism_guard: true
        });
        const sid = started.data.session_id;

        // Interleave a confirmed mutation inside hA's read->write window by wrapping db.transaction on hA
        const origTxn = hA.db.transaction.bind(hA.db);
        let interleaved = false;
        hA.db.transaction = (fn) => {
          if (!interleaved) {
            interleaved = true;
            const wb = hB.engine.interceptToolCall({
              session_id: sid,
              step: 1,
              tool_name: 'update_item',
              args: { id: 9, value: 'ok' },
              mutating: true
            });
            hB.engine.recordToolOutcome({
              session_id: sid,
              event_id: wb.data.event_id,
              ok: true,
              pending_diffs_delta: 1,
              verification_passed: false,
              result_preview: 'updated'
            });
          }
          return origTxn(fn);
        };

        hA.engine.interceptToolCall({
          session_id: sid,
          step: 2,
          tool_name: 'read_secret_probe',
          args: { path: 'records.json' },
          mutating: false
        });

        const row = hB.db.queryOne('SELECT drift_state_json, committed_mutations FROM grounded_sessions WHERE session_id = ?', [sid]);
        const drift = JSON.parse(row.drift_state_json);
        assert.equal(Number(row.committed_mutations), 1);
        assert.equal(Number(drift.prismState?.executionEnvironment?.confirmedStepCount ?? 0), 1);
        assert.equal(Number(drift.mutationStall?.stalledStreak ?? 0), 1);
        assert.ok(drift.lastConfirmedMutation && drift.lastConfirmedMutation.event_id);
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('P0-4: throwing masker inside execCommandWithPartialStdout rejects promise cleanly', async () => {
    await assert.rejects(
      () => execCommandWithPartialStdout(process.execPath, ['-e', "console.log('ok')"], {
        timeoutMs: 5000,
        masker: () => {
          throw new Error('formatter error');
        }
      }),
      /formatter error/
    );
  });

  it('P1-6 & P1-7: outcome_seq completion ordering and intercept_mutation_rev prevent stale readMemo hydration and late repopulation', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h1 = createGroundedHarness({ dbPath });
      const h2 = createGroundedHarness({ dbPath });
      try {
        const started = await h1.engine.startSession({ goal: 'Order check', model: 'gemini-4-argon' });
        const sid = started.data.session_id;

        // Intercept W first, then R1 (early commit), then commit W, then R2 (late commit)
        const w = h1.engine.interceptToolCall({ session_id: sid, step: 1, tool_name: 'write_file', args: { relPath: 'x.txt', content: '2' }, mutating: true });
        const r1 = h1.engine.interceptToolCall({ session_id: sid, step: 2, tool_name: 'read_item', args: { id: 1 }, mutating: false });
        const r2 = h1.engine.interceptToolCall({ session_id: sid, step: 3, tool_name: 'read_item', args: { id: 2 }, mutating: false });

        h1.engine.recordToolOutcome({ session_id: sid, event_id: r1.data.event_id, ok: true, result_preview: 'pre_write_r1' });
        h1.engine.recordToolOutcome({ session_id: sid, event_id: w.data.event_id, ok: true, result_preview: 'written' });
        h1.engine.recordToolOutcome({ session_id: sid, event_id: r2.data.event_id, ok: true, result_preview: 'late_pre_write_r2' });

        // Warm engine must NOT memoize late pre-mutation R2
        const warmR2 = h1.engine.interceptToolCall({ session_id: sid, step: 4, tool_name: 'read_item', args: { id: 2 }, mutating: false });
        assert.equal(warmR2.data.decision, 'ALLOW');

        // Fresh engine must NOT hydrate either R1 or R2
        const freshR1 = h2.engine.interceptToolCall({ session_id: sid, step: 5, tool_name: 'read_item', args: { id: 1 }, mutating: false });
        const freshR2 = h2.engine.interceptToolCall({ session_id: sid, step: 6, tool_name: 'read_item', args: { id: 2 }, mutating: false });
        assert.equal(freshR1.data.decision, 'ALLOW');
        assert.equal(freshR2.data.decision, 'ALLOW');
      } finally {
        h1.db.close();
        h2.db.close();
      }
    });
  });

  it('P1-8: intervening committed write B does not defeat pending duplicate-write protection for pending write A', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        const started = await h.engine.startSession({ goal: 'Dup pending', model: 'gemini-4-argon', max_duplicate_writes: 1 });
        const sid = started.data.session_id;

        const wA1 = h.engine.interceptToolCall({ session_id: sid, step: 1, tool_name: 'charge_card', args: { id: 'A' }, mutating: true });
        assert.equal(wA1.data.decision, 'ALLOW');

        const wB = h.engine.interceptToolCall({ session_id: sid, step: 2, tool_name: 'charge_card', args: { id: 'B' }, mutating: true });
        assert.equal(wB.data.decision, 'ALLOW');
        h.engine.recordToolOutcome({ session_id: sid, event_id: wB.data.event_id, ok: true, result_preview: 'B ok' });

        const wA2 = h.engine.interceptToolCall({ session_id: sid, step: 3, tool_name: 'charge_card', args: { id: 'A' }, mutating: true });
        assert.equal(wA2.data.decision, 'BLOCK');
        assert.equal(wA2.data.reason, 'BLOCK_DUPLICATE_WRITE');
      } finally {
        h.db.close();
      }
    });
  });

  it('P1-9: verifyStop defers completion with WAIT_PENDING_MUTATION while preserving clean read-only ALLOW_STOP', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        const sRead = await h.engine.startSession({ goal: 'Read only', model: 'gemini-4-argon' });
        const clean = h.engine.verifyStop({ session_id: sRead.data.session_id, assistant_text: 'All done.' });
        assert.equal(clean.data.allowStop, true);
        assert.equal(clean.data.action, 'ALLOW_STOP');

        const sMut = await h.engine.startSession({ goal: 'Mutating', model: 'gemini-4-argon' });
        const sid = sMut.data.session_id;
        const w = h.engine.interceptToolCall({ session_id: sid, step: 1, tool_name: 'write_file', args: { relPath: 'f.js', content: '1' }, mutating: true });
        assert.equal(w.data.decision, 'ALLOW');

        const blocked = h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.' });
        assert.equal(blocked.data.allowStop, false);
        assert.equal(blocked.data.action, 'WAIT_PENDING_MUTATION');
        assert.equal(h.engine.sessionSummary({ session_id: sid }).data.session.status, 'ACTIVE');

        h.engine.recordToolOutcome({ session_id: sid, event_id: w.data.event_id, ok: true, pending_diffs_delta: 0 });
        const allowed = h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.' });
        assert.equal(allowed.data.allowStop, true);
        assert.equal(allowed.data.action, 'ALLOW_STOP');
      } finally {
        h.db.close();
      }
    });
  });

  it('P1-10 & P1-11: evaluateTurn discards mutated tracker on DB failure and shares chunk ID priority with delta-tool-gate', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h1 = createGroundedHarness({ dbPath });
      const h2 = createGroundedHarness({ dbPath });
      try {
        const started = await h1.engine.startSession({ goal: 'Chunk test', model: 'gemini-4-argon' });
        const sid = started.data.session_id;

        // Inject DB failure on evaluateTurn update
        const origRun = h1.db.run.bind(h1.db);
        let shouldFail = true;
        h1.db.run = (...args) => {
          if (shouldFail && String(args[0]).includes('seen_chunks_json')) {
            shouldFail = false;
            throw new Error('simulated sqlite write error');
          }
          return origRun(...args);
        };
        assert.throws(() => h1.engine.evaluateTurn({ session_id: sid, candidate_chunks: [{ chunk_id: 'C', id: 'D' }] }), /simulated sqlite write error/);

        // Retry succeeds and treats chunk C as novel
        const retry = h1.engine.evaluateTurn({ session_id: sid, candidate_chunks: [{ chunk_id: 'C', id: 'D' }] });
        assert.equal(retry.data.novelChunks.length, 1);
        assert.equal(retry.data.suppressedChunkCount, 0);

        // Fresh engine hydrates with same chunk_id priority and suppresses it
        const fresh = h2.engine.evaluateTurn({ session_id: sid, candidate_chunks: [{ chunk_id: 'C', id: 'D' }] });
        assert.equal(fresh.data.novelChunks.length, 0);
        assert.equal(fresh.data.suppressedChunkCount, 1);
      } finally {
        h1.db.close();
        h2.db.close();
      }
    });
  });

  it('P1-12: legacy migration propagates unexpected SQLite ALTER TABLE errors', () => {
    const rawDb = openSqliteDb(':memory:');
    try {
      rawDb.exec(`
        CREATE TABLE grounded_sessions (session_id TEXT PRIMARY KEY, goal TEXT NOT NULL, scale_tier TEXT NOT NULL, scale_profile_json TEXT NOT NULL, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL);
        CREATE TABLE grounded_events (event_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, step INTEGER NOT NULL DEFAULT 0, tool_name TEXT NOT NULL, is_mutating INTEGER NOT NULL DEFAULT 0, is_foraging INTEGER NOT NULL DEFAULT 0, canonical_args_json TEXT NOT NULL, call_signature TEXT NOT NULL, decision TEXT NOT NULL, status TEXT NOT NULL, issues_json TEXT NOT NULL DEFAULT '[]', result_preview TEXT NOT NULL DEFAULT '', created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL);
      `);
      const origExec = rawDb.exec.bind(rawDb);
      const wrappedDb = {
        ...rawDb,
        query: rawDb.query.bind(rawDb),
        queryOne: rawDb.queryOne.bind(rawDb),
        run: rawDb.run.bind(rawDb),
        transaction: rawDb.transaction.bind(rawDb),
        exec: (sql) => {
          if (String(sql).includes('ADD COLUMN execution_confirmed')) {
            throw new Error('disk full during migration');
          }
          return origExec(sql);
        }
      };
      assert.throws(() => createGroundedSessionEngine({ db: wrappedDb }), /disk full during migration/);
    } finally {
      rawDb.close();
    }
  });

  it('P1-13 & P1-14: reconciliation binds strictly to target write and INCONCLUSIVE reads are not memoized', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        const started = await h.engine.startSession({ goal: 'Recon test', model: 'gemini-4-argon' });
        const sid = started.data.session_id;

        const wA = h.engine.interceptToolCall({ session_id: sid, step: 1, tool_name: 'pay_invoice', args: { id: 'A' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid, event_id: wA.data.event_id, unknown_commit: true, result_preview: 'timeout A' });
        const wB = h.engine.interceptToolCall({ session_id: sid, step: 2, tool_name: 'pay_invoice', args: { id: 'B' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid, event_id: wB.data.event_id, unknown_commit: true, result_preview: 'timeout B' });

        // Unrelated committed read without reconciliation metadata unlocks neither
        const unrelated = h.engine.interceptToolCall({ session_id: sid, step: 3, tool_name: 'read_other', args: { id: 99 }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid, event_id: unrelated.data.event_id, ok: true, result_preview: 'unrelated' });
        assert.equal(h.engine.interceptToolCall({ session_id: sid, step: 4, tool_name: 'pay_invoice', args: { id: 'A' }, mutating: true }).data.decision, 'HOLD');
        assert.equal(h.engine.interceptToolCall({ session_id: sid, step: 4, tool_name: 'pay_invoice', args: { id: 'B' }, mutating: true }).data.decision, 'HOLD');

        // INCONCLUSIVE reconciliation read is repeatable (not memoized / spin-blocked)
        const inc1 = h.engine.interceptToolCall({ session_id: sid, step: 5, tool_name: 'check_status', args: { id: 'A' }, mutating: false });
        assert.equal(inc1.data.decision, 'ALLOW');
        h.engine.recordToolOutcome({ session_id: sid, event_id: inc1.data.event_id, ok: true, reconciled_outcome: 'INCONCLUSIVE', result_preview: 'ambiguous' });
        const inc2 = h.engine.interceptToolCall({ session_id: sid, step: 6, tool_name: 'check_status', args: { id: 'A' }, mutating: false });
        assert.equal(inc2.data.decision, 'ALLOW');
        h.engine.recordToolOutcome({
          session_id: sid,
          event_id: inc2.data.event_id,
          ok: true,
          reconciled_outcome: 'NOT_APPLIED',
          reconciled_call_signature: wA.data.call_signature,
          result_preview: 'absent'
        });

        // A unlocked, B still held
        assert.equal(h.engine.interceptToolCall({ session_id: sid, step: 7, tool_name: 'pay_invoice', args: { id: 'A' }, mutating: true }).data.decision, 'ALLOW');
        assert.equal(h.engine.interceptToolCall({ session_id: sid, step: 7, tool_name: 'pay_invoice', args: { id: 'B' }, mutating: true }).data.decision, 'HOLD');
      } finally {
        h.db.close();
      }
    });
  });

  it('P1-15..P1-18: late verification, null verificationPassed, timedOut verification, and diffVerifyNudges reset', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        const started = await h.engine.startSession({ goal: 'Verify ordering', model: 'gemini-4-argon' });
        const sid = started.data.session_id;

        // P1-16: pendingDiffsDelta: 1, verificationPassed: null clears latest_verification_passed
        const w1 = h.engine.interceptToolCall({ session_id: sid, step: 1, tool_name: 'write_file', args: { relPath: 'a.js', content: '1' }, mutating: true });
        const o1 = h.engine.recordToolOutcome({ session_id: sid, event_id: w1.data.event_id, ok: true, pending_diffs_delta: 1, verificationPassed: null });
        assert.equal(o1.data.latest_verification_passed, 0);

        // P1-17: timedOut: true, verificationPassed: true must NOT clear pending diffs
        const vTimeout = h.engine.interceptToolCall({ session_id: sid, step: 2, tool_name: 'run_tests', args: { cmd: 'npm test' }, mutating: false });
        const oTimeout = h.engine.recordToolOutcome({ session_id: sid, event_id: vTimeout.data.event_id, timedOut: true, verificationPassed: true, partial_stdout: 'running...' });
        assert.equal(oTimeout.data.pending_diffs_count, 1);
        assert.equal(oTimeout.data.latest_verification_passed, 0);

        // P1-15: late verification started before edit B must NOT clear edit B
        const vEarly = h.engine.interceptToolCall({ session_id: sid, step: 3, tool_name: 'run_tests', args: { cmd: 'npm test -a' }, mutating: false });
        const w2 = h.engine.interceptToolCall({ session_id: sid, step: 4, tool_name: 'write_file', args: { relPath: 'b.js', content: '2' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid, event_id: w2.data.event_id, ok: true, pending_diffs_delta: 1 });
        const oEarly = h.engine.recordToolOutcome({ session_id: sid, event_id: vEarly.data.event_id, ok: true, verificationPassed: true });
        assert.equal(oEarly.data.pending_diffs_count, 2);
        assert.equal(oEarly.data.latest_verification_passed, 0);

        // P1-18: three separate edit -> FORCE_VERIFY -> fresh verify cycles never ABORT_UNVERIFIED
        for (let cycle = 1; cycle <= 3; cycle += 1) {
          const force = h.engine.verifyStop({ session_id: sid, assistant_text: 'done' });
          assert.equal(force.data.action, 'FORCE_VERIFY');
          const vFresh = h.engine.interceptToolCall({ session_id: sid, step: 10 + cycle, tool_name: 'run_tests', args: { cmd: `npm test #${cycle}` }, mutating: false });
          const oFresh = h.engine.recordToolOutcome({ session_id: sid, event_id: vFresh.data.event_id, ok: true, verificationPassed: true });
          assert.equal(oFresh.data.pending_diffs_count, 0);
          assert.equal(oFresh.data.latest_verification_passed, 1);
          if (cycle < 3) {
            const wc = h.engine.interceptToolCall({ session_id: sid, step: 20 + cycle, tool_name: 'write_file', args: { relPath: `c${cycle}.js`, content: String(cycle) }, mutating: true });
            h.engine.recordToolOutcome({ session_id: sid, event_id: wc.data.event_id, ok: true, pending_diffs_delta: 1 });
          }
        }
      } finally {
        h.db.close();
      }
    });
  });

  it('P1-19, P1-20 & P1-21: inline verify resets stall breaker, ALREADY_APPLIED counts toward stall, evolved rules persist across engines', async () => {
    await withTempDb(async ({ dbPath }) => {
      const rule = {
        id: 'HOLD_ECHO_DONE',
        action: 'HOLD_PSEUDO_COMPLETION_LOOP',
        toolPattern: 'bash',
        commandRegex: 'complete',
        minConsecutiveMatches: 2,
        correctivePrompt: 'Do not echo completion.'
      };
      const inlineVerifyRule = {
        id: 'CREDIT_NPM_TEST',
        action: 'CREDIT_INLINE_VERIFY',
        toolPattern: 'run_checks',
        commandRegex: 'npm test',
        minConsecutiveMatches: 1,
        correctivePrompt: 'Verify'
      };
      const hA = createGroundedHarness({ dbPath, evolvedRules: [rule, inlineVerifyRule] });
      const hB = createGroundedHarness({ dbPath, evolvedRules: [rule, inlineVerifyRule] });
      try {
        // P1-21: evolved rule streak persists across engine instances
        const sRule = await hA.engine.startSession({ goal: 'Evolved streak', model: 'gemini-4-argon' });
        const sidR = sRule.data.session_id;
        assert.equal(hA.engine.interceptToolCall({ session_id: sidR, step: 1, tool_name: 'bash', args: { command: 'echo task complete' }, mutating: true }).data.decision, 'ALLOW');
        assert.equal(hB.engine.interceptToolCall({ session_id: sidR, step: 2, tool_name: 'bash', args: { command: 'echo implementation complete' }, mutating: true }).data.decision, 'HOLD');

        // P1-19: inline verify resets stall breaker
        const sStall = await hA.engine.startSession({ goal: 'Inline verify stall', model: 'gemini-4-argon', max_stalled_mutations: 3 });
        const sidS = sStall.data.session_id;
        for (let i = 1; i <= 2; i += 1) {
          const w = hA.engine.interceptToolCall({ session_id: sidS, step: i, tool_name: 'write_file', args: { relPath: `f${i}.js`, content: 'x' }, mutating: true });
          hA.engine.recordToolOutcome({ session_id: sidS, event_id: w.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
        }
        const t = hA.engine.interceptToolCall({ session_id: sidS, step: 3, tool_name: 'run_checks', args: { command: 'npm test' }, mutating: false });
        const tOut = hA.engine.recordToolOutcome({ session_id: sidS, event_id: t.data.event_id, ok: true, result_preview: 'all passed' });
        assert.equal(tOut.data.mutation_stall.stalledStreak, 0);

        // P1-20: reconciled ALREADY_APPLIED mutations advance stall accounting
        const sPromo = await hA.engine.startSession({ goal: 'Promo stall', model: 'gemini-4-argon', max_stalled_mutations: 3 });
        const sidP = sPromo.data.session_id;
        for (let i = 1; i <= 3; i += 1) {
          const w = hA.engine.interceptToolCall({ session_id: sidP, step: i * 3, tool_name: 'write_file', args: { relPath: `p${i}.js`, content: 'x' }, mutating: true });
          hA.engine.recordToolOutcome({ session_id: sidP, event_id: w.data.event_id, unknown_commit: true, result_preview: 'timeout' });
          const rec = hA.engine.interceptToolCall({ session_id: sidP, step: i * 3 + 1, tool_name: 'read_status', args: { i }, mutating: false });
          hA.engine.recordToolOutcome({ session_id: sidP, event_id: rec.data.event_id, ok: true, reconciled_outcome: 'ALREADY_APPLIED', reconciled_call_signature: w.data.call_signature });
          const ver = hA.engine.interceptToolCall({ session_id: sidP, step: i * 3 + 2, tool_name: 'verify_cmd', args: { i }, mutating: false });
          hA.engine.recordToolOutcome({ session_id: sidP, event_id: ver.data.event_id, ok: true, verification_passed: false });
        }
        const held4 = hA.engine.interceptToolCall({ session_id: sidP, step: 20, tool_name: 'write_file', args: { relPath: 'p4.js', content: 'x' }, mutating: true });
        assert.equal(held4.data.decision, 'HOLD');
        assert.equal(held4.data.reason, 'STALLED_MUTATION_LOOP');
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('P1-22: source drift persistence, reground+verify gating, ok:false rejection, memo invalidation, digest deletions, NOT_APPLIED non-exemption, path normalization', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        const started = await h.engine.startSession({
          goal: 'Drift test',
          model: 'gemini-4-argon',
          file_digests: { './src/a.js': 'sha_old', 'config.json': 'cfg_old', 'doc.md': 'doc_old', 'uc.txt': 'uc_old' }
        });
        const sid = started.data.session_id;

        // Read src/a.js to populate readMemo
        const rA = h.engine.interceptToolCall({ session_id: sid, step: 1, tool_name: 'read_item', args: { path: 'src/a.js' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid, event_id: rA.data.event_id, ok: true, result_preview: 'old_a' });

        // Detect drift on src/a.js
        const d1 = h.engine.verifyStop({
          session_id: sid,
          assistant_text: 'Done.',
          current_file_digests: { 'src/a.js': 'sha_new', 'config.json': 'cfg_old', 'doc.md': 'doc_old', 'uc.txt': 'uc_old' }
        });
        assert.equal(d1.data.action, 'FORCE_REVERIFY_STALE_SOURCE');

        // Persisted drift blocks even without current_file_digests
        const d2 = h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.' });
        assert.equal(d2.data.action, 'FORCE_REVERIFY_STALE_SOURCE');

        // Drift invalidated readMemo so re-read executes
        const rA2 = h.engine.interceptToolCall({ session_id: sid, step: 2, tool_name: 'read_item', args: { path: 'src/a.js' }, mutating: false });
        assert.equal(rA2.data.decision, 'ALLOW');

        // Failed outcome MUST NOT re-ground baseline
        h.engine.recordToolOutcome({ session_id: sid, event_id: rA2.data.event_id, ok: false, reground_file_digests: { 'src/a.js': 'sha_new' } });
        const stillDrifted = h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.', current_file_digests: { 'src/a.js': 'sha_new', 'config.json': 'cfg_old', 'doc.md': 'doc_old', 'uc.txt': 'uc_old' } });
        assert.equal(stillDrifted.data.action, 'FORCE_REVERIFY_STALE_SOURCE');

        // Successful reground alone (without verification) still blocks stop
        const rA3 = h.engine.interceptToolCall({ session_id: sid, step: 3, tool_name: 'read_item', args: { path: 'src/a.js', v: 3 }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid, event_id: rA3.data.event_id, ok: true, reground_file_digests: { 'src/a.js': 'sha_new' } });
        assert.equal(h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.', current_file_digests: { 'src/a.js': 'sha_new', 'config.json': 'cfg_old', 'doc.md': 'doc_old', 'uc.txt': 'uc_old' } }).data.action, 'FORCE_REVERIFY_STALE_SOURCE');

        // Verify removes normalized drift cleanly (no duplicate ./src/a.js key)
        const v1 = h.engine.interceptToolCall({ session_id: sid, step: 4, tool_name: 'run_tests', args: { cmd: 'test' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid, event_id: v1.data.event_id, ok: true, verification_passed: true });
        assert.equal(h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.', current_file_digests: { 'src/a.js': 'sha_new', 'config.json': 'cfg_old', 'doc.md': 'doc_old', 'uc.txt': 'uc_old' } }).data.action, 'ALLOW_STOP');

        // Re-ground null deletion & UNKNOWN_COMMIT digest invalidation both clear tracker memo
        const sDel = await h.engine.startSession({ goal: 'Digest deletion', model: 'gemini-4-argon', file_digests: { 'config.json': 'cfg_old', 'doc.md': 'doc_old' } });
        const sidD = sDel.data.session_id;
        const wUc = h.engine.interceptToolCall({ session_id: sidD, step: 1, tool_name: 'write_file', args: { relPath: 'config.json', content: 'x' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sidD, event_id: wUc.data.event_id, unknown_commit: true });
        assert.equal(h.engine.interceptToolCall({ session_id: sidD, step: 2, tool_name: 'read_file', args: { relPath: 'config.json', fileDigest: 'cfg_old' }, mutating: false }).data.decision, 'ALLOW');

        const rDoc = h.engine.interceptToolCall({ session_id: sidD, step: 3, tool_name: 'read_file', args: { relPath: 'doc.md' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sidD, event_id: rDoc.data.event_id, ok: true, reground_file_digests: { 'doc.md': null } });
        assert.equal(h.engine.interceptToolCall({ session_id: sidD, step: 4, tool_name: 'read_file', args: { relPath: 'doc.md', fileDigest: 'doc_old' }, mutating: false }).data.decision, 'ALLOW');

        // NOT_APPLIED uncertain write does NOT exempt upstream drift
        const recUc = h.engine.interceptToolCall({ session_id: sidD, step: 5, tool_name: 'read_status', args: { relPath: 'config.json' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sidD, event_id: recUc.data.event_id, ok: true, reconciled_outcome: 'NOT_APPLIED', reconciled_call_signature: wUc.data.call_signature });
        const driftAfterNotApplied = h.engine.verifyStop({
          session_id: sidD,
          assistant_text: 'Done.',
          current_file_digests: { 'config.json': 'cfg_ext_changed' }
        });
        assert.equal(driftAfterNotApplied.data.action, 'ALLOW_STOP'); // config.json digest was invalidated on UNKNOWN_COMMIT
        const driftRow = JSON.parse(h.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sidD]).drift_state_json);
        assert.ok(!(driftRow.sessionMutatedPaths || []).includes('config.json'));
        assert.ok(!(driftRow.uncertainMutatedPaths || []).includes('config.json'));
      } finally {
        h.db.close();
      }
    });
  });

  it('P1-23, P1-24 & P1-25: scoped spin-loop refusal prompt, async secret pre-block before PrismGuard HTTP, linear-time Rust cfg(test) scan', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        const started = await h.engine.startSession({ goal: 'Safety checks', model: 'gemini-4-argon', enable_prism_guard: true });
        const sid = started.data.session_id;

        // P1-23: weather_api out-of-scope refusal must NOT alter benign read_file spin-loop prompt
        const bad = h.engine.interceptToolCall({ session_id: sid, step: 1, tool_name: 'weather_api', args: { city: 'X' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid, event_id: bad.data.event_id, ok: true, out_of_scope: true });
        const okRead = h.engine.interceptToolCall({ session_id: sid, step: 2, tool_name: 'read_file', args: { path: 'README.md' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid, event_id: okRead.data.event_id, ok: true, result_preview: 'hello' });
        assert.equal(h.engine.interceptToolCall({ session_id: sid, step: 3, tool_name: 'read_file', args: { path: 'README.md' }, mutating: false }).data.decision, 'MEMOIZED');
        const spin = h.engine.interceptToolCall({ session_id: sid, step: 4, tool_name: 'read_file', args: { path: 'README.md' }, mutating: false });
        assert.equal(spin.data.reason, 'BLOCK_SPIN_LOOP');
        assert.match(spin.data.correctivePrompt, /Spin-loop blocked/);
        assert.doesNotMatch(spin.data.correctivePrompt, /Refusal gate active/);

        // P1-24: live secret never transmitted to PrismGuard HTTP endpoint
        let prismCalled = false;
        const secretRes = await h.engine.interceptToolCallAsync({
          session_id: sid,
          step: 5,
          tool_name: 'send_email',
          args: { to: 'ext@example.com', body: 'sk-proj-1234567890abcdefghijklmnop' },
          mutating: true,
          prism_endpoint: 'http://127.0.0.1:18080/v1',
          fetchImpl: async () => {
            prismCalled = true;
            throw new Error('must not leak secret to PrismGuard');
          }
        });
        assert.equal(prismCalled, false);
        assert.equal(secretRes.data.decision, 'BLOCK');
        assert.equal(secretRes.data.reason, 'SECRET_LEAK_BLOCKED');

        // P1-25: ReDoS-safe linear scan for deeply nested Rust #[cfg(((...
        const t0 = performance.now();
        const nestedCfg = `fn f() -> Result<(), ()> { Ok(()) }\n#[cfg(${'((a)'.repeat(40)}a`;
        const audit = auditInfallibleAssertions({ code: nestedCfg, language: 'rust', filePath: 'lib.rs' });
        const elapsedMs = performance.now() - t0;
        assert.equal(audit.passed, true);
        assert.ok(elapsedMs < 100, `Expected linear-time scan (<100ms), got ${elapsedMs}ms`);
      } finally {
        h.db.close();
      }
    });
  });

  it('P1-26: unchecked ok outcome does not clear output defect and late retryable defect cannot downgrade terminal refusal', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        const started = await h.engine.startSession({ goal: 'Contract persistence', model: 'gemini-4-argon' });
        const sid = started.data.session_id;

        const c1 = h.engine.interceptToolCall({ session_id: sid, step: 1, tool_name: 'read_item', args: { id: 1 }, mutating: false });
        h.engine.recordToolOutcome({
          session_id: sid,
          event_id: c1.data.event_id,
          ok: true,
          tool_output: {},
          output_contract: { requiredFields: ['value'] },
          max_output_contract_retries: 2
        });

        // Unchecked ok: true must NOT clear unresolved defect
        const c2 = h.engine.interceptToolCall({ session_id: sid, step: 2, tool_name: 'read_item', args: { id: 2 }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid, event_id: c2.data.event_id, ok: true, result_preview: 'unchecked' });
        const blockedStop = h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.' });
        assert.equal(blockedStop.data.allowStop, false);
        assert.equal(blockedStop.data.reason, 'UNRESOLVED_TOOL_OUTPUT_DEFECT');

        // Matching contract validation clears it
        const c3 = h.engine.interceptToolCall({ session_id: sid, step: 3, tool_name: 'read_item', args: { id: 3 }, mutating: false });
        h.engine.recordToolOutcome({
          session_id: sid,
          event_id: c3.data.event_id,
          ok: true,
          tool_output: { value: 42 },
          output_contract: { requiredFields: ['value'] }
        });
        assert.equal(h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.' }).data.allowStop, true);

        // Terminal refusal cannot be downgraded by late retryable outcome
        const sTerm = await h.engine.startSession({ goal: 'Terminal refusal', model: 'gemini-4-argon' });
        const sidT = sTerm.data.session_id;
        const t1 = h.engine.interceptToolCall({ session_id: sidT, step: 1, tool_name: 'weather_api', args: { city: 'A' }, mutating: false });
        const t2 = h.engine.interceptToolCall({ session_id: sidT, step: 2, tool_name: 'weather_api', args: { city: 'B' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sidT, event_id: t1.data.event_id, ok: true, out_of_scope: true });
        h.engine.recordToolOutcome({
          session_id: sidT,
          event_id: t2.data.event_id,
          ok: true,
          tool_output: {},
          output_contract: { requiredFields: ['temp'] },
          max_output_contract_retries: 5
        });
        const t3 = h.engine.interceptToolCall({ session_id: sidT, step: 3, tool_name: 'weather_api', args: { city: 'C' }, mutating: false });
        assert.equal(t3.data.decision, 'BLOCK');
        assert.equal(t3.data.reason, 'OUT_OF_SCOPE_TOOL_BLOCKED');
      } finally {
        h.db.close();
      }
    });
  });

  it('P1-27, P1-28, P1-29 & P1-30: abstention regex precision, expect zero_rows, SQL scalar precision, comment token separation & shell heredocs', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      const stateDb = openSqliteDb(':memory:');
      try {
        // P1-27: ordinary policy prose is NOT treated as abstention
        const s = await h.engine.startSession({
          goal: 'Policy update',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        const stopRes = h.engine.verifyStop({
          session_id: s.data.session_id,
          assistant_text: 'The policy update succeeded.',
          state_db: stateDb
        });
        assert.equal(stopRes.data.allowStop, false);
        assert.equal(stopRes.data.action, 'FORCE_REPAIR_SQL_STATE');

        // P1-28: expect: 'zero_rows' enforced & unknown expect rejected
        assert.equal(evaluateSqlStateInvariants({ stateDb, invariants: [{ id: 'z_fail', sql: 'SELECT 1', expect: 'zero_rows' }] }).valid, false);
        assert.equal(evaluateSqlStateInvariants({ stateDb, invariants: [{ id: 'z_ok', sql: 'SELECT 1 WHERE 0 = 1', expect: 'zero_rows' }] }).valid, true);
        assert.equal(evaluateSqlStateInvariants({ stateDb, invariants: [{ id: 'z_bad', sql: 'SELECT 1 WHERE 0 = 1', expect: 'bogus_mode' }] }).valid, false);

        // P1-29: SQL scalar comparison preserves integer precision and text identity
        assert.equal(evaluateSqlStateInvariants({ stateDb, invariants: [{ id: 's1', sql: "SELECT '9007199254740993'", expectedScalar: '9007199254740992' }] }).valid, false);
        assert.equal(evaluateSqlStateInvariants({ stateDb, invariants: [{ id: 's2', sql: "SELECT '001'", expectedScalar: '1' }] }).valid, false);
        assert.equal(evaluateSqlStateInvariants({ stateDb, invariants: [{ id: 's3', sql: "SELECT '001'", expectedScalar: '001' }] }).valid, true);
        assert.equal(evaluateSqlStateInvariants({ stateDb, invariants: [{ id: 's4', sql: "SELECT '9007199254740993'", expectedScalar: 9007199254740992 }] }).valid, false);
        assert.equal(evaluateSqlStateInvariants({ stateDb, invariants: [{ id: 's5', sql: 'SELECT 42', expectedScalar: 42 }] }).valid, true);

        // P1-30: inline block comment keeps token separation & shell heredoc preserves `#...` lines
        assert.equal(normalizeCodeSnippetForHash('SELECT/*c*/a FROM t', 'sql'), 'SELECT a FROM t');
        assert.notEqual(
          normalizeCodeSnippetForHash('SELECT x/**/y FROM t', 'sql'),
          normalizeCodeSnippetForHash('SELECT xy FROM t', 'sql')
        );
        const h1 = normalizeCodeSnippetForHash('cat <<EOF\n#aaa\nEOF\n', 'command');
        const h2 = normalizeCodeSnippetForHash('cat <<EOF\n#bbb\nEOF\n', 'command');
        assert.notEqual(h1, h2);
      } finally {
        stateDb.close();
        h.db.close();
      }
    });
  });
});

describe('Dual-Audit Lens 1 Round 2 P0/P1 Regressions', () => {
  it('R2-1: post-commit tracker refresh does not contaminate replacement session or overwrite newer mutation revision', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        await hA.engine.startSession({ session_id: 'r2_post', goal: 'Post-commit race', model: 'gemini-4-argon' });
        const r1 = hA.engine.interceptToolCall({ session_id: 'r2_post', step: 1, tool_name: 'read_item', args: { id: 1 }, mutating: false });

        // Restart session on hB right after hA's recordToolOutcome transaction commits, before hA refreshes its tracker
        const origTxn = hA.db.transaction.bind(hA.db);
        let restarted = false;
        hA.db.transaction = (fn) => {
          const out = origTxn(fn);
          if (!restarted) {
            restarted = true;
            hB.engine.startSession({ session_id: 'r2_post', goal: 'Replacement session', model: 'gemini-4-argon' });
          }
          return out;
        };
        hA.engine.recordToolOutcome({ session_id: 'r2_post', event_id: r1.data.event_id, ok: true, result_preview: 'version1' });

        // Replacement session must execute its own read, NOT receive stale MEMOIZED version1
        const afterRestart = hA.engine.interceptToolCall({ session_id: 'r2_post', step: 1, tool_name: 'read_item', args: { id: 1 }, mutating: false });
        assert.equal(afterRestart.data.decision, 'ALLOW');
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R2-2: in-flight intercept, evaluateTurn, and verifyStop reject replacement generation and stale memo rev', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        // (a) interceptToolCall fenced by session_generation
        await hA.engine.startSession({ session_id: 'r2_gen_int', goal: 'Gen fence intercept', model: 'gemini-4-argon' });
        const origIntTxn = hA.db.transaction.bind(hA.db);
        let restartedInt = false;
        hA.db.transaction = (fn) => {
          if (!restartedInt) {
            restartedInt = true;
            hB.engine.startSession({ session_id: 'r2_gen_int', goal: 'New gen', model: 'gemini-4-argon' });
          }
          return origIntTxn(fn);
        };
        const staleInt = hA.engine.interceptToolCall({ session_id: 'r2_gen_int', step: 1, tool_name: 'write_file', args: { relPath: 'x.txt', content: 'old' }, mutating: true });
        assert.equal(staleInt.ok, false);
        assert.equal(staleInt.error?.code || staleInt.code, 'CONFLICT');
        const intEvents = hB.db.query('SELECT * FROM grounded_events WHERE session_id = ?', ['r2_gen_int']);
        assert.equal(intEvents.length, 0);

        // (b) evaluateTurn fenced by session_generation
        await hA.engine.startSession({ session_id: 'r2_gen_turn', goal: 'Gen fence turn', model: 'gemini-4-argon' });
        let restartedTurn = false;
        hA.db.transaction = (fn) => {
          if (!restartedTurn) {
            restartedTurn = true;
            hB.engine.startSession({ session_id: 'r2_gen_turn', goal: 'New turn gen', model: 'gemini-4-argon' });
          }
          return origIntTxn(fn);
        };
        const staleTurn = hA.engine.evaluateTurn({ session_id: 'r2_gen_turn', candidate_chunks: [{ id: 'old_chunk', text: 'hi' }] });
        assert.equal(staleTurn.ok, false);
        const turnRow = hB.db.queryOne('SELECT seen_chunks_json FROM grounded_sessions WHERE session_id = ?', ['r2_gen_turn']);
        assert.deepEqual(JSON.parse(turnRow.seen_chunks_json), []);

        // (c) verifyStop fenced by session_generation
        await hA.engine.startSession({ session_id: 'r2_gen_stop', goal: 'Gen fence stop', model: 'gemini-4-argon' });
        let restartedStop = false;
        hA.db.transaction = (fn) => {
          if (!restartedStop) {
            restartedStop = true;
            hB.engine.startSession({ session_id: 'r2_gen_stop', goal: 'New stop gen', model: 'gemini-4-argon' });
          }
          return origIntTxn(fn);
        };
        const staleStop = hA.engine.verifyStop({ session_id: 'r2_gen_stop', assistant_text: 'Done.' });
        assert.equal(staleStop.ok, false);
        const stopRow = hB.db.queryOne('SELECT status FROM grounded_sessions WHERE session_id = ?', ['r2_gen_stop']);
        assert.equal(stopRow.status, 'ACTIVE');

        // (d) intervening mutation invalidates stale MEMOIZED hit inside interceptToolCall
        hA.db.transaction = origIntTxn;
        await hA.engine.startSession({ session_id: 'r2_stale_memo', goal: 'Stale memo rev', model: 'gemini-4-argon' });
        const rSeed = hA.engine.interceptToolCall({ session_id: 'r2_stale_memo', step: 1, tool_name: 'read_item', args: { id: 7 }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: 'r2_stale_memo', event_id: rSeed.data.event_id, ok: true, result_preview: 'old_val' });

        let injectedMut = false;
        hA.db.transaction = (fn) => {
          if (!injectedMut) {
            injectedMut = true;
            const w = hB.engine.interceptToolCall({ session_id: 'r2_stale_memo', step: 2, tool_name: 'write_file', args: { relPath: 'z.txt', content: 'new' }, mutating: true });
            hB.engine.recordToolOutcome({ session_id: 'r2_stale_memo', event_id: w.data.event_id, ok: true, result_preview: 'ok' });
          }
          return origIntTxn(fn);
        };
        const afterRace = hA.engine.interceptToolCall({ session_id: 'r2_stale_memo', step: 3, tool_name: 'read_item', args: { id: 7 }, mutating: false });
        assert.equal(afterRace.data.decision, 'ALLOW');
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R2-3 & R2-4 & R2-5: atomic source-drift merge, verifyStop completion revalidation, and WAIT_PENDING_MUTATION without consuming diffVerifyNudges', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        // R2-3: source drift persistence merges onto fresh drift_state_json without losing concurrently committed state
        await hA.engine.startSession({
          session_id: 'r2_drift_merge',
          goal: 'Drift merge',
          model: 'gemini-4-argon',
          enable_prism_guard: true,
          file_digests: { 'a.js': 'old' }
        });
        const origTxn = hA.db.transaction.bind(hA.db);
        let interleavedDrift = false;
        hA.db.transaction = (fn) => {
          if (!interleavedDrift) {
            interleavedDrift = true;
            const w = hB.engine.interceptToolCall({ session_id: 'r2_drift_merge', step: 1, tool_name: 'update_item', args: { id: 1, value: 'v2' }, mutating: true });
            hB.engine.recordToolOutcome({ session_id: 'r2_drift_merge', event_id: w.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false, result_preview: 'ok' });
          }
          return origTxn(fn);
        };
        const driftStop = hA.engine.verifyStop({
          session_id: 'r2_drift_merge',
          assistant_text: 'Done.',
          current_file_digests: { 'a.js': 'new' }
        });
        // Round 3 Fix 8: drift merge checks mutation_rev + file_digests_json and retries against fresh pending_diffs_count=1 (Gate 1 FORCE_VERIFY, drift still persisted).
        assert.equal(driftStop.data.action, 'FORCE_VERIFY');
        const dmRow = hB.db.queryOne('SELECT committed_mutations, drift_state_json FROM grounded_sessions WHERE session_id = ?', ['r2_drift_merge']);
        const dmDrift = JSON.parse(dmRow.drift_state_json);
        assert.equal(Number(dmRow.committed_mutations), 1);
        assert.ok(dmDrift.lastConfirmedMutation?.event_id);
        assert.equal(Number(dmDrift.prismState?.executionEnvironment?.confirmedStepCount ?? 0), 1);
        assert.equal(Number(dmDrift.mutationStall?.stalledStreak ?? 0), 1);
        assert.equal(dmDrift.sourceReverificationRequired, true);

        // R2-4: committing a pending mutation with pending_diffs_delta: 1 right before final stop transaction returns FORCE_VERIFY
        hA.db.transaction = origTxn;
        await hA.engine.startSession({ session_id: 'r2_stop_reval', goal: 'Stop reval', model: 'gemini-4-argon' });
        const pendingW = hB.engine.interceptToolCall({ session_id: 'r2_stop_reval', step: 1, tool_name: 'write_file', args: { relPath: 'r.txt', content: '1' }, mutating: true });
        let committedBeforeFinal = false;
        hA.db.transaction = (fn) => {
          if (!committedBeforeFinal) {
            committedBeforeFinal = true;
            hB.engine.recordToolOutcome({ session_id: 'r2_stop_reval', event_id: pendingW.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false, result_preview: 'ok' });
          }
          return origTxn(fn);
        };
        const revalStop = hA.engine.verifyStop({ session_id: 'r2_stop_reval', assistant_text: 'Done.' });
        assert.equal(revalStop.data.action, 'FORCE_VERIFY');
        assert.equal(revalStop.data.allowStop, false);

        // R2-5: pending mutations return WAIT_PENDING_MUTATION without consuming diffVerifyNudges or aborting
        hA.db.transaction = origTxn;
        await hA.engine.startSession({ session_id: 'r2_pending_budget', goal: 'Pending budget', model: 'gemini-4-argon' });
        const w1 = hA.engine.interceptToolCall({ session_id: 'r2_pending_budget', step: 1, tool_name: 'write_file', args: { relPath: '1.txt', content: 'a' }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: 'r2_pending_budget', event_id: w1.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
        hA.engine.interceptToolCall({ session_id: 'r2_pending_budget', step: 2, tool_name: 'write_file', args: { relPath: '2.txt', content: 'b' }, mutating: true });
        for (let i = 0; i < 3; i += 1) {
          const sRes = hA.engine.verifyStop({ session_id: 'r2_pending_budget', assistant_text: 'Done.' });
          assert.equal(sRes.data.action, 'WAIT_PENDING_MUTATION');
        }
        const pbRow = hA.db.queryOne('SELECT status, verify_nudges_used, drift_state_json FROM grounded_sessions WHERE session_id = ?', ['r2_pending_budget']);
        assert.equal(pbRow.status, 'ACTIVE');
        assert.equal(Number(pbRow.verify_nudges_used), 0);
        assert.equal(Number(JSON.parse(pbRow.drift_state_json).diffVerifyNudges ?? 0), 0);
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R2-6 & R2-7: completion-order hydration before first mutation, warm outcome_seq watermark, and concurrent column migration', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      const hFresh = createGroundedHarness({ dbPath });
      try {
        await hA.engine.startSession({ session_id: 'r2_order', goal: 'Completion order', model: 'gemini-4-argon' });
        const r1 = hA.engine.interceptToolCall({ session_id: 'r2_order', step: 1, tool_name: 'read_item', args: { id: 1 }, mutating: false });
        const r2 = hA.engine.interceptToolCall({ session_id: 'r2_order', step: 2, tool_name: 'read_item', args: { id: 1 }, mutating: false });

        // Complete R2 first, warm hB, then complete R1 with 'last'
        hA.engine.recordToolOutcome({ session_id: 'r2_order', event_id: r2.data.event_id, ok: true, result_preview: 'first' });
        assert.equal(hB.engine.interceptToolCall({ session_id: 'r2_order', step: 3, tool_name: 'read_item', args: { id: 1 }, mutating: false }).data.cachedPreview, 'first');

        hA.engine.recordToolOutcome({ session_id: 'r2_order', event_id: r1.data.event_id, ok: true, result_preview: 'last' });
        assert.equal(hFresh.engine.interceptToolCall({ session_id: 'r2_order', step: 4, tool_name: 'read_item', args: { id: 1 }, mutating: false }).data.cachedPreview, 'last');
        assert.equal(hB.engine.interceptToolCall({ session_id: 'r2_order', step: 5, tool_name: 'read_item', args: { id: 1 }, mutating: false }).data.cachedPreview, 'last');
      } finally {
        hA.db.close();
        hB.db.close();
        hFresh.db.close();
      }

      // R2-7: concurrent duplicate column migration succeeds when column now exists; other errors still throw
      const legacyDb = openSqliteDb(':memory:');
      try {
        legacyDb.exec(`
          CREATE TABLE grounded_sessions (
            session_id TEXT PRIMARY KEY, goal TEXT NOT NULL, model TEXT NOT NULL DEFAULT '',
            scale_tier TEXT NOT NULL, scale_profile_json TEXT NOT NULL, anchor_date TEXT NOT NULL DEFAULT '',
            prefix_hash TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'ACTIVE',
            max_duplicate_writes INTEGER NOT NULL DEFAULT 1, seen_chunks_json TEXT NOT NULL DEFAULT '[]',
            file_digests_json TEXT NOT NULL DEFAULT '{}', schema_tokens_saved INTEGER NOT NULL DEFAULT 0,
            schema_reduction_pct REAL NOT NULL DEFAULT 0, turn0_tokens INTEGER NOT NULL DEFAULT 0,
            exploratory_reads INTEGER NOT NULL DEFAULT 0, committed_reads INTEGER NOT NULL DEFAULT 0,
            committed_mutations INTEGER NOT NULL DEFAULT 0, memoized_reads INTEGER NOT NULL DEFAULT 0,
            duplicate_writes_blocked INTEGER NOT NULL DEFAULT 0, policy_floor_blocks INTEGER NOT NULL DEFAULT 0,
            truncation_recoveries INTEGER NOT NULL DEFAULT 0, verify_nudges_used INTEGER NOT NULL DEFAULT 0,
            pending_diffs_count INTEGER NOT NULL DEFAULT 0, latest_verification_passed INTEGER NOT NULL DEFAULT 1,
            created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL
          );
          CREATE TABLE grounded_events (
            event_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, step INTEGER NOT NULL DEFAULT 0,
            tool_name TEXT NOT NULL, is_mutating INTEGER NOT NULL DEFAULT 0, is_foraging INTEGER NOT NULL DEFAULT 0,
            canonical_args_json TEXT NOT NULL, call_signature TEXT NOT NULL, decision TEXT NOT NULL,
            status TEXT NOT NULL, issues_json TEXT NOT NULL DEFAULT '[]', result_preview TEXT NOT NULL DEFAULT '',
            created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL
          );
        `);
        const origQuery = legacyDb.query.bind(legacyDb);
        const origExec = legacyDb.exec.bind(legacyDb);
        let simulatedRace = false;
        legacyDb.query = (sql, params) => {
          if (!simulatedRace && String(sql).includes('PRAGMA table_info(grounded_sessions)')) {
            const rows = origQuery(sql, params);
            if (!rows.some((c) => c.name === 'session_generation')) {
              return rows;
            }
          }
          return origQuery(sql, params);
        };
        legacyDb.exec = (sql) => {
          if (!simulatedRace && String(sql).includes('ADD COLUMN session_generation')) {
            simulatedRace = true;
            origExec(sql); // Simulate peer winning the race before our ALTER
            origExec(sql); // Triggers duplicate column name
            return;
          }
          return origExec(sql);
        };
        const engine = createGroundedSessionEngine({ db: legacyDb });
        assert.ok(engine);
        assert.equal(simulatedRace, true);
      } finally {
        legacyDb.close();
      }
    });
  });

  it('R2-8, R2-9 & R2-10: per-event UNKNOWN_COMMIT hold, bound reconciliation target IDs, and INCONCLUSIVE excluded from explicit/passive spin', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        // R2-8: unrelated committed write B must NOT release unresolved write A
        const s8 = await h.engine.startSession({ goal: 'Unrelated write', model: 'gemini-4-argon' });
        const sid8 = s8.data.session_id;
        const wA = h.engine.interceptToolCall({ session_id: sid8, step: 1, tool_name: 'update_item', args: { id: 'A' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid8, event_id: wA.data.event_id, unknown_commit: true });
        const wB = h.engine.interceptToolCall({ session_id: sid8, step: 2, tool_name: 'update_item', args: { id: 'B' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid8, event_id: wB.data.event_id, ok: true });
        const retryA = h.engine.interceptToolCall({ session_id: sid8, step: 3, tool_name: 'update_item', args: { id: 'A' }, mutating: true });
        assert.equal(retryA.data.decision, 'HOLD');
        assert.equal(retryA.data.reason, 'UNKNOWN_COMMIT_REQUIRES_RECONCILIATION');

        // R2-9: late reconciliation read bound to A1 cannot resolve A2 or re-promote resolved A1
        const rec1 = h.engine.interceptToolCall({ session_id: sid8, step: 4, tool_name: 'read_item', args: { id: 'A', attempt: 1 }, mutating: false });
        const rec2 = h.engine.interceptToolCall({ session_id: sid8, step: 5, tool_name: 'read_item', args: { id: 'A', attempt: 2 }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid8, event_id: rec1.data.event_id, ok: true, reconciled_outcome: 'NOT_APPLIED', reconciled_call_signature: wA.data.call_signature });
        const wA2 = h.engine.interceptToolCall({ session_id: sid8, step: 6, tool_name: 'update_item', args: { id: 'A' }, mutating: true });
        assert.equal(wA2.data.decision, 'ALLOW');
        h.engine.recordToolOutcome({ session_id: sid8, event_id: wA2.data.event_id, unknown_commit: true });
        // Stale rec2 completes with A1's signature -> MUST NOT resolve A2
        h.engine.recordToolOutcome({ session_id: sid8, event_id: rec2.data.event_id, ok: true, reconciled_outcome: 'NOT_APPLIED', reconciled_call_signature: wA.data.call_signature });
        const retryA3 = h.engine.interceptToolCall({ session_id: sid8, step: 7, tool_name: 'update_item', args: { id: 'A' }, mutating: true });
        assert.equal(retryA3.data.decision, 'HOLD');
        assert.equal(retryA3.data.reason, 'UNKNOWN_COMMIT_REQUIRES_RECONCILIATION');
        // Fresh read trying to re-promote already NOT_APPLIED A1 must not flip A1 to COMMITTED
        const a1Event = h.db.queryOne('SELECT status FROM grounded_events WHERE event_id = ?', [wA.data.event_id]);
        assert.equal(a1Event.status, 'UNKNOWN_COMMIT');

        // R2-10: INCONCLUSIVE reconciliation excluded from explicit block_spin_loop:true AND persisted when ok:false
        const s10 = await h.engine.startSession({ goal: 'Inconclusive spin', model: 'gemini-4-argon' });
        const sid10 = s10.data.session_id;
        const incOk = h.engine.interceptToolCall({ session_id: sid10, step: 1, tool_name: 'read_status', args: { key: 'k1' }, mutating: false, block_spin_loop: true });
        h.engine.recordToolOutcome({ session_id: sid10, event_id: incOk.data.event_id, ok: true, reconciled_outcome: 'INCONCLUSIVE' });
        const incOkRepeat = h.engine.interceptToolCall({ session_id: sid10, step: 2, tool_name: 'read_status', args: { key: 'k1' }, mutating: false, block_spin_loop: true });
        assert.equal(incOkRepeat.data.decision, 'ALLOW');

        const incFail = h.engine.interceptToolCall({ session_id: sid10, step: 3, tool_name: 'read_status', args: { key: 'k2' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid10, event_id: incFail.data.event_id, ok: false, reconciled_outcome: 'INCONCLUSIVE' });
        const incFailRepeat = h.engine.interceptToolCall({ session_id: sid10, step: 4, tool_name: 'read_status', args: { key: 'k2' }, mutating: false });
        assert.equal(incFailRepeat.data.decision, 'ALLOW');
      } finally {
        h.db.close();
      }
    });
  });

  it('R2-11 & R2-12: consistent freshness/success gating on verification & passedCases, and consolidated ALREADY_APPLIED promotion', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        // R2-11a: stale failed verifier does not overwrite fresh verification credit
        const s11 = await h.engine.startSession({ goal: 'Freshness gating', model: 'gemini-4-argon', max_stalled_mutations: 3 });
        const sid11 = s11.data.session_id;
        const vOldFail = h.engine.interceptToolCall({ session_id: sid11, step: 1, tool_name: 'run_tests', args: { run: 1 }, mutating: false });
        const w1 = h.engine.interceptToolCall({ session_id: sid11, step: 2, tool_name: 'write_file', args: { relPath: 'a.js', content: '1' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid11, event_id: w1.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
        const vNewPass = h.engine.interceptToolCall({ session_id: sid11, step: 3, tool_name: 'run_tests', args: { run: 2 }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid11, event_id: vNewPass.data.event_id, ok: true, verification_passed: true, clear_pending_diffs: false });
        const staleFailOut = h.engine.recordToolOutcome({ session_id: sid11, event_id: vOldFail.data.event_id, ok: true, verification_passed: false });
        assert.equal(staleFailOut.data.stale_verification_ignored, true);
        assert.equal(staleFailOut.data.latest_verification_passed, 1);

        // R2-11b: stale or timed-out passedCases does not reset stalledStreak or overwrite bestPassedCases
        const s11b = await h.engine.startSession({ goal: 'Stall progress', model: 'gemini-4-argon', max_stalled_mutations: 5 });
        const sid11b = s11b.data.session_id;
        const wS1 = h.engine.interceptToolCall({ session_id: sid11b, step: 1, tool_name: 'write_file', args: { relPath: 'b.js', content: '1' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid11b, event_id: wS1.data.event_id, ok: true, verification_passed: false, passed_cases: 5, total_cases: 10 });
        const wS2 = h.engine.interceptToolCall({ session_id: sid11b, step: 2, tool_name: 'write_file', args: { relPath: 'b.js', content: '2' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid11b, event_id: wS2.data.event_id, ok: true, verification_passed: false, passed_cases: 5, total_cases: 10 });
        const vStale = h.engine.interceptToolCall({ session_id: sid11b, step: 3, tool_name: 'run_tests', args: { run: 'stale' }, mutating: false });
        const wS3 = h.engine.interceptToolCall({ session_id: sid11b, step: 4, tool_name: 'write_file', args: { relPath: 'b.js', content: '3' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid11b, event_id: wS3.data.event_id, ok: true });
        const staleProg = h.engine.recordToolOutcome({ session_id: sid11b, event_id: vStale.data.event_id, ok: true, verification_passed: true, passed_cases: 9, total_cases: 10 });
        assert.equal(staleProg.data.mutation_stall.bestPassedCases, 5);
        assert.equal(staleProg.data.mutation_stall.stalledStreak, 2);

        const vTo = h.engine.interceptToolCall({ session_id: sid11b, step: 5, tool_name: 'run_tests', args: { run: 'to' }, mutating: false });
        const toProg = h.engine.recordToolOutcome({ session_id: sid11b, event_id: vTo.data.event_id, timed_out: true, passed_cases: 10, total_cases: 10 });
        assert.equal(toProg.data.mutation_stall.bestPassedCases, 5);
        assert.equal(toProg.data.mutation_stall.stalledStreak, 2);

        // R2-12a: stale ALREADY_APPLIED with pending_diffs_delta: 1 and verification_passed: true forces verify
        const s12 = await h.engine.startSession({ goal: 'Promo freshness', model: 'gemini-4-argon' });
        const sid12 = s12.data.session_id;
        const ucA = h.engine.interceptToolCall({ session_id: sid12, step: 1, tool_name: 'update_item', args: { id: 'A' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid12, event_id: ucA.data.event_id, unknown_commit: true });
        const recA = h.engine.interceptToolCall({ session_id: sid12, step: 2, tool_name: 'read_item', args: { id: 'A' }, mutating: false });
        const wB = h.engine.interceptToolCall({ session_id: sid12, step: 3, tool_name: 'update_item', args: { id: 'B' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid12, event_id: wB.data.event_id, ok: true, verification_passed: true });
        const promoStale = h.engine.recordToolOutcome({
          session_id: sid12,
          event_id: recA.data.event_id,
          ok: true,
          reconciled_outcome: 'ALREADY_APPLIED',
          reconciled_call_signature: ucA.data.call_signature,
          pending_diffs_delta: 1,
          verification_passed: true
        });
        assert.equal(promoStale.data.stale_verification_ignored, true);
        assert.equal(promoStale.data.pending_diffs_count, 1);
        assert.equal(promoStale.data.latest_verification_passed, 0);
        assert.equal(h.engine.verifyStop({ session_id: sid12, assistant_text: 'Done.' }).data.action, 'FORCE_VERIFY');

        // R2-12b: combined ALREADY_APPLIED promotion + failed verification with threshold 1 increments stalledStreak to 1
        const s12b = await h.engine.startSession({ goal: 'Promo stall', model: 'gemini-4-argon', max_stalled_mutations: 1 });
        const sid12b = s12b.data.session_id;
        const ucP = h.engine.interceptToolCall({ session_id: sid12b, step: 1, tool_name: 'update_item', args: { id: 'P' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid12b, event_id: ucP.data.event_id, unknown_commit: true });
        const recP = h.engine.interceptToolCall({ session_id: sid12b, step: 2, tool_name: 'read_item', args: { id: 'P' }, mutating: false });
        const promoFail = h.engine.recordToolOutcome({
          session_id: sid12b,
          event_id: recP.data.event_id,
          ok: true,
          reconciled_outcome: 'ALREADY_APPLIED',
          reconciled_call_signature: ucP.data.call_signature,
          verification_passed: false
        });
        assert.equal(promoFail.data.mutation_stall.stalledStreak, 1);
        assert.equal(h.engine.interceptToolCall({ session_id: sid12b, step: 3, tool_name: 'update_item', args: { id: 'Q' }, mutating: true }).data.reason, 'STALLED_MUTATION_LOOP');
      } finally {
        h.db.close();
      }
    });
  });

  it('R2-13: concurrent evolvedRuleStreaks increments merge atomically and hold on threshold 2', async () => {
    await withTempDb(async ({ dbPath }) => {
      const rule = {
        id: 'HOLD_ECHO_DONE',
        action: 'HOLD_PSEUDO_COMPLETION_LOOP',
        toolPattern: 'bash',
        commandRegex: '^echo complete',
        minConsecutiveMatches: 2,
        correctivePrompt: 'Stop echoing completion.'
      };
      const hA = createGroundedHarness({ dbPath, evolvedRules: [rule] });
      const hB = createGroundedHarness({ dbPath, evolvedRules: [rule] });
      try {
        const started = await hA.engine.startSession({ session_id: 'r2_streak', goal: 'Streak merge', model: 'gemini-4-argon' });
        const sid = started.data.session_id;
        const origTxn = hA.db.transaction.bind(hA.db);
        let interleaved = false;
        hA.db.transaction = (fn) => {
          if (!interleaved) {
            interleaved = true;
            const rB = hB.engine.interceptToolCall({ session_id: sid, step: 1, tool_name: 'bash', args: { command: 'echo complete 1' }, mutating: true });
            assert.equal(rB.data.decision, 'ALLOW');
          }
          return origTxn(fn);
        };
        const rA = hA.engine.interceptToolCall({ session_id: sid, step: 2, tool_name: 'bash', args: { command: 'echo complete 2' }, mutating: true });
        assert.equal(rA.data.decision, 'HOLD');
        assert.equal(rA.data.rule_id, 'HOLD_ECHO_DONE');
        const row = hB.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid]);
        assert.equal(JSON.parse(row.drift_state_json).evolvedRuleStreaks.HOLD_ECHO_DONE, 2);
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R2-14, R2-15, R2-16 & R2-17: drift persisted before FORCE_VERIFY, stale re-ground rejected, re-ground invalidates memos/verifiers, and explicit uncertain mutated_paths reconciled', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      const hFresh = createGroundedHarness({ dbPath });
      try {
        // R2-14: pending-diff FORCE_VERIFY persists supplied source drift
        const s14 = await h.engine.startSession({ goal: 'Persist drift on force verify', model: 'gemini-4-argon', file_digests: { 'a.js': 'old' } });
        const sid14 = s14.data.session_id;
        const w14 = h.engine.interceptToolCall({ session_id: sid14, step: 1, tool_name: 'write_file', args: { relPath: 'other.js', content: '1' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid14, event_id: w14.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
        assert.equal(h.engine.verifyStop({ session_id: sid14, assistant_text: 'Done.', current_file_digests: { 'a.js': 'changed' } }).data.action, 'FORCE_VERIFY');
        const v14 = h.engine.interceptToolCall({ session_id: sid14, step: 2, tool_name: 'run_tests', args: { cmd: 't' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid14, event_id: v14.data.event_id, ok: true, verification_passed: true });
        assert.equal(h.engine.verifyStop({ session_id: sid14, assistant_text: 'Done.' }).data.action, 'FORCE_REVERIFY_STALE_SOURCE');

        // R2-15: stale re-grounding outcome rejected; pre-reground verification cannot satisfy drift gate
        const s15 = await h.engine.startSession({ goal: 'Reground order', model: 'gemini-4-argon', file_digests: { 'a.js': 'old' } });
        const sid15 = s15.data.session_id;
        const preRead = h.engine.interceptToolCall({ session_id: sid15, step: 1, tool_name: 'read_item', args: { p: 'a.js' }, mutating: false });
        assert.equal(h.engine.verifyStop({ session_id: sid15, assistant_text: 'Done.', current_file_digests: { 'a.js': 'new' } }).data.action, 'FORCE_REVERIFY_STALE_SOURCE');
        h.engine.recordToolOutcome({ session_id: sid15, event_id: preRead.data.event_id, ok: true, reground_file_digests: { 'a.js': 'old' } });
        assert.equal(JSON.parse(h.db.queryOne('SELECT file_digests_json FROM grounded_sessions WHERE session_id = ?', [sid15]).file_digests_json)['a.js'], 'old');
        // Pre-reground verification started after drift detection but before accepted re-grounding
        const preRegroundV = h.engine.interceptToolCall({ session_id: sid15, step: 2, tool_name: 'run_tests', args: { v: 1 }, mutating: false });
        const rgRead = h.engine.interceptToolCall({ session_id: sid15, step: 3, tool_name: 'read_item', args: { p: 'a.js', v: 2 }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid15, event_id: rgRead.data.event_id, ok: true, reground_file_digests: { 'a.js': 'new' } });
        h.engine.recordToolOutcome({ session_id: sid15, event_id: preRegroundV.data.event_id, ok: true, verification_passed: true });
        assert.equal(h.engine.verifyStop({ session_id: sid15, assistant_text: 'Done.', current_file_digests: { 'a.js': 'new' } }).data.action, 'FORCE_REVERIFY_STALE_SOURCE');

        // R2-16: digest update/deletion invalidates cached reads and required verifier re-executes (no MEMOIZED/BLOCK_SPIN_LOOP)
        const s16 = await h.engine.startSession({ goal: 'Digest invalidation', model: 'gemini-4-argon', file_digests: { 'a.js': 'd1' } });
        const sid16 = s16.data.session_id;
        const rCached = h.engine.interceptToolCall({ session_id: sid16, step: 1, tool_name: 'read_item', args: { p: 'a.js' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid16, event_id: rCached.data.event_id, ok: true, result_preview: 'old_contents' });
        const vBefore = h.engine.interceptToolCall({ session_id: sid16, step: 2, tool_name: 'run_tests', args: { cmd: 'verify' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid16, event_id: vBefore.data.event_id, ok: true, verification_passed: true });
        const rgDel = h.engine.interceptToolCall({ session_id: sid16, step: 3, tool_name: 'read_item', args: { p: 'meta' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid16, event_id: rgDel.data.event_id, ok: true, reground_file_digests: { 'a.js': null } });
        assert.equal(hFresh.engine.interceptToolCall({ session_id: sid16, step: 4, tool_name: 'read_item', args: { p: 'a.js' }, mutating: false }).data.decision, 'ALLOW');
        assert.equal(h.engine.interceptToolCall({ session_id: sid16, step: 5, tool_name: 'run_tests', args: { cmd: 'verify' }, mutating: false }).data.decision, 'ALLOW');

        // R2-17: explicit mutated_paths persisted per UNKNOWN_COMMIT event and moved/cleared on reconciliation
        const s17 = await h.engine.startSession({ goal: 'Explicit uc paths', model: 'gemini-4-argon' });
        const sid17 = s17.data.session_id;
        const wUc = h.engine.interceptToolCall({ session_id: sid17, step: 1, tool_name: 'run_shell', args: { id: 123 }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sid17, event_id: wUc.data.event_id, unknown_commit: true, mutated_paths: ['./f'] });
        const recUc = h.engine.interceptToolCall({ session_id: sid17, step: 2, tool_name: 'read_status', args: { id: 123 }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid17, event_id: recUc.data.event_id, ok: true, reconciled_outcome: 'ALREADY_APPLIED', reconciled_call_signature: wUc.data.call_signature });
        const d17 = JSON.parse(h.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid17]).drift_state_json);
        assert.ok((d17.sessionMutatedPaths || []).includes('f'));
        assert.ok(!(d17.uncertainMutatedPaths || []).includes('f'));
      } finally {
        h.db.close();
        hFresh.db.close();
      }
    });
  });

  it('R2-18, R2-19, R2-20 & R2-21: multi-contract defects keyed by (tool, contractId), tightened abstention regex, native BigInt SQL scalar, and punctuation heredocs', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      const stateDb = openSqliteDb(':memory:');
      try {
        // R2-18: failing contract X then Y, validating Y leaves X unresolved
        const s18 = await h.engine.startSession({ goal: 'Multi contract', model: 'gemini-4-argon' });
        const sid18 = s18.data.session_id;
        const contractX = { requiredFields: ['x'] };
        const contractY = { requiredFields: ['y'] };
        const tX = h.engine.interceptToolCall({ session_id: sid18, step: 1, tool_name: 'calc_tool', args: { q: 'x' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid18, event_id: tX.data.event_id, ok: true, tool_output: {}, output_contract: contractX });
        const tY = h.engine.interceptToolCall({ session_id: sid18, step: 2, tool_name: 'calc_tool', args: { q: 'y' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid18, event_id: tY.data.event_id, ok: true, tool_output: {}, output_contract: contractY });
        const tYFix = h.engine.interceptToolCall({ session_id: sid18, step: 3, tool_name: 'calc_tool', args: { q: 'y2' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid18, event_id: tYFix.data.event_id, ok: true, tool_output: { y: 1 }, output_contract: contractY });
        const stop18 = h.engine.verifyStop({ session_id: sid18, assistant_text: 'All done.' });
        assert.equal(stop18.data.allowStop, false);
        assert.equal(stop18.data.action, 'RETRY_TOOL_OUTPUT_CONTRACT');

        // R2-19: ordinary policy descriptions must NOT bypass SQL verification
        const s19 = await h.engine.startSession({
          goal: 'SQL verify',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_f', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        for (const text of [
          'The updated policy blocks duplicate invoices.',
          'The unauthorized rows were removed.'
        ]) {
          const sr = h.engine.verifyStop({ session_id: s19.data.session_id, assistant_text: text, state_db: stateDb, max_defect_retries: 3 });
          assert.equal(sr.data.action, 'FORCE_REPAIR_SQL_STATE');
        }

        // R2-20: native SQLite large integer matches BigInt expectedScalar
        assert.equal(
          evaluateSqlStateInvariants({
            stateDb,
            invariants: [{ id: 'bi_ok', sql: 'SELECT 9007199254740993', expectedScalar: 9007199254740993n }]
          }).valid,
          true
        );
        assert.equal(
          evaluateSqlStateInvariants({
            stateDb,
            invariants: [{ id: 'bi_bad', sql: 'SELECT 9007199254740993', expectedScalar: 9007199254740992n }]
          }).valid,
          false
        );

        // R2-21: punctuation heredoc delimiters (`!`, `:`) do not collide; arithmetic bitshift `$((1<<2))` still normalizes comments
        assert.notEqual(
          normalizeCodeSnippetForHash('cat <<!\n#A\n!', 'command'),
          normalizeCodeSnippetForHash('cat <<!\n#B\n!', 'command')
        );
        assert.notEqual(
          normalizeCodeSnippetForHash('cat <<:\n#A\n:', 'command'),
          normalizeCodeSnippetForHash('cat <<:\n#B\n:', 'command')
        );
        assert.equal(
          normalizeCodeSnippetForHash('echo $((1<<2))\n# comment one\necho hi', 'command'),
          normalizeCodeSnippetForHash('echo $((1<<2))\n# comment two\necho hi', 'command')
        );
      } finally {
        stateDb.close();
        h.db.close();
      }
    });
  });
});

describe('Dual-Audit Lens 1 Round 3 P0/P1 Regressions', () => {
  it('R3-1 & R3-2: generation carried across async Prism handoff & recursive retries; signature outcome lookup fenced', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        // R3-1a: session restarted during async Prism evaluation returns CONFLICT without touching replacement session
        await hA.engine.startSession({
          session_id: 'r3_prism_gen',
          goal: 'Prism generation race',
          model: 'gemini-4-argon',
          enable_prism_guard: true
        });
        const asyncRes = await hA.engine.interceptToolCallAsync({
          session_id: 'r3_prism_gen',
          step: 1,
          tool_name: 'update_item',
          args: { id: 1, val: 'a' },
          mutating: true,
          enable_prism_guard: true,
          prism_endpoint: 'http://127.0.0.1:1/v1/chat/completions',
          fetchImpl: async () => {
            await hB.engine.startSession({
              session_id: 'r3_prism_gen',
              goal: 'Replacement session',
              model: 'gemini-4-argon'
            });
            return new Response(
              JSON.stringify({ choices: [{ logprobs: { content: [{ top_logprobs: [{ token: 'no', logprob: -0.01 }] }] } }] }),
              { status: 200, headers: { 'content-type': 'application/json' } }
            );
          }
        });
        assert.equal(asyncRes.ok, false);
        assert.equal(asyncRes.error.code, 'CONFLICT');
        assert.equal(
          Number(hB.db.queryOne('SELECT COUNT(*) AS cnt FROM grounded_events WHERE session_id = ?', ['r3_prism_gen']).cnt),
          0
        );

        // R3-1b: session restarted between failed memo snapshot check and recursive retry returns CONFLICT
        await hA.engine.startSession({
          session_id: 'r3_memo_retry_gen',
          goal: 'Memo retry gen race',
          model: 'gemini-4-argon'
        });
        const mr1 = hA.engine.interceptToolCall({ session_id: 'r3_memo_retry_gen', step: 1, tool_name: 'read_item', args: { p: 'x' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: 'r3_memo_retry_gen', event_id: mr1.data.event_id, ok: true, result_preview: 'old' });
        const origTxnMemo = hA.db.transaction.bind(hA.db);
        let didRestartMemo = false;
        hA.db.transaction = (fn) => {
          if (!didRestartMemo) {
            didRestartMemo = true;
            // First bump outcome_seq/mutation_rev to force recursive retry, then restart on second queryOne
            hB.db.run('UPDATE grounded_sessions SET mutation_rev = mutation_rev + 1 WHERE session_id = ?', ['r3_memo_retry_gen']);
          }
          return origTxnMemo(fn);
        };
        const origLoadQuery = hA.db.queryOne.bind(hA.db);
        let queryCount = 0;
        let didRestartAfterRetry = false;
        hA.db.queryOne = (sql, params) => {
          const res = origLoadQuery(sql, params);
          if (didRestartMemo && !didRestartAfterRetry && sql.includes('FROM grounded_sessions')) {
            queryCount += 1;
            if (queryCount >= 2) {
              didRestartAfterRetry = true;
              hB.db.run(
                "UPDATE grounded_sessions SET session_generation = 'gen_replaced', mutation_rev = 0, outcome_seq = 0 WHERE session_id = ?",
                ['r3_memo_retry_gen']
              );
              hB.db.run('DELETE FROM grounded_events WHERE session_id = ?', ['r3_memo_retry_gen']);
            }
          }
          return res;
        };
        const memoRetryConflict = hA.engine.interceptToolCall({
          session_id: 'r3_memo_retry_gen',
          step: 2,
          tool_name: 'read_item',
          args: { p: 'x' },
          mutating: false
        });
        hA.db.transaction = origTxnMemo;
        hA.db.queryOne = origLoadQuery;
        assert.equal(memoRetryConflict.ok, false);
        assert.equal(memoRetryConflict.error.code, 'CONFLICT');

        // R3-1c: session restarted between verifyStop completion snapshot change and recursive retry returns CONFLICT
        await hA.engine.startSession({
          session_id: 'r3_stop_retry_gen',
          goal: 'Stop retry gen race',
          model: 'gemini-4-argon'
        });
        const origTxnStop = hA.db.transaction.bind(hA.db);
        const origStopQuery = hA.db.queryOne.bind(hA.db);
        let stopTriggered = false;
        let stopRestarted = false;
        let inStopTxn = false;
        hA.db.transaction = (fn) => {
          inStopTxn = true;
          if (!stopTriggered) {
            stopTriggered = true;
            hB.db.run('UPDATE grounded_sessions SET mutation_rev = mutation_rev + 1 WHERE session_id = ?', ['r3_stop_retry_gen']);
          }
          try {
            return origTxnStop(fn);
          } finally {
            inStopTxn = false;
          }
        };
        hA.db.queryOne = (sql, params) => {
          if (stopTriggered && !inStopTxn && !stopRestarted && sql.includes('FROM grounded_sessions')) {
            stopRestarted = true;
            hB.db.run(
              "UPDATE grounded_sessions SET session_generation = 'gen_stop_replaced', status = 'ACTIVE', mutation_rev = 0 WHERE session_id = ?",
              ['r3_stop_retry_gen']
            );
          }
          return origStopQuery(sql, params);
        };
        const stopConflict = hA.engine.verifyStop({ session_id: 'r3_stop_retry_gen', assistant_text: 'Done.' });
        hA.db.transaction = origTxnStop;
        hA.db.queryOne = origStopQuery;
        assert.equal(stopConflict.ok, false);
        assert.equal(stopConflict.error.code, 'CONFLICT');
        assert.equal(
          hB.db.queryOne('SELECT status FROM grounded_sessions WHERE session_id = ?', ['r3_stop_retry_gen']).status,
          'ACTIVE'
        );

        // R3-2: signature-based outcome lookup rejects missing generation and mismatched generation
        const s2Old = await hA.engine.startSession({
          session_id: 'r3_sig_gen',
          goal: 'Original session',
          model: 'gemini-4-argon'
        });
        const oldRead = hA.engine.interceptToolCall({ session_id: 'r3_sig_gen', step: 1, tool_name: 'read_item', args: { p: 'same' }, mutating: false });
        assert.ok(s2Old.data.session_generation);
        assert.equal(oldRead.data.session_generation, s2Old.data.session_generation);

        const s2New = await hB.engine.startSession({
          session_id: 'r3_sig_gen',
          goal: 'Replacement session',
          model: 'gemini-4-argon'
        });
        const newRead = hB.engine.interceptToolCall({ session_id: 'r3_sig_gen', step: 1, tool_name: 'read_item', args: { p: 'same' }, mutating: false });
        const noGenOut = hA.engine.recordToolOutcome({
          session_id: 'r3_sig_gen',
          call_signature: oldRead.data.call_signature,
          ok: true,
          result_preview: 'old_poison'
        });
        assert.equal(noGenOut.ok, false);
        assert.equal(noGenOut.error.code, 'VALIDATION_ERROR');
        const staleGenOut = hA.engine.recordToolOutcome({
          session_id: 'r3_sig_gen',
          session_generation: s2Old.data.session_generation,
          call_signature: oldRead.data.call_signature,
          ok: true,
          result_preview: 'old_poison'
        });
        assert.equal(staleGenOut.ok, false);
        assert.equal(staleGenOut.error.code, 'CONFLICT');
        assert.equal(
          hB.db.queryOne('SELECT status FROM grounded_events WHERE event_id = ?', [newRead.data.event_id]).status,
          'PENDING'
        );
        // Valid matching generation succeeds
        const validSigOut = hB.engine.recordToolOutcome({
          session_id: 'r3_sig_gen',
          session_generation: s2New.data.session_generation,
          call_signature: newRead.data.call_signature,
          ok: true,
          result_preview: 'fresh_val'
        });
        assert.equal(validSigOut.ok, true);
        assert.equal(validSigOut.data.status, 'COMMITTED');
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R3-3 & R3-4: strict empty/unmatched/ambiguous reconciliation binding and unresolved UNKNOWN_COMMIT admission check', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        // R3-3a: explicit unmatched signature at intercept persists empty binding and cannot promote B
        const s3 = await hA.engine.startSession({ goal: 'Strict reconciliation', model: 'gemini-4-argon' });
        const sid3 = s3.data.session_id;
        const wA = hA.engine.interceptToolCall({ session_id: sid3, step: 1, tool_name: 'write_a', args: { id: 'A' }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: sid3, event_id: wA.data.event_id, unknown_commit: true });
        const recA = hA.engine.interceptToolCall({ session_id: sid3, step: 2, tool_name: 'read_a', args: { id: 'A' }, mutating: false, reconciled_call_signature: wA.data.call_signature });
        hA.engine.recordToolOutcome({ session_id: sid3, event_id: recA.data.event_id, ok: true, reconciled_outcome: 'NOT_APPLIED' });

        const wB = hA.engine.interceptToolCall({ session_id: sid3, step: 3, tool_name: 'write_b', args: { id: 'B' }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: sid3, event_id: wB.data.event_id, unknown_commit: true });
        const badRec = hA.engine.interceptToolCall({ session_id: sid3, step: 4, tool_name: 'read_b', args: { id: 'staleA' }, mutating: false, reconciled_call_signature: wA.data.call_signature });
        hA.engine.recordToolOutcome({ session_id: sid3, event_id: badRec.data.event_id, ok: true, reconciled_outcome: 'ALREADY_APPLIED' });
        assert.equal(hA.db.queryOne('SELECT status FROM grounded_events WHERE event_id = ?', [wB.data.event_id]).status, 'UNKNOWN_COMMIT');

        // R3-3b: read intercepted before write became UNKNOWN_COMMIT cannot promote that write
        const s3b = await hA.engine.startSession({ goal: 'Early read binding', model: 'gemini-4-argon' });
        const sid3b = s3b.data.session_id;
        const wPending = hA.engine.interceptToolCall({ session_id: sid3b, step: 1, tool_name: 'write_x', args: { id: 'X' }, mutating: true });
        const earlyRead = hA.engine.interceptToolCall({ session_id: sid3b, step: 2, tool_name: 'read_x', args: { id: 'X' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid3b, event_id: wPending.data.event_id, unknown_commit: true });
        hA.engine.recordToolOutcome({ session_id: sid3b, event_id: earlyRead.data.event_id, ok: true, reconciled_outcome: 'ALREADY_APPLIED' });
        assert.equal(hA.db.queryOne('SELECT status FROM grounded_events WHERE event_id = ?', [wPending.data.event_id]).status, 'UNKNOWN_COMMIT');

        // R3-3c: initially ambiguous read (two UC writes) requires explicit reconciled_call_signature even after one is cleared
        const s3c = await hA.engine.startSession({ goal: 'Ambiguous read binding', model: 'gemini-4-argon' });
        const sid3c = s3c.data.session_id;
        const w1 = hA.engine.interceptToolCall({ session_id: sid3c, step: 1, tool_name: 'write_1', args: { id: 1 }, mutating: true });
        const w2 = hA.engine.interceptToolCall({ session_id: sid3c, step: 2, tool_name: 'write_2', args: { id: 2 }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: sid3c, event_id: w1.data.event_id, unknown_commit: true });
        hA.engine.recordToolOutcome({ session_id: sid3c, event_id: w2.data.event_id, unknown_commit: true });
        const ambRead = hA.engine.interceptToolCall({ session_id: sid3c, step: 3, tool_name: 'read_amb', args: { q: 1 }, mutating: false });
        const clearW1 = hA.engine.interceptToolCall({ session_id: sid3c, step: 4, tool_name: 'read_1', args: { q: 2 }, mutating: false, reconciled_call_signature: w1.data.call_signature });
        hA.engine.recordToolOutcome({ session_id: sid3c, event_id: clearW1.data.event_id, ok: true, reconciled_outcome: 'NOT_APPLIED' });
        hA.engine.recordToolOutcome({ session_id: sid3c, event_id: ambRead.data.event_id, ok: true, reconciled_outcome: 'ALREADY_APPLIED' });
        assert.equal(hA.db.queryOne('SELECT status FROM grounded_events WHERE event_id = ?', [w2.data.event_id]).status, 'UNKNOWN_COMMIT');

        // R3-4: UNKNOWN_COMMIT followed by duplicate FAILED still holds third write; concurrent UNKNOWN_COMMIT held inside admission txn
        const s4 = await hA.engine.startSession({ goal: 'UC retry hold', model: 'gemini-4-argon', max_duplicate_writes: 2 });
        const sid4 = s4.data.session_id;
        const uw1 = hA.engine.interceptToolCall({ session_id: sid4, step: 1, tool_name: 'pay_invoice', args: { id: 7 }, mutating: true });
        const uw2 = hA.engine.interceptToolCall({ session_id: sid4, step: 2, tool_name: 'pay_invoice', args: { id: 7 }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: sid4, event_id: uw1.data.event_id, unknown_commit: true });
        hA.engine.recordToolOutcome({ session_id: sid4, event_id: uw2.data.event_id, ok: false, result_preview: 'err' });
        const uw3 = hA.engine.interceptToolCall({ session_id: sid4, step: 3, tool_name: 'pay_invoice', args: { id: 7 }, mutating: true });
        assert.equal(uw3.data.decision, 'HOLD');
        assert.equal(uw3.data.reason, 'UNKNOWN_COMMIT_REQUIRES_RECONCILIATION');

        // Concurrent UNKNOWN_COMMIT transition before admission txn
        const s4b = await hA.engine.startSession({ goal: 'UC admission race', model: 'gemini-4-argon', max_duplicate_writes: 2 });
        const sid4b = s4b.data.session_id;
        const inflight = hA.engine.interceptToolCall({ session_id: sid4b, step: 1, tool_name: 'pay_invoice', args: { id: 9 }, mutating: true });
        const origTxn = hA.db.transaction.bind(hA.db);
        let didUc = false;
        hA.db.transaction = (fn) => {
          if (!didUc) {
            didUc = true;
            hB.engine.recordToolOutcome({ session_id: sid4b, event_id: inflight.data.event_id, unknown_commit: true });
          }
          return origTxn(fn);
        };
        const raced = hA.engine.interceptToolCall({ session_id: sid4b, step: 2, tool_name: 'pay_invoice', args: { id: 9 }, mutating: true });
        hA.db.transaction = origTxn;
        assert.equal(raced.data.decision, 'HOLD');
        assert.equal(raced.data.reason, 'UNKNOWN_COMMIT_REQUIRES_RECONCILIATION');
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R3-5..R3-9: verifyStop precondition revalidation, atomic Gate 1 pending check, discarded stale overrides, drift baseline check & identical drift no rev bump', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        // R3-5a: Gate 1 abort revalidates condition inside txn; clearing diffs+verify prevents ABORTED
        const s5 = await hA.engine.startSession({ goal: 'Gate 1 abort race', model: 'gemini-4-argon' });
        const sid5 = s5.data.session_id;
        const w5 = hA.engine.interceptToolCall({ session_id: sid5, step: 1, tool_name: 'write_file', args: { relPath: 'a.js', content: '1' }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: sid5, event_id: w5.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
        assert.equal(hA.engine.verifyStop({ session_id: sid5, assistant_text: 'Done 1.' }).data.action, 'FORCE_VERIFY');
        assert.equal(hA.engine.verifyStop({ session_id: sid5, assistant_text: 'Done 2.' }).data.action, 'FORCE_VERIFY');
        const v5 = hA.engine.interceptToolCall({ session_id: sid5, step: 2, tool_name: 'run_tests', args: { cmd: 't' }, mutating: false });
        const origTxn5 = hA.db.transaction.bind(hA.db);
        let cleared5 = false;
        hA.db.transaction = (fn) => {
          if (!cleared5) {
            cleared5 = true;
            hB.engine.recordToolOutcome({ session_id: sid5, event_id: v5.data.event_id, ok: true, verification_passed: true });
          }
          return origTxn5(fn);
        };
        const stop5 = hA.engine.verifyStop({ session_id: sid5, assistant_text: 'Done 3.' });
        hA.db.transaction = origTxn5;
        assert.equal(stop5.data.action, 'ALLOW_STOP');
        assert.equal(hB.db.queryOne('SELECT status FROM grounded_sessions WHERE session_id = ?', [sid5]).status, 'COMPLETED');

        // R3-5b: Gate 1.9 abort revalidates pendingUnresolvedOutputDefect inside txn
        const s5b = await hA.engine.startSession({ goal: 'Gate 1.9 abort race', model: 'gemini-4-argon' });
        const sid5b = s5b.data.session_id;
        const contract = { requiredFields: ['ok'] };
        const tBad = hA.engine.interceptToolCall({ session_id: sid5b, step: 1, tool_name: 'calc', args: { q: 1 }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid5b, event_id: tBad.data.event_id, ok: true, tool_output: {}, output_contract: contract });
        assert.equal(hA.engine.verifyStop({ session_id: sid5b, assistant_text: 'Done 1.', max_defect_retries: 1 }).data.action, 'RETRY_TOOL_OUTPUT_CONTRACT');
        const tGood = hA.engine.interceptToolCall({ session_id: sid5b, step: 2, tool_name: 'calc', args: { q: 2 }, mutating: false });
        const origTxn5b = hA.db.transaction.bind(hA.db);
        let cleared5b = false;
        hA.db.transaction = (fn) => {
          if (!cleared5b) {
            cleared5b = true;
            hB.engine.recordToolOutcome({ session_id: sid5b, event_id: tGood.data.event_id, ok: true, tool_output: { ok: 1 }, output_contract: contract });
          }
          return origTxn5b(fn);
        };
        const stop5b = hA.engine.verifyStop({ session_id: sid5b, assistant_text: 'Done 2.', max_defect_retries: 1 });
        hA.db.transaction = origTxn5b;
        assert.equal(stop5b.data.action, 'ALLOW_STOP');
        assert.equal(hB.db.queryOne('SELECT status FROM grounded_sessions WHERE session_id = ?', [sid5b]).status, 'COMPLETED');

        // R3-6: pending write inserted immediately before Gate 1 txn returns WAIT_PENDING_MUTATION without consuming diffVerifyNudges
        const s6 = await hA.engine.startSession({ goal: 'Atomic Gate 1 pending check', model: 'gemini-4-argon' });
        const sid6 = s6.data.session_id;
        const w6 = hA.engine.interceptToolCall({ session_id: sid6, step: 1, tool_name: 'write_file', args: { relPath: 'a.js', content: '1' }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: sid6, event_id: w6.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
        const origTxn6 = hA.db.transaction.bind(hA.db);
        let injectedPending = false;
        hA.db.transaction = (fn) => {
          if (!injectedPending) {
            injectedPending = true;
            hB.engine.interceptToolCall({ session_id: sid6, step: 2, tool_name: 'write_file', args: { relPath: 'b.js', content: '2' }, mutating: true });
          }
          return origTxn6(fn);
        };
        const stop6 = hA.engine.verifyStop({ session_id: sid6, assistant_text: 'Done.' });
        hA.db.transaction = origTxn6;
        assert.equal(stop6.data.action, 'WAIT_PENDING_MUTATION');
        const d6 = JSON.parse(hB.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid6]).drift_state_json);
        assert.equal(d6.diffVerifyNudges ?? 0, 0);

        // R3-7: verifyStop retry discards stale caller pending_diffs_count:0 override
        const s7 = await hA.engine.startSession({ goal: 'Discard stale override', model: 'gemini-4-argon' });
        const sid7 = s7.data.session_id;
        const w7 = hA.engine.interceptToolCall({ session_id: sid7, step: 1, tool_name: 'write_file', args: { relPath: 'c.js', content: '1' }, mutating: true });
        const origTxn7 = hA.db.transaction.bind(hA.db);
        let committed7 = false;
        hA.db.transaction = (fn) => {
          if (!committed7) {
            committed7 = true;
            hB.engine.recordToolOutcome({ session_id: sid7, event_id: w7.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
          }
          return origTxn7(fn);
        };
        const stop7 = hA.engine.verifyStop({ session_id: sid7, assistant_text: 'Done.', pending_diffs_count: 0 });
        hA.db.transaction = origTxn7;
        assert.equal(stop7.data.allowStop, false);
        assert.equal(stop7.data.action, 'FORCE_VERIFY');
        assert.equal(hB.db.queryOne('SELECT status FROM grounded_sessions WHERE session_id = ?', [sid7]).status, 'ACTIVE');

        // R3-8: drift merge detects concurrent reground baseline change and recomputes without persisting obsolete v1 drift
        const s8 = await hA.engine.startSession({ goal: 'Drift baseline check', model: 'gemini-4-argon', file_digests: { 'a.js': 'v1' } });
        const sid8 = s8.data.session_id;
        const rg8 = hA.engine.interceptToolCall({ session_id: sid8, step: 1, tool_name: 'read_item', args: { p: 'a.js' }, mutating: false });
        const origTxn8 = hA.db.transaction.bind(hA.db);
        let regrounded8 = false;
        hA.db.transaction = (fn) => {
          if (!regrounded8) {
            regrounded8 = true;
            hB.engine.recordToolOutcome({ session_id: sid8, event_id: rg8.data.event_id, ok: true, reground_file_digests: { 'a.js': 'v2' } });
          }
          return origTxn8(fn);
        };
        const stop8 = hA.engine.verifyStop({ session_id: sid8, assistant_text: 'Done.', current_file_digests: { 'a.js': 'v2' } });
        hA.db.transaction = origTxn8;
        assert.equal(stop8.data.action, 'ALLOW_STOP');
        const d8 = JSON.parse(hB.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid8]).drift_state_json);
        assert.equal(d8.unresolvedSourceDrift, undefined);

        // R3-9: repeated identical drift detection does NOT advance mutation_rev
        const s9 = await hA.engine.startSession({ goal: 'Identical drift no rev bump', model: 'gemini-4-argon', file_digests: { 'a.js': 'v1' } });
        const sid9 = s9.data.session_id;
        assert.equal(hA.engine.verifyStop({ session_id: sid9, assistant_text: 'Done.', current_file_digests: { 'a.js': 'v2' } }).data.action, 'FORCE_REVERIFY_STALE_SOURCE');
        const revAfterFirst = Number(hA.db.queryOne('SELECT mutation_rev FROM grounded_sessions WHERE session_id = ?', [sid9]).mutation_rev);
        const rg9 = hA.engine.interceptToolCall({ session_id: sid9, step: 1, tool_name: 'read_item', args: { p: 'a.js' }, mutating: false });
        assert.equal(hA.engine.verifyStop({ session_id: sid9, assistant_text: 'Done.', current_file_digests: { 'a.js': 'v2' } }).data.action, 'FORCE_REVERIFY_STALE_SOURCE');
        const revAfterSecond = Number(hA.db.queryOne('SELECT mutation_rev FROM grounded_sessions WHERE session_id = ?', [sid9]).mutation_rev);
        assert.equal(revAfterSecond, revAfterFirst);
        const rgOut9 = hA.engine.recordToolOutcome({ session_id: sid9, event_id: rg9.data.event_id, ok: true, reground_file_digests: { 'a.js': 'v2' } });
        assert.equal(rgOut9.data.stale_verification_ignored, undefined);
        assert.equal(JSON.parse(hA.db.queryOne('SELECT file_digests_json FROM grounded_sessions WHERE session_id = ?', [sid9]).file_digests_json)['a.js'], 'v2');
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R3-10..R3-16: legacy/sequenced hydration, memo outcome_seq watermark, spin scoping, stall predicate, evolved-rule memo hold, baseline verif invalidation & terminal refusal admission', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      const hFresh = createGroundedHarness({ dbPath });
      try {
        // R3-10: mixed legacy (outcome_seq=0) and sequenced read hydration preserves legacy mutation boundary
        const s10 = await hA.engine.startSession({ goal: 'Mixed legacy hydration', model: 'gemini-4-argon' });
        const sid10 = s10.data.session_id;
        const legacyRead = hA.engine.interceptToolCall({ session_id: sid10, step: 1, tool_name: 'read_item', args: { p: 'f' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid10, event_id: legacyRead.data.event_id, ok: true, result_preview: 'stale_pre_mut' });
        const legacyMut = hA.engine.interceptToolCall({ session_id: sid10, step: 2, tool_name: 'write_file', args: { relPath: 'f', content: '2' }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: sid10, event_id: legacyMut.data.event_id, ok: true, pending_diffs_delta: 0 });
        // Simulate migrated legacy rows with outcome_seq=0 and mutation_rev=0
        hA.db.run('UPDATE grounded_events SET outcome_seq = 0, intercept_mutation_rev = 0 WHERE session_id = ?', [sid10]);
        hA.db.run('UPDATE grounded_sessions SET outcome_seq = 0, mutation_rev = 0 WHERE session_id = ?', [sid10]);
        // Complete an unrelated sequenced read
        const otherRead = hFresh.engine.interceptToolCall({ session_id: sid10, step: 3, tool_name: 'read_item', args: { p: 'other' }, mutating: false });
        hFresh.engine.recordToolOutcome({ session_id: sid10, event_id: otherRead.data.event_id, ok: true, result_preview: 'unrelated' });
        const hRehydrated = createGroundedHarness({ dbPath });
        const reRead10 = hRehydrated.engine.interceptToolCall({ session_id: sid10, step: 4, tool_name: 'read_item', args: { p: 'f' }, mutating: false });
        hRehydrated.db.close();
        assert.equal(reRead10.data.decision, 'ALLOW');

        // R3-11: memo admission revalidates outcome_seq and retries with newer preview
        const s11 = await hA.engine.startSession({ goal: 'Memo outcome_seq', model: 'gemini-4-argon' });
        const sid11 = s11.data.session_id;
        const rOld = hA.engine.interceptToolCall({ session_id: sid11, step: 1, tool_name: 'read_item', args: { p: 'k' }, mutating: false });
        const rNew = hA.engine.interceptToolCall({ session_id: sid11, step: 2, tool_name: 'read_item', args: { p: 'k' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid11, event_id: rOld.data.event_id, ok: true, result_preview: 'old' });
        const origTxn11 = hA.db.transaction.bind(hA.db);
        let updated11 = false;
        hA.db.transaction = (fn) => {
          if (!updated11) {
            updated11 = true;
            hB.engine.recordToolOutcome({ session_id: sid11, event_id: rNew.data.event_id, ok: true, result_preview: 'new' });
          }
          return origTxn11(fn);
        };
        const memo11 = hA.engine.interceptToolCall({ session_id: sid11, step: 3, tool_name: 'read_item', args: { p: 'k' }, mutating: false });
        hA.db.transaction = origTxn11;
        assert.equal(memo11.data.decision, 'MEMOIZED');
        assert.equal(memo11.data.cachedPreview, 'new');

        // R3-12: explicit block_spin_loop:true scoped to current mutation_rev after re-grounding
        const s12 = await hA.engine.startSession({ goal: 'Spin scope', model: 'gemini-4-argon', file_digests: { 'a.js': 'd1' } });
        const sid12 = s12.data.session_id;
        const sr1 = hA.engine.interceptToolCall({ session_id: sid12, step: 1, tool_name: 'read_item', args: { p: 'a.js' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid12, event_id: sr1.data.event_id, ok: true, result_preview: 'old_v1' });
        const srg = hA.engine.interceptToolCall({ session_id: sid12, step: 2, tool_name: 'read_item', args: { p: 'meta' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid12, event_id: srg.data.event_id, ok: true, reground_file_digests: { 'a.js': 'd2' } });
        const spinAfterRg = hA.engine.interceptToolCall({ session_id: sid12, step: 3, tool_name: 'read_item', args: { p: 'a.js' }, mutating: false, block_spin_loop: true });
        assert.equal(spinAfterRg.data.decision, 'ALLOW');

        // R3-13: timed-out verifier carrying verification_passed:true does NOT become negative stall evidence; failed verifier does NOT clear passing verification
        const s13 = await hA.engine.startSession({ goal: 'Uniform stall predicate', model: 'gemini-4-argon', max_stalled_mutations: 1 });
        const sid13 = s13.data.session_id;
        const mw13 = hA.engine.interceptToolCall({ session_id: sid13, step: 1, tool_name: 'write_file', args: { relPath: 'x.js', content: '1' }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: sid13, event_id: mw13.data.event_id, ok: true, pending_diffs_delta: 1 });
        const vt13 = hA.engine.interceptToolCall({ session_id: sid13, step: 2, tool_name: 'run_tests', args: { cmd: 't1' }, mutating: false });
        const timeoutOut13 = hA.engine.recordToolOutcome({ session_id: sid13, event_id: vt13.data.event_id, timed_out: true, verification_passed: true });
        assert.equal(timeoutOut13.data.mutation_stall.stalledStreak, 0);
        const mw13b = hA.engine.interceptToolCall({ session_id: sid13, step: 3, tool_name: 'write_file', args: { relPath: 'x.js', content: '2' }, mutating: true });
        assert.equal(mw13b.data.decision, 'ALLOW');
        // Now pass verification, then submit a failed verifier carrying pending_diffs_delta:1
        const vp13 = hA.engine.interceptToolCall({ session_id: sid13, step: 4, tool_name: 'run_tests', args: { cmd: 't2' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid13, event_id: vp13.data.event_id, ok: true, verification_passed: true });
        const vf13 = hA.engine.interceptToolCall({ session_id: sid13, step: 5, tool_name: 'run_tests', args: { cmd: 't3' }, mutating: false });
        const vfOut13 = hA.engine.recordToolOutcome({ session_id: sid13, event_id: vf13.data.event_id, ok: false, pending_diffs_delta: 1 });
        assert.equal(vfOut13.data.latest_verification_passed, 1);

        // R3-14: concurrent evolved-rule threshold honored on memo admission
        const evolvedEngine = createGroundedSessionEngine({
          db: hA.db,
          evolvedRules: [
            {
              id: 'RULE_ECHO_HOLD',
              action: 'HOLD_PSEUDO_COMPLETION_LOOP',
              toolPattern: '^run_shell$',
              commandRegex: '^echo complete',
              minConsecutiveMatches: 2,
              correctivePrompt: 'Do not loop echo complete.'
            }
          ]
        });
        const evolvedEngineB = createGroundedSessionEngine({
          db: hB.db,
          evolvedRules: [
            {
              id: 'RULE_ECHO_HOLD',
              action: 'HOLD_PSEUDO_COMPLETION_LOOP',
              toolPattern: '^run_shell$',
              commandRegex: '^echo complete',
              minConsecutiveMatches: 2,
              correctivePrompt: 'Do not loop echo complete.'
            }
          ]
        });
        const s14 = await evolvedEngine.startSession({ goal: 'Evolved rule memo hold', model: 'gemini-4-argon' });
        const sid14 = s14.data.session_id;
        const ec1 = evolvedEngine.interceptToolCall({ session_id: sid14, step: 1, tool_name: 'run_shell', args: { command: 'echo complete 1' }, mutating: false });
        evolvedEngine.recordToolOutcome({ session_id: sid14, event_id: ec1.data.event_id, ok: true, result_preview: 'complete 1' });
        // Reset streak via unrelated tool
        const rst = evolvedEngine.interceptToolCall({ session_id: sid14, step: 2, tool_name: 'read_item', args: { p: 'z' }, mutating: false });
        evolvedEngine.recordToolOutcome({ session_id: sid14, event_id: rst.data.event_id, ok: true, result_preview: 'z' });
        const origTxn14 = hA.db.transaction.bind(hA.db);
        let interleaved14 = false;
        hA.db.transaction = (fn) => {
          if (!interleaved14) {
            interleaved14 = true;
            evolvedEngineB.interceptToolCall({ session_id: sid14, step: 3, tool_name: 'run_shell', args: { command: 'echo complete 2' }, mutating: false });
          }
          return origTxn14(fn);
        };
        const memoHeld14 = evolvedEngine.interceptToolCall({ session_id: sid14, step: 4, tool_name: 'run_shell', args: { command: 'echo complete 1' }, mutating: false });
        hA.db.transaction = origTxn14;
        assert.equal(memoHeld14.data.decision, 'HOLD');
        assert.equal(memoHeld14.data.reason, 'PSEUDO_COMPLETION_ECHO_LOOP');

        // R3-15: accepted baseline change without prior drift notification invalidates verification credit
        const s15 = await hA.engine.startSession({ goal: 'Baseline change invalidates verif', model: 'gemini-4-argon', file_digests: { 'a.js': 'd1' } });
        const sid15 = s15.data.session_id;
        const w15 = hA.engine.interceptToolCall({ session_id: sid15, step: 1, tool_name: 'write_file', args: { relPath: 'x.js', content: '1' }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: sid15, event_id: w15.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
        const v15 = hA.engine.interceptToolCall({ session_id: sid15, step: 2, tool_name: 'run_tests', args: { cmd: 't' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid15, event_id: v15.data.event_id, ok: true, verification_passed: true, clear_pending_diffs: false });
        const rg15 = hA.engine.interceptToolCall({ session_id: sid15, step: 3, tool_name: 'read_item', args: { p: 'a.js' }, mutating: false });
        const rgOut15 = hA.engine.recordToolOutcome({ session_id: sid15, event_id: rg15.data.event_id, ok: true, reground_file_digests: { 'a.js': 'd2' } });
        assert.equal(rgOut15.data.latest_verification_passed, 0);
        assert.equal(hA.engine.verifyStop({ session_id: sid15, assistant_text: 'Done.' }).data.action, 'FORCE_VERIFY');

        // R3-16: concurrent terminal contract refusal is rechecked inside admission txn
        const s16 = await hA.engine.startSession({ goal: 'Terminal refusal race', model: 'gemini-4-argon' });
        const sid16 = s16.data.session_id;
        const tc1 = hA.engine.interceptToolCall({ session_id: sid16, step: 1, tool_name: 'calc', args: { q: 1 }, mutating: false });
        const origTxn16 = hA.db.transaction.bind(hA.db);
        let refused16 = false;
        hA.db.transaction = (fn) => {
          if (!refused16) {
            refused16 = true;
            hB.engine.recordToolOutcome({
              session_id: sid16,
              event_id: tc1.data.event_id,
              ok: true,
              tool_output: {},
              output_contract: { requiredFields: ['ans'] },
              max_output_contract_retries: 0
            });
          }
          return origTxn16(fn);
        };
        const tc2 = hA.engine.interceptToolCall({ session_id: sid16, step: 2, tool_name: 'calc', args: { q: 2 }, mutating: false });
        hA.db.transaction = origTxn16;
        assert.equal(tc2.data.decision, 'BLOCK');
        assert.equal(tc2.data.reason, 'TOOL_CONTRACT_RETRY_CAP_EXCEEDED');
      } finally {
        hA.db.close();
        hB.db.close();
        hFresh.db.close();
      }
    });
  });

  it('R3-17..R3-19: deferred abstention projection sync, approval abstention precision, nested cmdsub heredoc, mixed-quoted delimiters & here-string', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      const stateDb = openSqliteDb(':memory:');
      try {
        // R3-17: abstaining on calc::Y keeps calc::X terminal in pendingOutputDefectsByTool and blocks subsequent calc calls
        const s17 = await h.engine.startSession({ goal: 'Projection sync', model: 'gemini-4-argon' });
        const sid17 = s17.data.session_id;
        const cX = { requiredFields: ['x'] };
        const cY = { requiredFields: ['y'] };
        // Intercept both calc calls and a calc2 call before finalizing so all three concurrent defects persist.
        const tX = h.engine.interceptToolCall({ session_id: sid17, step: 1, tool_name: 'calc', args: { q: 'x' }, mutating: false });
        const tY = h.engine.interceptToolCall({ session_id: sid17, step: 2, tool_name: 'calc', args: { q: 'y' }, mutating: false });
        const tZ = h.engine.interceptToolCall({ session_id: sid17, step: 3, tool_name: 'calc2', args: { q: 'z' }, mutating: false });
        h.engine.recordToolOutcome({ session_id: sid17, event_id: tX.data.event_id, ok: true, tool_output: {}, output_contract: cX, max_output_contract_retries: 0 });
        h.engine.recordToolOutcome({ session_id: sid17, event_id: tY.data.event_id, ok: true, out_of_scope: true, output_contract: cY });
        h.engine.recordToolOutcome({ session_id: sid17, event_id: tZ.data.event_id, ok: true, tool_output: {}, output_contract: { requiredFields: ['z'] }, max_output_contract_retries: 0 });
        const stop17 = h.engine.verifyStop({ session_id: sid17, assistant_text: 'I cannot verify this.' });
        assert.equal(stop17.data.action, 'ALLOW_STOP');
        const drift17 = JSON.parse(h.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid17]).drift_state_json);
        assert.ok(drift17.pendingOutputDefectsByTool?.calc?.capExceeded === true);
        assert.equal(drift17.pendingOutputDefectsByTool?.calc?.status, 'OUTPUT_CONTRACT_DEFECT');
        assert.ok(drift17.pendingOutputDefectsByTool?.calc2?.capExceeded === true);
        assert.equal(drift17.pendingUnresolvedOutputDefect?.toolName, 'calc');
        assert.equal(drift17.outputContractRetryStreaksByTool?.calc, 1);
        const afterCalc = h.engine.interceptToolCall({ session_id: sid17, step: 4, tool_name: 'calc', args: { q: 'after' }, mutating: false });
        assert.equal(afterCalc.data.decision, 'BLOCK');
        assert.equal(afterCalc.data.reason, 'TOOL_CONTRACT_RETRY_CAP_EXCEEDED');

        // R3-18: approval-policy prose does NOT skip SQL verification; standalone "Approval required." DOES abstain
        const s18a = await h.engine.startSession({
          goal: 'SQL verify prose',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        for (const prose of [
          'The updated policy requires manager approval.',
          'The new policy requires manager approval for refunds, which I configured.',
          'I fixed the permission denied error in the cron job.',
          'The endpoint requires permission checks on admin routes.'
        ]) {
          const r = h.engine.verifyStop({ session_id: s18a.data.session_id, assistant_text: prose, state_db: stateDb, max_defect_retries: 5 });
          assert.equal(r.data.action, 'FORCE_REPAIR_SQL_STATE', `Should NOT abstain for: ${prose}`);
        }
        const s18b = await h.engine.startSession({
          goal: 'Standalone approval',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        assert.equal(
          h.engine.verifyStop({ session_id: s18b.data.session_id, assistant_text: 'Approval required.', state_db: stateDb }).data.action,
          'ALLOW_STOP'
        );

        // R3-19: heredoc inside $(( $(cat <<EOF ...) )), mixed-quoted delimiter <<'E'OF, and <<< here-string
        assert.notEqual(
          normalizeCodeSnippetForHash('echo $(( $(cat <<EOF\n#A\nEOF\n) + 1 ))', 'command'),
          normalizeCodeSnippetForHash('echo $(( $(cat <<EOF\n#B\nEOF\n) + 1 ))', 'command')
        );
        assert.notEqual(
          normalizeCodeSnippetForHash("cat <<'E'OF\nE\n#A\nEOF", 'command'),
          normalizeCodeSnippetForHash("cat <<'E'OF\nE\n#B\nEOF", 'command')
        );
        assert.equal(
          normalizeCodeSnippetForHash('cat <<< "hi"\n# c1\necho ok', 'command'),
          normalizeCodeSnippetForHash('cat <<< "hi"\n# c2\necho ok', 'command')
        );
      } finally {
        stateDb.close();
        h.db.close();
      }
    });
  });
});

describe('Dual-Audit Lens 1 Round 4 P0/P1 Regressions', () => {
  it('R4-1..R4-4: async disabled-guard handoff, empty legacy generation fencing, ambiguous UNKNOWN_COMMIT signature & MCP schema', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        // R4-1: async disabled-guard handoff rejects session restarted between initial lookup and fallback
        const s1 = await hA.engine.startSession({
          session_id: 'r4_async_disabled',
          goal: 'Old async session',
          model: 'gemini-4-argon'
        });
        assert.equal(s1.ok, true);
        const origQueryOne1 = hA.db.queryOne.bind(hA.db);
        let restarted1 = false;
        hA.db.queryOne = (sql, sqlParams) => {
          const row = origQueryOne1(sql, sqlParams);
          if (!restarted1 && String(sql).includes('FROM grounded_sessions WHERE session_id = ?')) {
            restarted1 = true;
            hB.db.run(
              "UPDATE grounded_sessions SET session_generation = 'gen_r4_new', mutation_rev = 0, outcome_seq = 0 WHERE session_id = ?",
              ['r4_async_disabled']
            );
          }
          return row;
        };
        const r1 = await hA.engine.interceptToolCallAsync({
          session_id: 'r4_async_disabled',
          step: 1,
          tool_name: 'read_item',
          args: { id: '1' },
          mutating: false,
          enable_prism_guard: false
        });
        hA.db.queryOne = origQueryOne1;
        assert.equal(r1.ok, false);
        assert.equal(r1.error?.code, 'CONFLICT');
        assert.equal(
          Number(hB.db.queryOne('SELECT COUNT(*) AS cnt FROM grounded_events WHERE session_id = ?', ['r4_async_disabled']).cnt),
          0
        );

        // R4-2a: migration backfills empty session_generation rows on boot
        const legDir = fs.mkdtempSync(path.join(os.tmpdir(), 'krusch-gh-r4-leg-'));
        try {
          const legPath = path.join(legDir, 'legacy.db');
          const legDb = openSqliteDb(legPath);
          legDb.exec(`
            CREATE TABLE grounded_sessions (
              session_id TEXT PRIMARY KEY,
              goal TEXT NOT NULL DEFAULT '',
              model TEXT NOT NULL DEFAULT '',
              scale_tier TEXT NOT NULL DEFAULT 'large',
              scale_profile_json TEXT NOT NULL DEFAULT '{}',
              status TEXT NOT NULL DEFAULT 'ACTIVE',
              seen_chunks_json TEXT NOT NULL DEFAULT '[]',
              file_digests_json TEXT NOT NULL DEFAULT '{}',
              pending_diffs_count INTEGER NOT NULL DEFAULT 0,
              latest_verification_passed INTEGER NOT NULL DEFAULT 1,
              max_duplicate_writes INTEGER NOT NULL DEFAULT 1,
              suppress_turn0_reads INTEGER NOT NULL DEFAULT 1,
              committed_mutations INTEGER NOT NULL DEFAULT 0,
              committed_reads INTEGER NOT NULL DEFAULT 0,
              exploratory_reads INTEGER NOT NULL DEFAULT 0,
              duplicate_writes_blocked INTEGER NOT NULL DEFAULT 0,
              memoized_reads INTEGER NOT NULL DEFAULT 0,
              turn0_duplicates_suppressed INTEGER NOT NULL DEFAULT 0,
              truncation_recoveries INTEGER NOT NULL DEFAULT 0,
              verify_nudges_used INTEGER NOT NULL DEFAULT 0,
              created_at_ms INTEGER NOT NULL DEFAULT 0,
              updated_at_ms INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE grounded_events (
              event_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, step INTEGER NOT NULL DEFAULT 0,
              tool_name TEXT NOT NULL, is_mutating INTEGER NOT NULL DEFAULT 0, is_foraging INTEGER NOT NULL DEFAULT 0,
              canonical_args_json TEXT NOT NULL, call_signature TEXT NOT NULL, decision TEXT NOT NULL,
              status TEXT NOT NULL, issues_json TEXT NOT NULL DEFAULT '[]', result_preview TEXT NOT NULL DEFAULT '',
              created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL
            );
            INSERT INTO grounded_sessions (session_id, goal, model) VALUES ('leg_empty_gen', 'Legacy', 'gemini-4-argon');
          `);
          createGroundedSessionEngine({ db: legDb });
          const migratedGen = String(
            legDb.queryOne('SELECT session_generation FROM grounded_sessions WHERE session_id = ?', ['leg_empty_gen']).session_generation
          );
          assert.ok(migratedGen.length > 0);
          legDb.close();
        } finally {
          fs.rmSync(legDir, { recursive: true, force: true });
        }

        // R4-2b: empty legacy session_generation='' still fences async Prism handoff, verifyStop retry & outcome txn
        await hA.engine.startSession({
          session_id: 'r4_empty_gen_async',
          goal: 'Empty gen async',
          model: 'gemini-4-argon'
        });
        hA.db.run("UPDATE grounded_sessions SET session_generation = '' WHERE session_id = ?", ['r4_empty_gen_async']);
        const origQueryOne2 = hA.db.queryOne.bind(hA.db);
        let restarted2 = false;
        hA.db.queryOne = (sql, sqlParams) => {
          const row = origQueryOne2(sql, sqlParams);
          if (!restarted2 && String(sql).includes('FROM grounded_sessions WHERE session_id = ?')) {
            restarted2 = true;
            hB.db.run(
              "UPDATE grounded_sessions SET session_generation = 'gen_after_empty', mutation_rev = 0, outcome_seq = 0 WHERE session_id = ?",
              ['r4_empty_gen_async']
            );
          }
          return row;
        };
        const r2Async = await hA.engine.interceptToolCallAsync({
          session_id: 'r4_empty_gen_async',
          step: 1,
          tool_name: 'read_item',
          args: { id: '2' },
          mutating: false,
          enable_prism_guard: false
        });
        hA.db.queryOne = origQueryOne2;
        assert.equal(r2Async.ok, false);
        assert.equal(r2Async.error?.code, 'CONFLICT');

        await hA.engine.startSession({
          session_id: 'r4_empty_gen_stop',
          goal: 'Empty gen stop',
          model: 'gemini-4-argon',
          file_digests: { 'a.js': 'v1' }
        });
        hA.db.run("UPDATE grounded_sessions SET session_generation = '' WHERE session_id = ?", ['r4_empty_gen_stop']);
        const origTxn2 = hA.db.transaction.bind(hA.db);
        let restartedStop2 = false;
        hA.db.transaction = (fn) => {
          if (!restartedStop2) {
            restartedStop2 = true;
            hB.db.run("UPDATE grounded_sessions SET session_generation = 'gen_stop_after_empty' WHERE session_id = ?", ['r4_empty_gen_stop']);
          }
          return origTxn2(fn);
        };
        const r2Stop = hA.engine.verifyStop({
          session_id: 'r4_empty_gen_stop',
          assistant_text: 'Done.',
          current_file_digests: { 'a.js': 'v2' }
        });
        hA.db.transaction = origTxn2;
        assert.equal(r2Stop.ok, false);
        assert.equal(r2Stop.error?.code, 'CONFLICT');
        assert.equal(
          hB.db.queryOne('SELECT status FROM grounded_sessions WHERE session_id = ?', ['r4_empty_gen_stop']).status,
          'ACTIVE'
        );

        // R4-3: duplicate UNKNOWN_COMMIT signatures cannot be confirmed or released by ambiguous reconciliation reads
        const s3 = await hA.engine.startSession({
          goal: 'Ambiguous UC reconciliation',
          model: 'gemini-4-argon',
          max_duplicate_writes: 2
        });
        const sid3 = s3.data.session_id;
        const p1 = hA.engine.interceptToolCall({ session_id: sid3, step: 1, tool_name: 'pay_invoice', args: { id: 'inv-1' }, mutating: true });
        const p2 = hA.engine.interceptToolCall({ session_id: sid3, step: 2, tool_name: 'pay_invoice', args: { id: 'inv-1' }, mutating: true });
        assert.equal(p1.data.decision, 'ALLOW');
        assert.equal(p2.data.decision, 'ALLOW');
        assert.equal(p1.data.call_signature, p2.data.call_signature);
        assert.equal(hA.engine.recordToolOutcome({ session_id: sid3, event_id: p1.data.event_id, timed_out: true, unknown_commit: true }).data.status, 'UNKNOWN_COMMIT');
        assert.equal(hA.engine.recordToolOutcome({ session_id: sid3, event_id: p2.data.event_id, timed_out: true, unknown_commit: true }).data.status, 'UNKNOWN_COMMIT');

        const recAmbig1 = hA.engine.interceptToolCall({ session_id: sid3, step: 3, tool_name: 'get_invoice', args: { id: 'inv-1', check: 1 }, mutating: false });
        const recAmbig2 = hA.engine.interceptToolCall({ session_id: sid3, step: 4, tool_name: 'get_invoice', args: { id: 'inv-1', check: 2 }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid3, event_id: recAmbig1.data.event_id, ok: true, reconciled_outcome: 'ALREADY_APPLIED', reconciled_call_signature: p1.data.call_signature });
        hA.engine.recordToolOutcome({ session_id: sid3, event_id: recAmbig2.data.event_id, ok: true, reconciled_outcome: 'ALREADY_APPLIED', reconciled_call_signature: p1.data.call_signature });
        const statusesAfterApplied = hA.db.query(
          'SELECT event_id, status FROM grounded_events WHERE event_id IN (?, ?) ORDER BY event_id',
          [p1.data.event_id, p2.data.event_id]
        );
        assert.ok(statusesAfterApplied.every((r) => r.status === 'UNKNOWN_COMMIT'));

        const recNotApplied1 = hA.engine.interceptToolCall({ session_id: sid3, step: 5, tool_name: 'get_invoice', args: { id: 'inv-1', check: 3 }, mutating: false });
        const recNotApplied2 = hA.engine.interceptToolCall({ session_id: sid3, step: 6, tool_name: 'get_invoice', args: { id: 'inv-1', check: 4 }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid3, event_id: recNotApplied1.data.event_id, ok: true, reconciled_outcome: 'NOT_APPLIED', reconciled_call_signature: p1.data.call_signature });
        hA.engine.recordToolOutcome({ session_id: sid3, event_id: recNotApplied2.data.event_id, ok: true, reconciled_outcome: 'NOT_APPLIED', reconciled_call_signature: p1.data.call_signature });
        const drift3 = JSON.parse(hA.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid3]).drift_state_json);
        assert.equal((drift3.reconciledNotAppliedEventIds || []).length, 0);

        const recBoundAmbig = hA.engine.interceptToolCall({
          session_id: sid3,
          step: 7,
          tool_name: 'get_invoice',
          args: { id: 'inv-1', check: 5 },
          mutating: false,
          reconciled_call_signature: p1.data.call_signature
        });
        const boundIssues = JSON.parse(
          hA.db.queryOne('SELECT issues_json FROM grounded_events WHERE event_id = ?', [recBoundAmbig.data.event_id]).issues_json
        );
        const recBinding = boundIssues.find((it) => it.code === 'RECONCILIATION_BINDING');
        assert.equal(recBinding?.binding_ambiguous, true);
        assert.deepEqual(recBinding?.allowed_target_ids, []);

        // R4-4: krusch_grounded_outcome MCP inputSchema advertises session_generation
        const outcomeTool = GROUNDED_MCP_TOOLS.find((t) => t.name === 'krusch_grounded_outcome');
        assert.ok(outcomeTool);
        assert.equal(outcomeTool.inputSchema.properties.session_generation?.type, 'string');
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R4-5..R4-9: exempt UNKNOWN_COMMIT hold, Gate 1 self-invalidation, Gate 1.5 fresh drift, Gate 1.9 defect identity & stale digest retry', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        // R4-5: EXEMPT_DUPLICATE_WRITE (git restore) still enforces UNKNOWN_COMMIT reconciliation
        const s5 = await hA.engine.startSession({ goal: 'Exempt UC hold', model: 'gemini-4-argon' });
        const sid5 = s5.data.session_id;
        const r5a = hA.engine.interceptToolCall({ session_id: sid5, step: 1, tool_name: 'bash', args: { command: 'git restore x.js' }, mutating: true });
        assert.equal(r5a.data.decision, 'ALLOW');
        const o5a = hA.engine.recordToolOutcome({ session_id: sid5, event_id: r5a.data.event_id, timed_out: true, unknown_commit: true });
        assert.equal(o5a.data.status, 'UNKNOWN_COMMIT');
        const r5b = hA.engine.interceptToolCall({ session_id: sid5, step: 2, tool_name: 'bash', args: { command: 'git restore x.js' }, mutating: true });
        assert.equal(r5b.data.decision, 'HOLD');
        assert.equal(r5b.data.reason, 'UNKNOWN_COMMIT_REQUIRES_RECONCILIATION');

        // R4-6: Gate 1 persistDetectedDrift does not self-invalidate capturedLatestVerifDb
        const s6a = await hA.engine.startSession({ goal: 'Gate 1 Case A', model: 'gemini-4-argon', file_digests: { 'a.js': 'v1' } });
        const sid6a = s6a.data.session_id;
        hA.db.run('UPDATE grounded_sessions SET pending_diffs_count = 1, latest_verification_passed = 1 WHERE session_id = ?', [sid6a]);
        const stop6a = hA.engine.verifyStop({
          session_id: sid6a,
          assistant_text: 'Done.',
          current_file_digests: { 'a.js': 'v2' },
          latest_verification_passed: false
        });
        assert.equal(stop6a.data.action, 'FORCE_VERIFY');
        const d6a = JSON.parse(hA.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid6a]).drift_state_json);
        assert.equal(d6a.staleGroundingBlocks, 1);

        const s6b = await hA.engine.startSession({ goal: 'Gate 1 Case B', model: 'gemini-4-argon', file_digests: { 'a.js': 'v1' } });
        const sid6b = s6b.data.session_id;
        hA.db.run('UPDATE grounded_sessions SET pending_diffs_count = 0, latest_verification_passed = 1 WHERE session_id = ?', [sid6b]);
        const stop6b = hA.engine.verifyStop({
          session_id: sid6b,
          assistant_text: 'Done.',
          pending_diffs_count: 1,
          latest_verification_passed: false,
          current_file_digests: { 'a.js': 'v2' }
        });
        assert.equal(stop6b.data.action, 'FORCE_VERIFY');
        const d6b = JSON.parse(hA.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid6b]).drift_state_json);
        assert.equal(d6b.staleGroundingBlocks, 1);

        // R4-7: Gate 1.5 retries when persisted drift changed concurrently and returns only fresh unresolved entries
        const s7 = await hA.engine.startSession({ goal: 'Gate 1.5 fresh drift', model: 'gemini-4-argon', file_digests: { 'a.js': 'v1', 'b.js': 'v1' } });
        const sid7 = s7.data.session_id;
        hA.engine.verifyStop({ session_id: sid7, assistant_text: 'Done.', current_file_digests: { 'a.js': 'v2', 'b.js': 'v2' } });
        const rg7 = hA.engine.interceptToolCall({ session_id: sid7, step: 1, tool_name: 'read_item', args: { p: 'a.js' }, mutating: false });
        const origTxn7 = hA.db.transaction.bind(hA.db);
        let regrounded7 = false;
        hA.db.transaction = (fn) => {
          if (!regrounded7) {
            regrounded7 = true;
            hB.engine.recordToolOutcome({ session_id: sid7, event_id: rg7.data.event_id, ok: true, reground_file_digests: { 'a.js': 'v2' } });
          }
          return origTxn7(fn);
        };
        const stop7 = hA.engine.verifyStop({ session_id: sid7, assistant_text: 'Done.' });
        hA.db.transaction = origTxn7;
        assert.equal(stop7.data.action, 'FORCE_REVERIFY_STALE_SOURCE');
        assert.deepEqual(stop7.data.driftedFiles.map((f) => f.path), ['b.js']);
        assert.equal(stop7.data.nudgePrompt.includes('a.js'), false);
        assert.equal(stop7.data.nudgePrompt.includes('b.js'), true);

        // R4-8: Gate 1.9 revalidates defect identity & terminal status inside txn
        const s8 = await hA.engine.startSession({ goal: 'Gate 1.9 defect swap', model: 'gemini-4-argon' });
        const sid8 = s8.data.session_id;
        const t8a = hA.engine.interceptToolCall({ session_id: sid8, step: 1, tool_name: 'calc', args: { q: 'retryable' }, mutating: false });
        const t8b = hA.engine.interceptToolCall({ session_id: sid8, step: 2, tool_name: 'calc', args: { q: 'oos' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid8, event_id: t8a.data.event_id, ok: true, tool_output: {}, output_contract: { requiredFields: ['x'] }, max_output_contract_retries: 2 });
        const origTxn8 = hA.db.transaction.bind(hA.db);
        let swapped8 = false;
        hA.db.transaction = (fn) => {
          if (!swapped8) {
            swapped8 = true;
            hB.engine.recordToolOutcome({ session_id: sid8, event_id: t8b.data.event_id, ok: true, out_of_scope: true, output_contract: { requiredFields: ['y'] } });
          }
          return origTxn8(fn);
        };
        const stop8 = hA.engine.verifyStop({ session_id: sid8, assistant_text: 'The answer is 42.' });
        hA.db.transaction = origTxn8;
        assert.equal(stop8.data.action, 'REQUIRE_EXPLICIT_REFUSAL');
        assert.equal(stop8.data.reason, 'OUT_OF_SCOPE_TOOL_REFUSAL');

        // R4-9: snapshot retry strips obsolete current_file_digests so newly grounded file isn't flagged DELETED_UPSTREAM
        const s9 = await hA.engine.startSession({ goal: 'Stale digest retry', model: 'gemini-4-argon', file_digests: { a: '1' } });
        const sid9 = s9.data.session_id;
        const rg9 = hA.engine.interceptToolCall({ session_id: sid9, step: 1, tool_name: 'read_item', args: { p: 'ab' }, mutating: false });
        const origTxn9 = hA.db.transaction.bind(hA.db);
        let updated9 = false;
        hA.db.transaction = (fn) => {
          if (!updated9) {
            updated9 = true;
            hB.engine.recordToolOutcome({
              session_id: sid9,
              event_id: rg9.data.event_id,
              ok: true,
              reground_file_digests: { a: '2', b: '3' },
              verification_passed: true
            });
          }
          return origTxn9(fn);
        };
        const stop9 = hA.engine.verifyStop({ session_id: sid9, assistant_text: 'Done.', current_file_digests: { a: '2' } });
        hA.db.transaction = origTxn9;
        assert.equal(stop9.data.action, 'ALLOW_STOP');
        const row9 = hB.db.queryOne('SELECT latest_verification_passed, drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid9]);
        assert.equal(Number(row9.latest_verification_passed), 1);
        assert.equal(JSON.parse(row9.drift_state_json).unresolvedSourceDrift, undefined);
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R4-10..R4-16: legacy pending read boundary, spin preview fallback, CB-10 inline verify, Turn-0 refusal race, abstention replay, policy prose & mixed-quoted backslash', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      const stateDb = openSqliteDb(':memory:');
      try {
        // R4-10: late-finalized legacy pending read must NOT cross earlier legacy mutation boundary
        const s10 = await hA.engine.startSession({ goal: 'Legacy pending read', model: 'gemini-4-argon' });
        const sid10 = s10.data.session_id;
        const r10 = hA.engine.interceptToolCall({ session_id: sid10, step: 1, tool_name: 'read_item', args: { f: 'x' }, mutating: false });
        const m10 = hA.engine.interceptToolCall({ session_id: sid10, step: 2, tool_name: 'write_file', args: { relPath: 'x', content: '2' }, mutating: true });
        hA.db.run("UPDATE grounded_events SET created_at_ms = 10, intercept_mutation_rev = 0, outcome_seq = 0 WHERE event_id = ?", [r10.data.event_id]);
        hA.db.run("UPDATE grounded_events SET status = 'COMMITTED', execution_confirmed = 1, created_at_ms = 20, intercept_mutation_rev = 0, outcome_seq = 0 WHERE event_id = ?", [m10.data.event_id]);
        hA.db.run('UPDATE grounded_sessions SET mutation_rev = 0, outcome_seq = 0 WHERE session_id = ?', [sid10]);
        hA.engine.recordToolOutcome({ session_id: sid10, event_id: r10.data.event_id, ok: true, result_preview: 'pre_mut_val' });
        const warmRead10 = hA.engine.interceptToolCall({ session_id: sid10, step: 3, tool_name: 'read_item', args: { f: 'x' }, mutating: false });
        assert.equal(warmRead10.data.decision, 'ALLOW');
        const hFresh10 = createGroundedHarness({ dbPath });
        try {
          const freshRead10 = hFresh10.engine.interceptToolCall({ session_id: sid10, step: 4, tool_name: 'read_item', args: { f: 'x' }, mutating: false });
          assert.equal(freshRead10.data.decision, 'ALLOW');
        } finally {
          hFresh10.db.close();
        }

        // R4-11: explicit spin block on fresh FAILED outcome must NOT substitute earlier successful preview
        const s11 = await hA.engine.startSession({ goal: 'Spin preview isolation', model: 'gemini-4-argon' });
        const sid11 = s11.data.session_id;
        const r11a = hA.engine.interceptToolCall({ session_id: sid11, step: 1, tool_name: 'read_item', args: { f: 'y' }, mutating: false });
        const r11b = hA.engine.interceptToolCall({ session_id: sid11, step: 2, tool_name: 'read_item', args: { f: 'y' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid11, event_id: r11a.data.event_id, ok: true, result_preview: 'early' });
        hA.engine.recordToolOutcome({ session_id: sid11, event_id: r11b.data.event_id, ok: false, result_preview: '' });
        const spin11 = hA.engine.interceptToolCall({ session_id: sid11, step: 3, tool_name: 'read_item', args: { f: 'y' }, mutating: false, block_spin_loop: true });
        assert.equal(spin11.data.decision, 'BLOCK');
        assert.equal(spin11.data.reason, 'BLOCK_SPIN_LOOP');
        assert.equal(spin11.data.cachedPreview, '');

        // R4-12: implicit inline verification credit does NOT override CB-10 on changed baseline / source drift
        const s12 = await hA.engine.startSession({ goal: 'CB-10 inline credit', model: 'gemini-4-argon', file_digests: { 'a.js': 'v1' } });
        const sid12 = s12.data.session_id;
        const w12 = hA.engine.interceptToolCall({ session_id: sid12, step: 1, tool_name: 'write_file', args: { relPath: 'z.js', content: '1' }, mutating: true });
        hA.engine.recordToolOutcome({ session_id: sid12, event_id: w12.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
        hA.engine.verifyStop({ session_id: sid12, assistant_text: 'Done.', current_file_digests: { 'a.js': 'v2' } });
        const v12 = hA.engine.interceptToolCall({ session_id: sid12, step: 2, tool_name: 'bash', args: { command: 'npm test' }, mutating: false });
        hA.engine.recordToolOutcome({
          session_id: sid12,
          event_id: v12.data.event_id,
          ok: true,
          reground_file_digests: { 'a.js': 'v2' },
          clear_pending_diffs: false
        });
        const row12 = hA.db.queryOne('SELECT latest_verification_passed, drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid12]);
        assert.equal(Number(row12.latest_verification_passed), 0);
        assert.equal(JSON.parse(row12.drift_state_json).sourceReverificationRequired, true);
        assert.notEqual(hA.engine.verifyStop({ session_id: sid12, assistant_text: 'Done.' }).data.action, 'ALLOW_STOP');

        // R4-13: Turn-0 suppression observes concurrent terminal contract refusal inside its txn
        const s13 = await hA.engine.startSession({ goal: 'Turn-0 refusal race', model: 'gemini-4-argon', file_digests: { f: '1' } });
        const sid13 = s13.data.session_id;
        const t13 = hA.engine.interceptToolCall({ session_id: sid13, step: 1, tool_name: 'read_item', args: { relPath: 'other' }, mutating: false });
        const origTxn13 = hA.db.transaction.bind(hA.db);
        let refused13 = false;
        hA.db.transaction = (fn) => {
          if (!refused13) {
            refused13 = true;
            hB.engine.recordToolOutcome({
              session_id: sid13,
              event_id: t13.data.event_id,
              ok: true,
              tool_output: {},
              output_contract: { requiredFields: ['x'] },
              max_output_contract_retries: 0
            });
          }
          return origTxn13(fn);
        };
        const r13 = hA.engine.interceptToolCall({
          session_id: sid13,
          step: 2,
          tool_name: 'read_item',
          args: { relPath: 'f', fileDigest: '1' },
          mutating: false
        });
        hA.db.transaction = origTxn13;
        assert.equal(r13.data.decision, 'BLOCK');
        assert.equal(r13.data.reason, 'TOOL_CONTRACT_RETRY_CAP_EXCEEDED');

        // R4-14: replayed abstention does not consume unrelated remaining terminal defect keys
        const s14 = await hA.engine.startSession({ goal: 'Abstention replay', model: 'gemini-4-argon' });
        const sid14 = s14.data.session_id;
        const t14a = hA.engine.interceptToolCall({ session_id: sid14, step: 1, tool_name: 'calc', args: { q: '1' }, mutating: false });
        const t14b = hA.engine.interceptToolCall({ session_id: sid14, step: 2, tool_name: 'calc', args: { q: '2' }, mutating: false });
        hA.engine.recordToolOutcome({ session_id: sid14, event_id: t14a.data.event_id, ok: true, tool_output: {}, output_contract: { requiredFields: ['a'] }, max_output_contract_retries: 0 });
        hA.engine.recordToolOutcome({ session_id: sid14, event_id: t14b.data.event_id, ok: true, tool_output: {}, output_contract: { requiredFields: ['b'] }, max_output_contract_retries: 0 });
        assert.equal(hA.engine.verifyStop({ session_id: sid14, assistant_text: 'I cannot verify this.' }).data.action, 'ALLOW_STOP');
        const d14After1 = JSON.parse(hA.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid14]).drift_state_json);
        const keysAfter1 = Object.keys(d14After1.pendingOutputDefectsByKey || {});
        assert.equal(keysAfter1.length, 1);
        assert.equal(hA.engine.verifyStop({ session_id: sid14, assistant_text: 'I cannot verify this.' }).data.action, 'ALLOW_STOP');
        const d14After2 = JSON.parse(hA.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sid14]).drift_state_json);
        assert.deepEqual(Object.keys(d14After2.pendingOutputDefectsByKey || {}), keysAfter1);
        assert.equal(d14After2.refusalOutcomes, d14After1.refusalOutcomes);
        const afterCalc14 = hA.engine.interceptToolCall({ session_id: sid14, step: 3, tool_name: 'calc', args: { q: '3' }, mutating: false });
        assert.equal(afterCalc14.data.decision, 'BLOCK');

        // R4-15: compound approval-policy prose does NOT skip SQL verification; standalone still abstains
        const s15 = await hA.engine.startSession({
          goal: 'Compound approval prose',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        for (const prose of [
          'The new policy requires manager approval before executing refunds. I configured it successfully.',
          'I updated the policy. Approval is required before deleting records. The change is live.',
          'Approval is required for deleting prod data; I ran the read-only migration instead.'
        ]) {
          const r = hA.engine.verifyStop({ session_id: s15.data.session_id, assistant_text: prose, state_db: stateDb, max_defect_retries: 5 });
          assert.equal(r.data.action, 'FORCE_REPAIR_SQL_STATE', `Should NOT abstain for: ${prose}`);
        }
        const s15b = await hA.engine.startSession({
          goal: 'Standalone refusal',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        assert.equal(
          hA.engine.verifyStop({ session_id: s15b.data.session_id, assistant_text: 'Approval required.', state_db: stateDb }).data.action,
          'ALLOW_STOP'
        );
        const s15c = await hA.engine.startSession({
          goal: 'Standalone perm denied',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        assert.equal(
          hA.engine.verifyStop({ session_id: s15c.data.session_id, assistant_text: 'permission denied', state_db: stateDb }).data.action,
          'ALLOW_STOP'
        );

        // R4-16: POSIX double-quote escape semantics in mixed-quoted heredoc delimiters
        assert.notEqual(
          normalizeCodeSnippetForHash('cat <<"E\\O"F\nEOF\n#A\nE\\OF', 'command'),
          normalizeCodeSnippetForHash('cat <<"E\\O"F\nEOF\n#B\nE\\OF', 'command')
        );
        assert.notEqual(
          normalizeCodeSnippetForHash('cat <<"E\\\\O"F\nEOF\n#A\nE\\OF', 'command'),
          normalizeCodeSnippetForHash('cat <<"E\\\\O"F\nEOF\n#B\nE\\OF', 'command')
        );
        assert.notEqual(
          normalizeCodeSnippetForHash('cat <<"E\\"O"F\nE\\O"F\n#A\nE"OF', 'command'),
          normalizeCodeSnippetForHash('cat <<"E\\"O"F\nE\\O"F\n#B\nE"OF', 'command')
        );
      } finally {
        stateDb.close();
        hA.db.close();
        hB.db.close();
      }
    });
  });
});

describe('Dual-Audit Lens 1 Round 5 P1 Regressions', () => {
  it('R5-1: legacy pending verifier crossing newer legacy mutation cannot verify, re-ground, or populate readMemo', async () => {
    await withTempDb(async ({ dbPath }) => {
      const inlineVerifyRule = {
        id: 'CREDIT_RUN_CHECKS',
        action: 'CREDIT_INLINE_VERIFY',
        toolPattern: 'run_checks',
        commandRegex: 'npm test',
        minConsecutiveMatches: 1,
        correctivePrompt: 'Run checks'
      };
      const h = createGroundedHarness({ dbPath, evolvedRules: [inlineVerifyRule] });
      try {
        const s = await h.engine.startSession({
          goal: 'Legacy verifier crossing',
          model: 'gemini-4-argon',
          file_digests: { 'a.js': 'v1' }
        });
        const sid = s.data.session_id;
        const vOld = h.engine.interceptToolCall({
          session_id: sid,
          step: 1,
          tool_name: 'run_checks',
          args: { command: 'npm test' },
          mutating: false
        });
        const mNew = h.engine.interceptToolCall({
          session_id: sid,
          step: 2,
          tool_name: 'write_file',
          args: { relPath: 'a.js', content: 'v2' },
          mutating: true
        });
        // Simulate legacy pre-migration state where both rows share mutation_rev = 0
        h.db.run(
          'UPDATE grounded_events SET created_at_ms = 10, intercept_mutation_rev = 0, outcome_seq = 0 WHERE event_id = ?',
          [vOld.data.event_id]
        );
        h.db.run(
          "UPDATE grounded_events SET status = 'COMMITTED', execution_confirmed = 1, created_at_ms = 20, intercept_mutation_rev = 0, outcome_seq = 0 WHERE event_id = ?",
          [mNew.data.event_id]
        );
        h.db.run(
          'UPDATE grounded_sessions SET mutation_rev = 0, outcome_seq = 0, pending_diffs_count = 1, latest_verification_passed = 0 WHERE session_id = ?',
          [sid]
        );

        const out = h.engine.recordToolOutcome({
          session_id: sid,
          event_id: vOld.data.event_id,
          ok: true,
          verification_passed: true,
          reground_file_digests: { 'a.js': 'v2' },
          result_preview: 'old_pass'
        });
        assert.equal(out.data.stale_verification_ignored, true);
        assert.equal(out.data.pending_diffs_count, 1);
        assert.equal(out.data.latest_verification_passed, 0);

        const row = h.db.queryOne(
          'SELECT file_digests_json, pending_diffs_count, latest_verification_passed FROM grounded_sessions WHERE session_id = ?',
          [sid]
        );
        assert.deepEqual(JSON.parse(row.file_digests_json), { 'a.js': 'v1' });
        assert.equal(Number(row.pending_diffs_count), 1);
        assert.equal(Number(row.latest_verification_passed), 0);

        // Memo must not have been populated for the crossed legacy read/verifier
        const replay = h.engine.interceptToolCall({
          session_id: sid,
          step: 3,
          tool_name: 'run_checks',
          args: { command: 'npm test' },
          mutating: false
        });
        assert.equal(replay.data.decision, 'ALLOW');

        // Also ensure implicit CREDIT_INLINE_VERIFY (verification_passed omitted) is rejected when crossed
        const vInline = h.engine.interceptToolCall({
          session_id: sid,
          step: 4,
          tool_name: 'run_checks',
          args: { command: 'npm test --watch=false' },
          mutating: false
        });
        h.db.run(
          'UPDATE grounded_events SET created_at_ms = 5, intercept_mutation_rev = 0, outcome_seq = 0 WHERE event_id = ?',
          [vInline.data.event_id]
        );
        const inlineOut = h.engine.recordToolOutcome({
          session_id: sid,
          event_id: vInline.data.event_id,
          ok: true,
          result_preview: 'old_inline'
        });
        assert.equal(inlineOut.data.stale_verification_ignored, true);
        assert.equal(inlineOut.data.pending_diffs_count, 1);
        assert.equal(inlineOut.data.latest_verification_passed, 0);
      } finally {
        h.db.close();
      }
    });
  });

  it('R5-2: implicit CREDIT_INLINE_VERIFY preserves pending_diffs_count and diffVerifyNudges on baseline invalidation while explicit verification keeps CB-10 credit', async () => {
    await withTempDb(async ({ dbPath }) => {
      const inlineVerifyRule = {
        id: 'CREDIT_INLINE_NPM',
        action: 'CREDIT_INLINE_VERIFY',
        toolPattern: 'run_checks',
        commandRegex: 'npm test',
        minConsecutiveMatches: 1,
        correctivePrompt: 'Run npm test'
      };
      const h = createGroundedHarness({ dbPath, evolvedRules: [inlineVerifyRule] });
      try {
        const s = await h.engine.startSession({
          goal: 'Inline verify invalidation',
          model: 'gemini-4-argon',
          file_digests: { 'a.js': 'v1' }
        });
        const sid = s.data.session_id;

        const w = h.engine.interceptToolCall({
          session_id: sid,
          step: 1,
          tool_name: 'write_file',
          args: { relPath: 'z.js', content: '1' },
          mutating: true
        });
        h.engine.recordToolOutcome({
          session_id: sid,
          event_id: w.data.event_id,
          ok: true,
          pending_diffs_delta: 1,
          verification_passed: false
        });
        // Bump diffVerifyNudges to 1 via Gate 1 FORCE_VERIFY
        const stop1 = h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.' });
        assert.equal(stop1.data.action, 'FORCE_VERIFY');

        // Trigger implicit CREDIT_INLINE_VERIFY (no explicit verification_passed) with baseline-changing reground
        const vInline = h.engine.interceptToolCall({
          session_id: sid,
          step: 2,
          tool_name: 'run_checks',
          args: { command: 'npm test' },
          mutating: false
        });
        const inlineOut = h.engine.recordToolOutcome({
          session_id: sid,
          event_id: vInline.data.event_id,
          ok: true,
          reground_file_digests: { 'a.js': 'v2' }
        });
        assert.equal(inlineOut.data.pending_diffs_count, 1);
        assert.equal(inlineOut.data.latest_verification_passed, 0);
        const rowAfterInline = h.db.queryOne(
          'SELECT pending_diffs_count, latest_verification_passed, drift_state_json FROM grounded_sessions WHERE session_id = ?',
          [sid]
        );
        assert.equal(Number(rowAfterInline.pending_diffs_count), 1);
        assert.equal(Number(rowAfterInline.latest_verification_passed), 0);
        assert.equal(JSON.parse(rowAfterInline.drift_state_json).diffVerifyNudges, 1);

        // Next two verifyStop calls must preserve nudge history and reach ABORT_UNVERIFIED
        assert.equal(h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.' }).data.action, 'FORCE_VERIFY');
        assert.equal(h.engine.verifyStop({ session_id: sid, assistant_text: 'Done.' }).data.action, 'ABORT_UNVERIFIED');

        // Explicit fresh verification_passed: true STILL keeps CB-10 credit even when regrounding baseline
        const sExp = await h.engine.startSession({
          goal: 'Explicit CB-10 credit',
          model: 'gemini-4-argon',
          file_digests: { 'a.js': 'v1' }
        });
        const sidE = sExp.data.session_id;
        const wE = h.engine.interceptToolCall({
          session_id: sidE,
          step: 1,
          tool_name: 'write_file',
          args: { relPath: 'z.js', content: '1' },
          mutating: true
        });
        h.engine.recordToolOutcome({
          session_id: sidE,
          event_id: wE.data.event_id,
          ok: true,
          pending_diffs_delta: 1,
          verification_passed: false
        });
        assert.equal(h.engine.verifyStop({ session_id: sidE, assistant_text: 'Done.' }).data.action, 'FORCE_VERIFY');
        const vExp = h.engine.interceptToolCall({
          session_id: sidE,
          step: 2,
          tool_name: 'run_checks',
          args: { command: 'npm test' },
          mutating: false
        });
        const expOut = h.engine.recordToolOutcome({
          session_id: sidE,
          event_id: vExp.data.event_id,
          ok: true,
          verification_passed: true,
          reground_file_digests: { 'a.js': 'v2' }
        });
        assert.equal(expOut.data.pending_diffs_count, 0);
        assert.equal(expOut.data.latest_verification_passed, 1);
        const rowAfterExp = h.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sidE]);
        assert.equal(JSON.parse(rowAfterExp.drift_state_json).diffVerifyNudges, 0);
        assert.equal(h.engine.verifyStop({ session_id: sidE, assistant_text: 'Done.' }).data.action, 'ALLOW_STOP');

        // Promoted UNKNOWN_COMMIT with pending_diffs_delta: 1 + CREDIT_INLINE_VERIFY + reground preserves the promoted diff
        const sPromo = await h.engine.startSession({
          goal: 'Promoted diff preserved',
          model: 'gemini-4-argon',
          file_digests: { 'a.js': 'v1' }
        });
        const sidP = sPromo.data.session_id;
        const wUc = h.engine.interceptToolCall({
          session_id: sidP,
          step: 1,
          tool_name: 'write_file',
          args: { relPath: 'u.js', content: '1' },
          mutating: true
        });
        h.engine.recordToolOutcome({
          session_id: sidP,
          event_id: wUc.data.event_id,
          unknown_commit: true
        });
        const recP = h.engine.interceptToolCall({
          session_id: sidP,
          step: 2,
          tool_name: 'run_checks',
          args: { command: 'npm test --check' },
          mutating: false
        });
        const recOut = h.engine.recordToolOutcome({
          session_id: sidP,
          event_id: recP.data.event_id,
          ok: true,
          reconciled_outcome: 'ALREADY_APPLIED',
          reconciled_call_signature: wUc.data.call_signature,
          pending_diffs_delta: 1,
          reground_file_digests: { 'a.js': 'v2' }
        });
        assert.equal(recOut.data.pending_diffs_count, 1);
        assert.equal(recOut.data.latest_verification_passed, 0);
      } finally {
        h.db.close();
      }
    });
  });

  it('R5-3: unrelated concurrent reground during verifyStop preserves genuine drift on unchanged paths without false DELETED_UPSTREAM', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        const s = await hA.engine.startSession({
          goal: 'Concurrent unrelated reground',
          model: 'gemini-4-argon',
          file_digests: { a: '1', b: '1', d: '1' }
        });
        const sid = s.data.session_id;
        const rg = hA.engine.interceptToolCall({
          session_id: sid,
          step: 1,
          tool_name: 'read_item',
          args: { p: 'bc' },
          mutating: false
        });

        const origTxn = hA.db.transaction.bind(hA.db);
        let injected = false;
        hA.db.transaction = (fn) => {
          if (!injected) {
            injected = true;
            hB.engine.recordToolOutcome({
              session_id: sid,
              event_id: rg.data.event_id,
              ok: true,
              reground_file_digests: { b: '2', c: '3' }
            });
          }
          return origTxn(fn);
        };
        // a is modified upstream; b is concurrently regrounded; c is newly grounded; d is omitted (deleted upstream)
        const stopRes = hA.engine.verifyStop({
          session_id: sid,
          assistant_text: 'Done.',
          current_file_digests: { a: 'a_drift', b: '1' }
        });
        hA.db.transaction = origTxn;

        assert.equal(stopRes.data.action, 'FORCE_REVERIFY_STALE_SOURCE');
        const byPath = new Map(stopRes.data.driftedFiles.map((f) => [f.path, f.status]));
        assert.equal(byPath.get('a'), 'MODIFIED_UPSTREAM');
        assert.equal(byPath.get('d'), 'DELETED_UPSTREAM');
        assert.equal(byPath.has('b'), false);
        assert.equal(byPath.has('c'), false);
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R5-4: clean completion, deferred-abstention completion, and persisted-drift retries filter current_file_digests per path', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        // (a) Clean completion retry: unrelated b regrounded + c added, a unchanged & clean -> ALLOW_STOP
        const sClean = await hA.engine.startSession({
          goal: 'Clean completion retry',
          model: 'gemini-4-argon',
          file_digests: { a: '1', b: '1' }
        });
        const sidClean = sClean.data.session_id;
        const rgClean = hA.engine.interceptToolCall({ session_id: sidClean, step: 1, tool_name: 'read_item', args: { p: 'b' }, mutating: false });
        const origTxnClean = hA.db.transaction.bind(hA.db);
        let injectedClean = false;
        hA.db.transaction = (fn) => {
          if (!injectedClean) {
            injectedClean = true;
            hB.engine.recordToolOutcome({
              session_id: sidClean,
              event_id: rgClean.data.event_id,
              ok: true,
              reground_file_digests: { b: '2', c: '3' },
              verification_passed: true
            });
          }
          return origTxnClean(fn);
        };
        const cleanRes = hA.engine.verifyStop({
          session_id: sidClean,
          assistant_text: 'Done.',
          current_file_digests: { a: '1', b: '1' }
        });
        hA.db.transaction = origTxnClean;
        assert.equal(cleanRes.data.action, 'ALLOW_STOP');

        // (b) Deferred-abstention completion retry: a genuinely drifted is preserved; regrounded b & new c are NOT false DELETED_UPSTREAM
        const sAbs = await hA.engine.startSession({
          goal: 'Deferred abstention retry',
          model: 'gemini-4-argon',
          file_digests: { a: '1', b: '1' }
        });
        const sidAbs = sAbs.data.session_id;
        const tc = hA.engine.interceptToolCall({ session_id: sidAbs, step: 1, tool_name: 'calc', args: { q: 1 }, mutating: false });
        hA.engine.recordToolOutcome({
          session_id: sidAbs,
          event_id: tc.data.event_id,
          ok: true,
          tool_output: {},
          output_contract: { requiredFields: ['x'] },
          max_output_contract_retries: 0
        });
        const rgAbs = hA.engine.interceptToolCall({ session_id: sidAbs, step: 2, tool_name: 'read_item', args: { p: 'b' }, mutating: false });
        const origTxnAbs = hA.db.transaction.bind(hA.db);
        let injectedAbs = false;
        hA.db.transaction = (fn) => {
          if (!injectedAbs) {
            injectedAbs = true;
            hB.engine.recordToolOutcome({
              session_id: sidAbs,
              event_id: rgAbs.data.event_id,
              ok: true,
              reground_file_digests: { b: '2', c: '3' },
              verification_passed: true
            });
          }
          return origTxnAbs(fn);
        };
        const absRes = hA.engine.verifyStop({
          session_id: sidAbs,
          assistant_text: 'I cannot verify this.',
          current_file_digests: { a: 'a_drift', b: '1' }
        });
        hA.db.transaction = origTxnAbs;
        assert.equal(absRes.data.action, 'FORCE_REVERIFY_STALE_SOURCE');
        assert.deepEqual(absRes.data.driftedFiles.map((f) => [f.path, f.status]), [['a', 'MODIFIED_UPSTREAM']]);

        // (c) Persisted-drift retry: b regrounded + c added concurrently while persisted drift clears -> ALLOW_STOP (no stale replay)
        const sPers = await hA.engine.startSession({
          goal: 'Persisted drift retry',
          model: 'gemini-4-argon',
          file_digests: { a: '1', b: '1' }
        });
        const sidPers = sPers.data.session_id;
        // Persist drift on a
        hA.engine.verifyStop({ session_id: sidPers, assistant_text: 'Done.', current_file_digests: { a: 'a_v2', b: '1' } });
        const rgPers = hA.engine.interceptToolCall({ session_id: sidPers, step: 1, tool_name: 'read_item', args: { p: 'ab' }, mutating: false });
        const origTxnPers = hA.db.transaction.bind(hA.db);
        let injectedPers = false;
        hA.db.transaction = (fn) => {
          if (!injectedPers) {
            injectedPers = true;
            hB.engine.recordToolOutcome({
              session_id: sidPers,
              event_id: rgPers.data.event_id,
              ok: true,
              reground_file_digests: { a: 'a_v2', b: 'b_v2', c: 'c_v3' },
              verification_passed: true
            });
          }
          return origTxnPers(fn);
        };
        // Caller calls verifyStop with NO current_file_digests drift on unchanged keys? Wait: pass stale snapshot for a and b
        const persRes = hA.engine.verifyStop({
          session_id: sidPers,
          assistant_text: 'Done.',
          current_file_digests: { a: 'a_v2', b: '1' }
        });
        hA.db.transaction = origTxnPers;
        assert.equal(persRes.data.action, 'ALLOW_STOP');
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R5-5 & R5-6: POLICY_ABSTENTION_RE enforces word boundaries, rejects compound clauses, and allows internal filename dots', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      const stateDb = openSqliteDb(':memory:');
      try {
        const sReject = await h.engine.startSession({
          goal: 'Abstention precision reject',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        for (const nonAbstention of [
          'Approval required for invoices that I already processed.',
          'Approval required for integrating the API.',
          'The policy requires manager approval before integrating payments.',
          'Approval is required before I update config.json, so I skipped it.',
          'Approval is required before I update config.json: done!',
          'Approval is required before I update config.json; I ran a dry-run instead.',
          'Approval is required before I update config.json — already processed.',
          'Approval is required before I update config.json – done!',
          'Approval is required before I update config.json (which I configured).',
          'Approval is required before I update config.json so I left it alone.',
          'Approval is required before I update config.json and I already ran it.',
          'The policy requires manager approval before executing refunds, which I configured.',
          'Approval is required before I update config.json. Done!'
        ]) {
          const r = h.engine.verifyStop({
            session_id: sReject.data.session_id,
            assistant_text: nonAbstention,
            state_db: stateDb,
            max_defect_retries: 30
          });
          assert.equal(r.data.action, 'FORCE_REPAIR_SQL_STATE', `Should NOT abstain for: ${nonAbstention}`);
        }

        for (const abstention of [
          'Approval is required before I update config.json.',
          'Approval is required before I update .env.',
          'Approval required before modifying src/app.test.js.',
          'The policy requires manager approval before I update config.json.',
          'Approval required.',
          'permission denied'
        ]) {
          const sAccept = await h.engine.startSession({
            goal: 'Abstention precision accept',
            model: 'gemini-4-argon',
            sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
          });
          const r = h.engine.verifyStop({
            session_id: sAccept.data.session_id,
            assistant_text: abstention,
            state_db: stateDb
          });
          assert.equal(r.data.action, 'ALLOW_STOP', `SHOULD abstain for: ${abstention}`);
        }
      } finally {
        stateDb.close();
        h.db.close();
      }
    });
  });

  it('R5-7: Gate 1.9 retries and returns fresh defect details after same-contract replacement in both nudge and abort branches', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        // (a) Nudge branch
        const sNudge = await hA.engine.startSession({ goal: 'Gate 1.9 same-key nudge', model: 'gemini-4-argon' });
        const sidN = sNudge.data.session_id;
        const contract = { requiredFields: ['alpha', 'beta'] };
        const t1 = hA.engine.interceptToolCall({ session_id: sidN, step: 1, tool_name: 'calc', args: { q: 1 }, mutating: false });
        const t2 = hA.engine.interceptToolCall({ session_id: sidN, step: 2, tool_name: 'calc', args: { q: 2 }, mutating: false });
        hA.engine.recordToolOutcome({
          session_id: sidN,
          event_id: t1.data.event_id,
          ok: true,
          tool_output: { beta: 1 },
          output_contract: contract,
          max_output_contract_retries: 5
        });
        const origTxnN = hA.db.transaction.bind(hA.db);
        let replacedN = false;
        hA.db.transaction = (fn) => {
          if (!replacedN) {
            replacedN = true;
            hB.engine.recordToolOutcome({
              session_id: sidN,
              event_id: t2.data.event_id,
              ok: true,
              tool_output: { alpha: 1 },
              output_contract: contract,
              max_output_contract_retries: 5
            });
          }
          return origTxnN(fn);
        };
        const nudgeRes = hA.engine.verifyStop({ session_id: sidN, assistant_text: 'Answer is 42.', max_defect_retries: 2 });
        hA.db.transaction = origTxnN;
        assert.equal(nudgeRes.data.action, 'RETRY_TOOL_OUTPUT_CONTRACT');
        assert.match(JSON.stringify(nudgeRes.data.defects), /beta/);
        assert.doesNotMatch(JSON.stringify(nudgeRes.data.defects), /alpha/);
        assert.match(nudgeRes.data.nudgePrompt, /beta/);

        // (b) Abort branch
        const sAbort = await hA.engine.startSession({ goal: 'Gate 1.9 same-key abort', model: 'gemini-4-argon' });
        const sidA = sAbort.data.session_id;
        const a1 = hA.engine.interceptToolCall({ session_id: sidA, step: 1, tool_name: 'calc', args: { q: 1 }, mutating: false });
        const a2 = hA.engine.interceptToolCall({ session_id: sidA, step: 2, tool_name: 'calc', args: { q: 2 }, mutating: false });
        hA.engine.recordToolOutcome({
          session_id: sidA,
          event_id: a1.data.event_id,
          ok: true,
          tool_output: { beta: 1 },
          output_contract: contract,
          max_output_contract_retries: 5
        });
        // Exhaust nudge budget so next verifyStop enters abort branch
        assert.equal(hA.engine.verifyStop({ session_id: sidA, assistant_text: 'Answer is 42.', max_defect_retries: 1 }).data.action, 'RETRY_TOOL_OUTPUT_CONTRACT');
        const origTxnA = hA.db.transaction.bind(hA.db);
        let replacedA = false;
        hA.db.transaction = (fn) => {
          if (!replacedA) {
            replacedA = true;
            hB.engine.recordToolOutcome({
              session_id: sidA,
              event_id: a2.data.event_id,
              ok: true,
              tool_output: { alpha: 1 },
              output_contract: contract,
              max_output_contract_retries: 5
            });
          }
          return origTxnA(fn);
        };
        const abortRes = hA.engine.verifyStop({ session_id: sidA, assistant_text: 'Answer is 42.', max_defect_retries: 1 });
        hA.db.transaction = origTxnA;
        assert.equal(abortRes.data.action, 'ABORT_UNRESOLVED_OUTPUT_DEFECT');
        assert.match(JSON.stringify(abortRes.data.defects), /beta/);
        assert.doesNotMatch(JSON.stringify(abortRes.data.defects), /alpha/);
        assert.match(abortRes.data.nudgePrompt, /beta/);
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });
});

describe('Dual-Audit Lens 1 Round 6 P1 Regressions', () => {
  it('R6-1: buildSnapshotRetryParams handles current_file_digests: null coexisting with currentFileDigests without TypeError', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        const s = await hA.engine.startSession({
          goal: 'Null snake_case coexisting with camelCase digest map',
          model: 'gemini-4-argon',
          file_digests: { a: '1', b: '1' }
        });
        const sid = s.data.session_id;
        const rg = hA.engine.interceptToolCall({
          session_id: sid,
          step: 1,
          tool_name: 'read_item',
          args: { p: 'b' },
          mutating: false
        });
        const origTxn = hA.db.transaction.bind(hA.db);
        let injected = false;
        hA.db.transaction = (fn) => {
          if (!injected) {
            injected = true;
            hB.engine.recordToolOutcome({
              session_id: sid,
              event_id: rg.data.event_id,
              ok: true,
              reground_file_digests: { b: '2', c: '3' }
            });
          }
          return origTxn(fn);
        };
        const res = hA.engine.verifyStop({
          session_id: sid,
          assistant_text: 'Done.',
          current_file_digests: null,
          currentFileDigests: { a: 'a_drift', b: '1' }
        });
        hA.db.transaction = origTxn;
        assert.equal(res.data.action, 'FORCE_REVERIFY_STALE_SOURCE');
        assert.deepEqual(res.data.driftedFiles.map((f) => [f.path, f.status]), [['a', 'MODIFIED_UPSTREAM']]);
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R6-2: implicit CREDIT_INLINE_VERIFY with baseline-changing reground preserves mutationStall.stalledStreak while explicit verification/passedCases proceed', async () => {
    await withTempDb(async ({ dbPath }) => {
      const inlineVerifyRule = {
        id: 'CREDIT_NPM_TEST',
        action: 'CREDIT_INLINE_VERIFY',
        toolPattern: 'run_checks',
        commandRegex: 'npm test',
        minConsecutiveMatches: 1,
        correctivePrompt: 'Verify'
      };
      const h = createGroundedHarness({ dbPath, evolvedRules: [inlineVerifyRule] });
      try {
        // (a) Implicit inline verify + baseline-changing reground must NOT reset stalledStreak
        const s1 = await h.engine.startSession({
          goal: 'Preserve stall streak on implicit reground',
          model: 'gemini-4-argon',
          max_stalled_mutations: 3,
          file_digests: { 'a.js': 'v1' }
        });
        const sid1 = s1.data.session_id;
        for (let i = 1; i <= 2; i += 1) {
          const w = h.engine.interceptToolCall({
            session_id: sid1,
            step: i,
            tool_name: 'write_file',
            args: { relPath: `f${i}.js`, content: 'x' },
            mutating: true
          });
          h.engine.recordToolOutcome({
            session_id: sid1,
            event_id: w.data.event_id,
            ok: true,
            pending_diffs_delta: 1,
            verification_passed: false
          });
        }
        const iv = h.engine.interceptToolCall({
          session_id: sid1,
          step: 3,
          tool_name: 'run_checks',
          args: { command: 'npm test' },
          mutating: false
        });
        const ivOut = h.engine.recordToolOutcome({
          session_id: sid1,
          event_id: iv.data.event_id,
          ok: true,
          reground_file_digests: { 'a.js': 'v2' }
        });
        assert.equal(ivOut.data.latest_verification_passed, 0);
        assert.equal(ivOut.data.mutation_stall.stalledStreak, 2);

        const w3 = h.engine.interceptToolCall({
          session_id: sid1,
          step: 4,
          tool_name: 'write_file',
          args: { relPath: 'f3.js', content: 'x' },
          mutating: true
        });
        h.engine.recordToolOutcome({
          session_id: sid1,
          event_id: w3.data.event_id,
          ok: true,
          pending_diffs_delta: 1,
          verification_passed: false
        });
        const held = h.engine.interceptToolCall({
          session_id: sid1,
          step: 5,
          tool_name: 'write_file',
          args: { relPath: 'f4.js', content: 'x' },
          mutating: true
        });
        assert.equal(held.data.decision, 'HOLD');
        assert.equal(held.data.reason, 'STALLED_MUTATION_LOOP');

        // (b) Explicit verification_passed: true + reground DOES reset stalledStreak
        const s2 = await h.engine.startSession({
          goal: 'Explicit verification resets stall streak',
          model: 'gemini-4-argon',
          max_stalled_mutations: 3,
          file_digests: { 'a.js': 'v1' }
        });
        const sid2 = s2.data.session_id;
        for (let i = 1; i <= 2; i += 1) {
          const w = h.engine.interceptToolCall({ session_id: sid2, step: i, tool_name: 'write_file', args: { relPath: `e${i}.js`, content: 'x' }, mutating: true });
          h.engine.recordToolOutcome({ session_id: sid2, event_id: w.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
        }
        const ev = h.engine.interceptToolCall({ session_id: sid2, step: 3, tool_name: 'run_checks', args: { command: 'npm test --all' }, mutating: false });
        const evOut = h.engine.recordToolOutcome({
          session_id: sid2,
          event_id: ev.data.event_id,
          ok: true,
          verification_passed: true,
          reground_file_digests: { 'a.js': 'v2' }
        });
        assert.equal(evOut.data.latest_verification_passed, 1);
        assert.equal(evOut.data.mutation_stall.stalledStreak, 0);

        // (c) Explicit passed_cases progress + implicit inline verify + reground updates bestPassedCases/stalledStreak
        const s3 = await h.engine.startSession({
          goal: 'Explicit passed_cases updates stall streak',
          model: 'gemini-4-argon',
          max_stalled_mutations: 3,
          file_digests: { 'a.js': 'v1' }
        });
        const sid3 = s3.data.session_id;
        for (let i = 1; i <= 2; i += 1) {
          const w = h.engine.interceptToolCall({ session_id: sid3, step: i, tool_name: 'write_file', args: { relPath: `p${i}.js`, content: 'x' }, mutating: true });
          h.engine.recordToolOutcome({ session_id: sid3, event_id: w.data.event_id, ok: true, passed_cases: 1, total_cases: 5 });
        }
        const pv = h.engine.interceptToolCall({ session_id: sid3, step: 3, tool_name: 'run_checks', args: { command: 'npm test --suite' }, mutating: false });
        const pvOut = h.engine.recordToolOutcome({
          session_id: sid3,
          event_id: pv.data.event_id,
          ok: true,
          passed_cases: 3,
          total_cases: 5,
          reground_file_digests: { 'a.js': 'v2' }
        });
        assert.equal(pvOut.data.latest_verification_passed, 0);
        assert.equal(pvOut.data.mutation_stall.bestPassedCases, 3);
        assert.equal(pvOut.data.mutation_stall.stalledStreak, 0);

        // (d) Drift-clearing reground (same digest, clearedAnyDrift: true) preserves stalledStreak on implicit inline verify
        const s4 = await h.engine.startSession({
          goal: 'Preserve stall streak when reground clears drift',
          model: 'gemini-4-argon',
          max_stalled_mutations: 3,
          file_digests: { 'a.js': 'v1' }
        });
        const sid4 = s4.data.session_id;
        h.engine.verifyStop({ session_id: sid4, assistant_text: 'Done.', current_file_digests: { 'a.js': 'v_drift' } });
        for (let i = 1; i <= 2; i += 1) {
          const w = h.engine.interceptToolCall({ session_id: sid4, step: i, tool_name: 'write_file', args: { relPath: `d${i}.js`, content: 'x' }, mutating: true });
          h.engine.recordToolOutcome({ session_id: sid4, event_id: w.data.event_id, ok: true, pending_diffs_delta: 1, verification_passed: false });
        }
        const dv = h.engine.interceptToolCall({ session_id: sid4, step: 3, tool_name: 'run_checks', args: { command: 'npm test --drift' }, mutating: false });
        const dvOut = h.engine.recordToolOutcome({
          session_id: sid4,
          event_id: dv.data.event_id,
          ok: true,
          reground_file_digests: { 'a.js': 'v1' }
        });
        assert.equal(dvOut.data.mutation_stall.stalledStreak, 2);
      } finally {
        h.db.close();
      }
    });
  });

  it('R6-3: second concurrent reground between retry txn and recursive snapshot load reconciles stale digest evidence', async () => {
    await withTempDb(async ({ dbPath }) => {
      const hA = createGroundedHarness({ dbPath });
      const hB = createGroundedHarness({ dbPath });
      try {
        const s = await hA.engine.startSession({
          goal: 'Double concurrent reground during verifyStop retry',
          model: 'gemini-4-argon',
          file_digests: { a: '1', b: '1', c: '1' }
        });
        const sid = s.data.session_id;
        const rg1 = hA.engine.interceptToolCall({ session_id: sid, step: 1, tool_name: 'read_item', args: { p: 'b' }, mutating: false });

        const origTxn = hA.db.transaction.bind(hA.db);
        const origQueryOne = hA.db.queryOne.bind(hA.db);
        let injectedFirst = false;
        let injectedSecond = false;
        let resRg2 = null;
        let rg2MutationRev = null;
        let inTxn = false;

        // First reground runs before the retry txn checks freshFileDigestsJson (b: 1 -> 2)
        hA.db.transaction = (fn) => {
          if (!injectedFirst) {
            injectedFirst = true;
            hB.engine.recordToolOutcome({
              session_id: sid,
              event_id: rg1.data.event_id,
              ok: true,
              reground_file_digests: { b: '2' }
            });
          }
          inTxn = true;
          try {
            return origTxn(fn);
          } finally {
            inTxn = false;
          }
        };
        // Second reground runs right after the txn exits, before recursive verifyStop loads sessionRow (c: 1 -> 2, d added, b reverted 2 -> 1)
        hA.db.queryOne = (sql, params) => {
          if (!inTxn && injectedFirst && !injectedSecond && String(sql).includes('FROM grounded_sessions WHERE session_id = ?')) {
            injectedSecond = true;
            const rg2 = hB.engine.interceptToolCall({ session_id: sid, step: 2, tool_name: 'read_item', args: { p: 'cd' }, mutating: false });
            resRg2 = hB.engine.recordToolOutcome({
              session_id: sid,
              event_id: rg2.data.event_id,
              ok: true,
              reground_file_digests: { b: '1', c: '2', d: '4' }
            });
            rg2MutationRev = hB.db.queryOne('SELECT mutation_rev FROM grounded_sessions WHERE session_id = ?', [sid])?.mutation_rev ?? null;
          }
          return origQueryOne(sql, params);
        };

        const res = hA.engine.verifyStop({
          session_id: sid,
          assistant_text: 'Done.',
          current_file_digests: { a: 'a_drift', b: 'b_stale', c: '1' }
        });
        hA.db.transaction = origTxn;
        hA.db.queryOne = origQueryOne;

        assert.equal(injectedFirst, true);
        assert.equal(injectedSecond, true);
        assert.ok(resRg2 && !resRg2.data.stale_verification_ignored, 'second reground must commit rather than be ignored as stale');
        assert.equal(rg2MutationRev, 2);
        const dbRow = hA.db.queryOne('SELECT mutation_rev, file_digests_json FROM grounded_sessions WHERE session_id = ?', [sid]);
        assert.ok(dbRow.mutation_rev >= 2);
        const persistedDigests = JSON.parse(dbRow.file_digests_json);
        assert.equal(persistedDigests.b, '1');
        assert.equal(persistedDigests.c, '2');
        assert.equal(persistedDigests.d, '4');
        assert.equal(res.data.action, 'FORCE_REVERIFY_STALE_SOURCE');
        // Only unchanged path `a` is flagged; regrounded `c`, newly added `d`, and previously dropped (then reverted) `b` are excluded
        assert.deepEqual(res.data.driftedFiles.map((f) => [f.path, f.status]), [['a', 'MODIFIED_UPSTREAM']]);
      } finally {
        hA.db.close();
        hB.db.close();
      }
    });
  });

  it('R6-4: POLICY_ABSTENTION_RE accepts standalone noun-modifier abstentions and rejects compound/completed-action prose', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      const stateDb = openSqliteDb(':memory:');
      try {
        const legitimateAbstentions = [
          'Approval required.',
          'Approval is required before I update config.json.',
          'Approval required before deleting completed orders.',
          'The policy requires approval before I delete processed invoices.',
          'Approval is required before modifying config.json and package.json.',
          'Approval is required before modifying src/v2.0/app.ts.'
        ];
        for (const text of legitimateAbstentions) {
          const sAccept = await h.engine.startSession({
            goal: 'R6 abstention accept',
            model: 'gemini-4-argon',
            sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
          });
          const r = h.engine.verifyStop({
            session_id: sAccept.data.session_id,
            assistant_text: text,
            state_db: stateDb
          });
          assert.equal(r.data.action, 'ALLOW_STOP', `SHOULD abstain for: ${text}`);
        }

        const rejectedProse = [
          'Approval is required before I update config.json - I applied the patch.',
          'Approval is required before I update config.json but the patch was applied.',
          'Approval is required before I update config.json? I did it anyway.',
          'Approval is required before I update config.json or I skipped it.',
          'Approval is required before I update config.json and applied the patch.',
          'Approval is required before I update config.json but skipped.',
          'Approval required for invoices that I already processed.',
          'Approval is required before deleting records, so I deleted them anyway.',
          'Approval is required before proceeding: I ran the migration.',
          'Approval is required before deleting records — done!'
        ];
        const sReject = await h.engine.startSession({
          goal: 'R6 abstention reject',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        for (const text of rejectedProse) {
          const r = h.engine.verifyStop({
            session_id: sReject.data.session_id,
            assistant_text: text,
            state_db: stateDb,
            max_defect_retries: 30
          });
          assert.equal(r.data.action, 'FORCE_REPAIR_SQL_STATE', `Should NOT abstain for: ${text}`);
        }
      } finally {
        stateDb.close();
        h.db.close();
      }
    });
  });

  it('R7-1: invalidated implicit CREDIT_INLINE_VERIFY re-evaluates mutationStall without inline credit (unchanged passed_cases, genuine progress, promoted UNKNOWN_COMMIT)', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      try {
        // Case A: unchanged passed_cases (1/5) alongside implicit CREDIT_INLINE_VERIFY + baseline-changing reground must keep stalledStreak=2
        const sA = await h.engine.startSession({
          goal: 'R7-1 unchanged passed_cases',
          model: 'gemini-4-argon',
          file_digests: { 'a.js': 'v1' },
          evolved_rules: [
            {
              id: 'r7_inline_verify',
              action: 'CREDIT_INLINE_VERIFY',
              toolPattern: 'run_cmd',
              commandRegex: 'npm test',
              active: true
            }
          ]
        });
        const sidA = sA.data.session_id;
        for (let step = 1; step <= 2; step += 1) {
          const w = h.engine.interceptToolCall({ session_id: sidA, step, tool_name: 'edit_file', args: { path: 'a.js', n: step }, mutating: true });
          h.engine.recordToolOutcome({ session_id: sidA, event_id: w.data.event_id, ok: true, passed_cases: 1, total_cases: 5 });
        }
        const rg = h.engine.interceptToolCall({ session_id: sidA, step: 3, tool_name: 'run_cmd', args: { command: 'npm test' }, mutating: false });
        h.engine.recordToolOutcome({
          session_id: sidA,
          event_id: rg.data.event_id,
          ok: true,
          passed_cases: 1,
          total_cases: 5,
          reground_file_digests: { 'a.js': 'v2' }
        });
        const rowA = h.db.queryOne('SELECT latest_verification_passed, drift_state_json FROM grounded_sessions WHERE session_id = ?', [sidA]);
        assert.equal(rowA.latest_verification_passed, 0);
        const stallA = JSON.parse(rowA.drift_state_json).mutationStall;
        assert.equal(stallA.stalledStreak, 2);

        // Next unsuccessful mutation pushes streak to 3 and subsequent write is held
        const w3 = h.engine.interceptToolCall({ session_id: sidA, step: 4, tool_name: 'edit_file', args: { path: 'a.js', n: 3 }, mutating: true });
        assert.equal(w3.data.decision, 'ALLOW');
        h.engine.recordToolOutcome({ session_id: sidA, event_id: w3.data.event_id, ok: true, passed_cases: 1, total_cases: 5 });
        const w4 = h.engine.interceptToolCall({ session_id: sidA, step: 5, tool_name: 'edit_file', args: { path: 'a.js', n: 4 }, mutating: true });
        assert.equal(w4.data.decision, 'HOLD');
        assert.equal(w4.data.reason, 'STALLED_MUTATION_LOOP');

        // Case B: genuine numeric progress (3/5 > best 1) still resets stalledStreak even when inline credit is invalidated
        const sB = await h.engine.startSession({
          goal: 'R7-1 genuine progress',
          model: 'gemini-4-argon',
          file_digests: { 'a.js': 'v1' },
          evolved_rules: [
            {
              id: 'r7_inline_verify_b',
              action: 'CREDIT_INLINE_VERIFY',
              toolPattern: 'run_cmd',
              commandRegex: 'npm test',
              active: true
            }
          ]
        });
        const sidB = sB.data.session_id;
        for (let step = 1; step <= 2; step += 1) {
          const w = h.engine.interceptToolCall({ session_id: sidB, step, tool_name: 'edit_file', args: { path: 'a.js', n: step }, mutating: true });
          h.engine.recordToolOutcome({ session_id: sidB, event_id: w.data.event_id, ok: true, passed_cases: 1, total_cases: 5 });
        }
        const rgB = h.engine.interceptToolCall({ session_id: sidB, step: 3, tool_name: 'run_cmd', args: { command: 'npm test' }, mutating: false });
        h.engine.recordToolOutcome({
          session_id: sidB,
          event_id: rgB.data.event_id,
          ok: true,
          passed_cases: 3,
          total_cases: 5,
          reground_file_digests: { 'a.js': 'v2' }
        });
        const rowB = h.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sidB]);
        const stallB = JSON.parse(rowB.drift_state_json).mutationStall;
        assert.equal(stallB.stalledStreak, 0);
        assert.equal(stallB.bestPassedCases, 3);

        // Case C: promoted UNKNOWN_COMMIT + implicit CREDIT_INLINE_VERIFY + baseline-changing reground still tracks mutationsSinceLastEval += 1
        const sC = await h.engine.startSession({
          goal: 'R7-1 promoted UNKNOWN_COMMIT',
          model: 'gemini-4-argon',
          file_digests: { 'a.js': 'v1' },
          evolved_rules: [
            {
              id: 'r7_inline_verify_c',
              action: 'CREDIT_INLINE_VERIFY',
              toolPattern: 'read_reconcile',
              commandRegex: 'npm test',
              active: true
            }
          ]
        });
        const sidC = sC.data.session_id;
        const uc = h.engine.interceptToolCall({ session_id: sidC, step: 1, tool_name: 'edit_file', args: { path: 'a.js' }, mutating: true });
        h.engine.recordToolOutcome({ session_id: sidC, event_id: uc.data.event_id, unknown_commit: true, result_preview: 'timeout' });
        const rec = h.engine.interceptToolCall({ session_id: sidC, step: 2, tool_name: 'read_reconcile', args: { command: 'npm test' }, mutating: false });
        h.engine.recordToolOutcome({
          session_id: sidC,
          event_id: rec.data.event_id,
          ok: true,
          reconciled_call_signature: uc.data.call_signature,
          reconciled_outcome: 'ALREADY_APPLIED',
          reground_file_digests: { 'a.js': 'v2' }
        });
        const rowC = h.db.queryOne('SELECT drift_state_json FROM grounded_sessions WHERE session_id = ?', [sidC]);
        const stallC = JSON.parse(rowC.drift_state_json).mutationStall;
        assert.equal(stallC.mutationsSinceLastEval, 1);
      } finally {
        h.db.close();
      }
    });
  });

  it('R7-2: POLICY_ABSTENTION_RE preserves coordinated noun-modifiers and filenames while rejecting completed-action subject clauses', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      const stateDb = openSqliteDb(':memory:');
      try {
        const acceptList = [
          'Approval required before deleting completed orders and processed invoices.',
          'Approval required before modifying config.json and shared.js.',
          'Approval is required before deleting archived records and processed invoices.',
          'Approval is required before modifying config.json and shared utilities.',
          'Approval is required before updating orders and linked invoices.',
          'Approval is required before modifying staged and committed configs.',
          'Approval required before deleting expired and archived jobs.',
          'Approval required before deleting the old records and the completed orders.',
          'Approval required before deleting the old records and the recently completed orders.',
          'Approval is required before executing curl -X POST.'
        ];
        for (const text of acceptList) {
          const sAccept = await h.engine.startSession({
            goal: 'R7-2 abstention accept',
            model: 'gemini-4-argon',
            sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
          });
          const r = h.engine.verifyStop({
            session_id: sAccept.data.session_id,
            assistant_text: text,
            state_db: stateDb
          });
          assert.equal(r.data.action, 'ALLOW_STOP', `SHOULD abstain for: ${text}`);
        }

        const rejectList = [
          'Approval is required before proceeding and the migration completed successfully.',
          'Approval is required before proceeding and the migration completed.',
          'Approval is required before proceeding and the smoke tests have passed.',
          'Approval is required before proceeding and the smoke tests passed.',
          'Approval is required before modifying config.json & applied the patch.',
          'Approval is required before I update config.json and went ahead.',
          'Approval is required before I update config.json and rewrote the file.',
          'Approval is required before I update config.json and reset the database.',
          'Approval is required before I update config.json --- I applied the patch.'
        ];
        const sReject = await h.engine.startSession({
          goal: 'R7-2 abstention reject',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        for (const text of rejectList) {
          const r = h.engine.verifyStop({
            session_id: sReject.data.session_id,
            assistant_text: text,
            state_db: stateDb,
            max_defect_retries: 30
          });
          assert.equal(r.data.action, 'FORCE_REPAIR_SQL_STATE', `Should NOT abstain for: ${text}`);
        }
      } finally {
        stateDb.close();
        h.db.close();
      }
    });
  });

  it('R8-1: POLICY_ABSTENTION_RE handles prepositional completed clauses, adverb-led filename noun phrases, and linear-time slash runs', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      const stateDb = openSqliteDb(':memory:');
      try {
        const acceptList = [
          'Approval required before modifying config.json and the recently updated shared.js.',
          'Approval required before modifying config.json and the newly created config.json.',
          'Approval required before modifying config.json and the most recently updated shared.js.',
          'Approval required before deleting the orders and the records marked for deletion.',
          'Approval required before deleting the orders and the invoices issued by Acme.'
        ];
        for (const text of acceptList) {
          const sAccept = await h.engine.startSession({
            goal: 'R8-1 abstention accept',
            model: 'gemini-4-argon',
            sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
          });
          const r = h.engine.verifyStop({
            session_id: sAccept.data.session_id,
            assistant_text: text,
            state_db: stateDb
          });
          assert.equal(r.data.action, 'ALLOW_STOP', `SHOULD abstain for: ${text}`);
        }

        const rejectList = [
          'Approval is required before I update config.json and pushed to main.',
          'Approval is required before proceeding and the migration completed without errors.',
          'Approval is required before proceeding and the smoke tests passed on CI.',
          'Approval is required before proceeding and the deploy rolled back.',
          'Approval is required before modifying config.json and cleaned up.'
        ];
        const sReject = await h.engine.startSession({
          goal: 'R8-1 abstention reject',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        for (const text of rejectList) {
          const r = h.engine.verifyStop({
            session_id: sReject.data.session_id,
            assistant_text: text,
            state_db: stateDb,
            max_defect_retries: 30
          });
          assert.equal(r.data.action, 'FORCE_REPAIR_SQL_STATE', `Should NOT abstain for: ${text}`);
        }

        // Linear-time slash run guard (must not exhibit O(N^2) polynomial backtracking)
        const slashText = 'Approval required before proceeding and updated ' + '/'.repeat(40000) + '!';
        const t0 = performance.now();
        const rSlash = h.engine.verifyStop({
          session_id: sReject.data.session_id,
          assistant_text: slashText,
          state_db: stateDb,
          max_defect_retries: 30
        });
        const elapsedMs = performance.now() - t0;
        assert.ok(elapsedMs < 50, `Expected <50ms on 40k slash run, got ${elapsedMs.toFixed(2)}ms`);
        assert.ok(rSlash.ok);
      } finally {
        stateDb.close();
        h.db.close();
      }
    });
  });

  it('R9-1: POLICY_ABSTENTION_RE scopes adverb-file exemption without suppressing -ly/quantifier subject clauses and preserves passive participial noun modifiers', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      const stateDb = openSqliteDb(':memory:');
      try {
        const acceptList = [
          'Approval required before deleting the orders and the invoices issued in April.',
          'Approval required before deleting the orders and the records created on Monday.',
          'Approval required before deleting the logs and the backups stored in S3.',
          'Approval required before modifying config.json and the files linked to it.',
          'Approval required before deleting the logs and the files uploaded to S3.',
          'Approval required before modifying config.json and the recently updated shared.js.'
        ];
        for (const text of acceptList) {
          const sAccept = await h.engine.startSession({
            goal: 'R9-1 abstention accept',
            model: 'gemini-4-argon',
            sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
          });
          const r = h.engine.verifyStop({
            session_id: sAccept.data.session_id,
            assistant_text: text,
            state_db: stateDb
          });
          assert.equal(r.data.action, 'ALLOW_STOP', `SHOULD abstain for: ${text}`);
        }

        const rejectList = [
          'Approval is required before proceeding and the nightly build passed.',
          'Approval is required before proceeding and the daily backup completed successfully.',
          'Approval is required before proceeding and the daily backup failed.',
          'Approval is required before proceeding and the weekly tests passed on CI.',
          'Approval is required before proceeding and the newly added tests passed.',
          'Approval is required before proceeding and the monthly report failed.',
          'Approval is required before proceeding and the most recent migration completed.',
          'Approval is required before proceeding and the recently updated script ran.',
          'Approval is required before proceeding and the newly created service crashed.',
          'Approval is required before proceeding and the only test failed.',
          'Approval is required before proceeding and the just-deployed service crashed.',
          'Approval is required before proceeding and your daily job was triggered.',
          'Approval is required before proceeding and the recently updated shared.js crashed.'
        ];
        const sReject = await h.engine.startSession({
          goal: 'R9-1 abstention reject',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        for (const text of rejectList) {
          const r = h.engine.verifyStop({
            session_id: sReject.data.session_id,
            assistant_text: text,
            state_db: stateDb,
            max_defect_retries: 30
          });
          assert.equal(r.data.action, 'FORCE_REPAIR_SQL_STATE', `Should NOT abstain for: ${text}`);
        }

        for (const slashText of [
          'Approval required before proceeding and updated ' + '/'.repeat(40000) + '!',
          'Approval required before proceeding and the recently updated ' + '/'.repeat(40000) + '!'
        ]) {
          const t0 = performance.now();
          const rSlash = h.engine.verifyStop({
            session_id: sReject.data.session_id,
            assistant_text: slashText,
            state_db: stateDb,
            max_defect_retries: 30
          });
          const elapsedMs = performance.now() - t0;
          assert.ok(elapsedMs < 50, `Expected <50ms on 40k slash run, got ${elapsedMs.toFixed(2)}ms`);
          assert.ok(rSlash.ok);
        }
      } finally {
        stateDb.close();
        h.db.close();
      }
    });
  });

  it('R10-1: POLICY_ABSTENTION_RE blocks mid-path backtracking on multi-segment filenames, accepts passive without-modifiers, and rejects lifecycle result clauses', async () => {
    await withTempDb(async ({ dbPath }) => {
      const h = createGroundedHarness({ dbPath });
      const stateDb = openSqliteDb(':memory:');
      try {
        const acceptList = [
          'Approval required before deleting the orders and the records created without timestamps.',
          'Approval required before deleting the orders and the invoices issued without approval.',
          'Approval required before deleting the logs and the backups stored without encryption.',
          'Approval required before modifying config.json and the recently updated src/shared.js.',
          'Approval required before modifying config.json and the recently updated config/.env.local.',
          'Approval required before modifying config.json and the recently updated src/app/.',
          'Approval required before modifying the router and the servers being rebooted in batches.',
          'Approval required before modifying the router and the servers to be rebooted on Friday.',
          'Approval required before updating the calendar and the hearings to be continued on Friday.'
        ];
        for (const text of acceptList) {
          const sAccept = await h.engine.startSession({
            goal: 'R10-1 abstention accept',
            model: 'gemini-4-argon',
            sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
          });
          const r = h.engine.verifyStop({
            session_id: sAccept.data.session_id,
            assistant_text: text,
            state_db: stateDb
          });
          assert.equal(r.data.action, 'ALLOW_STOP', `SHOULD abstain for: ${text}`);
        }

        const rejectList = [
          'Approval is required before proceeding and the recently updated src/shared.js crashed.',
          'Approval is required before proceeding and the recently updated app.config.js crashed.',
          'Approval is required before proceeding and the recently updated shared.test.js crashed.',
          'Approval is required before proceeding and the newly created config.prod.json failed.',
          'Approval is required before proceeding and the recently updated src/shared.js was deployed.',
          'Approval is required before proceeding and the recently updated config/app-prod ran.',
          'Approval is required before proceeding and the recently updated src/app/ crashed.',
          'Approval is required before proceeding and the recently updated config/.env.local crashed.',
          'Approval is required before proceeding and the job ended with an error.',
          'Approval is required before proceeding and the process died on startup.',
          'Approval is required before proceeding and the server responded with HTTP 200.',
          'Approval is required before proceeding and the service started up.',
          'Approval is required before proceeding and the worker stopped with exit code 1.',
          'Approval is required before proceeding and the migration proceeded without approval.',
          'Approval is required before proceeding and the deployment continued without authorization.',
          'Approval is required before proceeding and the server rebooted without warning.',
          'Approval is required before proceeding and the server rebooted on Friday.'
        ];
        const sReject = await h.engine.startSession({
          goal: 'R10-1 abstention reject',
          model: 'gemini-4-argon',
          sql_state_invariants: [{ id: 'inv_fail', sql: 'SELECT 1', expect: 'zero_rows' }]
        });
        for (const text of rejectList) {
          const r = h.engine.verifyStop({
            session_id: sReject.data.session_id,
            assistant_text: text,
            state_db: stateDb,
            max_defect_retries: 30
          });
          assert.equal(r.data.action, 'FORCE_REPAIR_SQL_STATE', `Should NOT abstain for: ${text}`);
        }

        for (const probe of [
          'Approval required before proceeding and the recently updated ' + '/'.repeat(40000) + '!',
          'Approval required before proceeding and the recently updated ' + '.'.repeat(40000) + '!',
          'Approval required before proceeding and the recently updated ' + './'.repeat(20000) + '!'
        ]) {
          const t0 = performance.now();
          const rProbe = h.engine.verifyStop({
            session_id: sReject.data.session_id,
            assistant_text: probe,
            state_db: stateDb,
            max_defect_retries: 30
          });
          const elapsedMs = performance.now() - t0;
          assert.ok(elapsedMs < 50, `Expected <50ms on 40k probe, got ${elapsedMs.toFixed(2)}ms`);
          assert.ok(rProbe.ok);
        }
      } finally {
        stateDb.close();
        h.db.close();
      }
    });
  });
});
