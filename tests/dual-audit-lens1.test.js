import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openSqliteDb } from '@krusch/toolkit/sqlite';
import { createGroundedHarness } from '../src/index.js';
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
