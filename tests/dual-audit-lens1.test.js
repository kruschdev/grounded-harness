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
        assert.equal(driftStop.data.action, 'FORCE_REVERIFY_STALE_SOURCE');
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
