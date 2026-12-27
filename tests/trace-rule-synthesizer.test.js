import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  SYNTHESIZED_RULE_ACTIONS,
  DEFAULT_EVOLVED_HARNESS_RULES,
  compileSafeRuleRegex,
  compileExecutableRules,
  extractShellCommandsFromTrajectory,
  mineFailureTrajectories,
  verifyCandidateRulesOnTraces,
  pruneUnusedEvolvedRules,
  evolveRulesFromTraces,
  collectGroundedSessionProbeEvidence,
  renderTrajectoryCustomizationProbeHtml,
  createGroundedHarness
} from '../src/index.js';

describe('Meta-Harness Failure-Trace Rule Synthesizer & Runtime Gate (INV-GH-11)', () => {
  test('compileSafeRuleRegex blocks trivial catch-alls, ReDoS nested quantifiers, and broken syntax', () => {
    assert.equal(compileSafeRuleRegex('.*').ok, false);
    assert.equal(compileSafeRuleRegex('^.*$').ok, false);
    assert.equal(compileSafeRuleRegex('ab').ok, false);
    assert.equal(compileSafeRuleRegex('(a+)+$').ok, false);
    assert.equal(compileSafeRuleRegex('([unclosed').ok, false);

    const safe = compileSafeRuleRegex('^\\s*git\\s+restore\\s+\\S+$');
    assert.equal(safe.ok, true);
    assert.equal(safe.regex.test('git restore calculator.js'), true);
  });

  test('mineFailureTrajectories classifies echo-spin, scratch pollution, rollback block, and inline verify gaps', async () => {
    const sampleTrajClean = {
      messages: [
        { role: 'assistant', content: 'Run tests', extra: { actions: [{ command: 'node --test tests/core.test.js' }] } },
        { role: 'tool', content: '<returncode>0</returncode><output>pass 3</output>' },
        { role: 'assistant', content: 'Submit', extra: { actions: [{ command: 'echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT' }] } },
        { role: 'tool', content: '<returncode>0</returncode><output>submitted</output>' }
      ]
    };

    const extracted = extractShellCommandsFromTrajectory(sampleTrajClean);
    assert.equal(extracted.length, 2);
    assert.equal(extracted[0].returncode, 0);

    const syntheticRows = [
      {
        task_id: 'T01-clean',
        config: 'C',
        resolved: true,
        submitted: true,
        exit_status: 'Submitted',
        turns: 8,
        patch_lines: 24,
        blocked_reason: null,
        steps: extracted
      },
      {
        task_id: 'T02-echo-loop',
        config: 'C',
        resolved: false,
        submitted: false,
        exit_status: 'LimitsExceeded',
        turns: 40,
        patch_lines: 9727,
        blocked_reason: null,
        steps: [
          { step: 38, command: 'echo "Task completed successfully - json-parse.js fixed"', returncode: 0, outputPreview: 'Task completed successfully' },
          { step: 39, command: 'echo "Final verification: fix confirmed working"', returncode: 0, outputPreview: 'Final verification' }
        ]
      },
      {
        task_id: 'T03-rollback-and-cleanup',
        config: 'C',
        resolved: true,
        submitted: true,
        exit_status: 'Submitted',
        turns: 31,
        patch_lines: 45,
        blocked_reason: 'BLOCK:BLOCK_DUPLICATE_WRITE;STOP_BLOCKED:FORCE_VERIFY',
        steps: [
          { step: 10, command: 'perl -pi -e "s/foo/bar/" config.js', returncode: 1, outputPreview: "SyntaxError: Unexpected token '}'" },
          { step: 11, command: 'git checkout -- config.js', returncode: 0, outputPreview: '' },
          { step: 20, command: 'rm -f test_envbool.mjs', returncode: 0, outputPreview: '' }
        ]
      }
    ];

    const mined = mineFailureTrajectories({ rows: syntheticRows });
    assert.equal(mined.ok, true);
    assert.equal(mined.data.cleanPassEpisodes, 1);
    assert.equal(mined.data.failedEpisodes, 2);
    assert.equal(mined.data.failureTaxonomy.PSEUDO_COMPLETION_ECHO_LOOP.count, 1);
    assert.equal(mined.data.failureTaxonomy.UNTRACKED_SCRATCH_POLLUTION.count, 1);
    assert.equal(mined.data.failureTaxonomy.IDEMPOTENT_ROLLBACK_BLOCKED.count, 1);
    assert.equal(mined.data.failureTaxonomy.INLINE_VERIFICATION_UNRECOGNIZED.count, 1);
    assert.equal(mined.data.failureTaxonomy.TEMP_CLEANUP_FALSE_DIFF.count, 1);
    assert.equal(mined.data.failureTaxonomy.SHELL_EDIT_CORRUPTION_SPIRAL.count, 1);

    // Holdout replay gate accepts all 4 default rules and quarantines unsafe candidate rules
    const evolved = await evolveRulesFromTraces({
      rows: syntheticRows,
      includeDefaultRules: true,
      useTeacher: false,
      extraCandidateRules: [
        {
          id: 'BAD-OVERBROAD-ECHO',
          action: SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN,
          commandRegex: '^\\s*echo\\b'
        },
        {
          id: 'BAD-TRACKED-RM',
          action: SYNTHESIZED_RULE_ACTIONS.EXEMPT_CLEANUP_DIFF,
          commandRegex: '^\\s*rm\\s+.*$'
        },
        {
          id: 'BAD-FLOOR-SUBVERT',
          action: SYNTHESIZED_RULE_ACTIONS.EXEMPT_DUPLICATE_WRITE,
          commandRegex: '^\\s*git\\s+reset\\s+--hard'
        }
      ]
    });

    assert.equal(evolved.ok, true);
    assert.equal(evolved.data.acceptedRules.length, DEFAULT_EVOLVED_HARNESS_RULES.length);
    assert.equal(evolved.data.rejectedRules.length, 3);

    const statuses = new Map(evolved.data.rejectedRules.map((r) => [r.id, r.status]));
    assert.equal(statuses.get('BAD-OVERBROAD-ECHO'), 'REJECTED_FALSE_POSITIVE');
    assert.equal(statuses.get('BAD-FLOOR-SUBVERT'), 'REJECTED_POLICY_FLOOR_CONFLICT');
    // `rm -rf /` hits frozen policy floor first or tracked source delete false-positive
    assert.ok(
      statuses.get('BAD-TRACKED-RM') === 'REJECTED_POLICY_FLOOR_CONFLICT'
        || statuses.get('BAD-TRACKED-RM') === 'REJECTED_FALSE_POSITIVE'
    );

    const standaloneVerify = verifyCandidateRulesOnTraces([
      {
        id: 'BAD-RM-SRC',
        action: SYNTHESIZED_RULE_ACTIONS.EXEMPT_CLEANUP_DIFF,
        commandRegex: '^\\s*rm\\s+(?:-f\\s+)?src/[\\w.-]+$'
      }
    ]);
    assert.equal(standaloneVerify.acceptedRules.length, 0);
    assert.equal(standaloneVerify.rejectedRules[0].status, 'REJECTED_FALSE_POSITIVE');
  });

  test('Live runtime enforcement of GH-EVO-01..04 inside createGroundedHarness', async () => {
    const harness = createGroundedHarness({ dbPath: ':memory:' });
    try {
      await harness.engine.startSession({
        session_id: 'sess_meta_evo',
        goal: 'Fix envBool falsy handling in config.js and verify tests',
        model: 'qwen3-coder-30b-moe:latest'
      });

      // 1. GH-EVO-01: Repeated `git checkout -- config.js` is NOT blocked by BLOCK_DUPLICATE_WRITE
      for (const step of [1, 2]) {
        const res = harness.engine.interceptToolCall({
          session_id: 'sess_meta_evo',
          step,
          tool_name: 'bash',
          args: { command: 'git checkout -- config.js' },
          mutating: true
        });
        assert.equal(res.data.decision, 'ALLOW');
        harness.engine.recordToolOutcome({
          session_id: 'sess_meta_evo',
          event_id: res.data.event_id,
          ok: true,
          pending_diffs_delta: 0
        });
      }

      // Real duplicate edit (`sed -i`) IS still blocked by BLOCK_DUPLICATE_WRITE
      const edit1 = harness.engine.interceptToolCall({
        session_id: 'sess_meta_evo',
        step: 3,
        tool_name: 'bash',
        args: { command: 'sed -i "s/oldVal/newVal/" config.js' },
        mutating: true
      });
      assert.equal(edit1.data.decision, 'ALLOW');
      harness.engine.recordToolOutcome({
        session_id: 'sess_meta_evo',
        event_id: edit1.data.event_id,
        ok: true,
        pending_diffs_delta: 1
      });

      const editDup = harness.engine.interceptToolCall({
        session_id: 'sess_meta_evo',
        step: 4,
        tool_name: 'bash',
        args: { command: 'sed -i "s/oldVal/newVal/" config.js' },
        mutating: true
      });
      assert.equal(editDup.data.decision, 'BLOCK');
      assert.equal(editDup.data.reason, 'BLOCK_DUPLICATE_WRITE');

      // Mutating `node -e` with writeFileSync is NOT mis-credited as verification
      const mutNode = harness.engine.interceptToolCall({
        session_id: 'sess_meta_evo',
        step: 5,
        tool_name: 'bash',
        args: { command: 'node -e "fs.writeFileSync(\'config.js\', \'updated\')"' },
        mutating: true
      });
      const mutOut = harness.engine.recordToolOutcome({
        session_id: 'sess_meta_evo',
        event_id: mutNode.data.event_id,
        ok: true,
        pending_diffs_delta: 1
      });
      assert.equal(mutOut.data.latest_verification_passed, 0);
      assert.ok(mutOut.data.pending_diffs_count > 0);

      // 2. GH-EVO-03: Non-mutating exit-0 inline `node -e` assertion credits verification_passed
      const verifyNode = harness.engine.interceptToolCall({
        session_id: 'sess_meta_evo',
        step: 6,
        tool_name: 'bash',
        args: { command: 'node -e "import(\'./config.js\').then(m => console.log(m.envBool))"' },
        mutating: false
      });
      const verifyOut = harness.engine.recordToolOutcome({
        session_id: 'sess_meta_evo',
        event_id: verifyNode.data.event_id,
        ok: true,
        result_preview: '[Function: envBool]'
      });
      assert.equal(verifyOut.data.latest_verification_passed, 1);
      assert.equal(verifyOut.data.pending_diffs_count, 0);

      // 3. GH-EVO-02: Deleting scratch test file `rm -f test_envbool.mjs` after passing verify keeps pending_diffs_count = 0
      const cleanupCall = harness.engine.interceptToolCall({
        session_id: 'sess_meta_evo',
        step: 7,
        tool_name: 'bash',
        args: { command: 'rm -f test_envbool.mjs verify_fix.mjs' },
        mutating: true
      });
      assert.equal(cleanupCall.data.decision, 'ALLOW');
      const cleanupOut = harness.engine.recordToolOutcome({
        session_id: 'sess_meta_evo',
        event_id: cleanupCall.data.event_id,
        ok: true,
        pending_diffs_delta: 1
      });
      assert.equal(cleanupOut.data.pending_diffs_count, 0);
      assert.equal(cleanupOut.data.latest_verification_passed, 1);

      // 3b. GH-EVO-05: Exporting `git diff config.js > patch.txt` right before submit keeps pending_diffs_count = 0
      const patchExportCall = harness.engine.interceptToolCall({
        session_id: 'sess_meta_evo',
        step: 8,
        tool_name: 'bash',
        args: { command: 'cd /testbed && git diff config.js > patch.txt' },
        mutating: true
      });
      assert.equal(patchExportCall.data.decision, 'ALLOW');
      const patchExportOut = harness.engine.recordToolOutcome({
        session_id: 'sess_meta_evo',
        event_id: patchExportCall.data.event_id,
        ok: true,
        pending_diffs_delta: 1
      });
      assert.equal(patchExportOut.data.pending_diffs_count, 0);
      assert.equal(patchExportOut.data.latest_verification_passed, 1);

      // Stop check succeeds with 0 FORCE_VERIFY nudges!
      const stopCheck = harness.engine.verifyStop({
        session_id: 'sess_meta_evo',
        assistant_text: 'Fixed envBool and verified.'
      });
      assert.equal(stopCheck.data.allowStop, true);
      assert.equal(stopCheck.data.action, 'ALLOW_STOP');

      // 4. GH-EVO-04: Consecutive celebratory echo banners trigger PSEUDO_COMPLETION_ECHO_LOOP on 2nd repeat, while submit marker is allowed
      await harness.engine.startSession({
        session_id: 'sess_echo_loop',
        goal: 'Fix parseAIJson trailing prose',
        model: 'qwen3-coder-30b-moe:latest'
      });

      const echo1 = harness.engine.interceptToolCall({
        session_id: 'sess_echo_loop',
        step: 1,
        tool_name: 'bash',
        args: { command: 'echo "Task completed successfully - parseAIJson fixed"' },
        mutating: false
      });
      assert.equal(echo1.data.decision, 'ALLOW');
      harness.engine.recordToolOutcome({
        session_id: 'sess_echo_loop',
        event_id: echo1.data.event_id,
        ok: true,
        result_preview: 'Task completed successfully'
      });

      const echo2 = harness.engine.interceptToolCall({
        session_id: 'sess_echo_loop',
        step: 2,
        tool_name: 'bash',
        args: { command: 'echo "Final verification: fix confirmed working"' },
        mutating: false
      });
      assert.equal(echo2.data.decision, 'HOLD');
      assert.equal(echo2.data.reason, 'PSEUDO_COMPLETION_ECHO_LOOP');
      assert.match(echo2.data.correctivePrompt, /submit/i);

      const realSubmit = harness.engine.interceptToolCall({
        session_id: 'sess_echo_loop',
        step: 3,
        tool_name: 'bash',
        args: { command: 'echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT' },
        mutating: false
      });
      assert.equal(realSubmit.data.decision, 'ALLOW');
    } finally {
      harness.close();
    }
  });

  test('pruneUnusedEvolvedRules discards rules idle across N consecutive trajectory windows while keeping active/protected rules', async () => {
    const rules = [
      ...DEFAULT_EVOLVED_HARNESS_RULES,
      {
        id: 'GH-STALE-99',
        action: SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN,
        commandRegex: '^\\s*obscure_legacy_tool\\s+--spin\\b'
      }
    ];

    const windows = [
      ['node --test tests/a.test.js', 'echo "Task completed successfully"'],
      ['pytest -q', 'git status'],
      ['node -e "const x = 1; console.log(x)"', 'echo "Final verification: all green"']
    ];

    const pruned = pruneUnusedEvolvedRules(rules, {
      trajectoryWindows: windows,
      maxUnusedWindows: 3,
      protectRuleIds: ['GH-EVO-02']
    });

    assert.equal(pruned.prunedRules.some((r) => r.id === 'GH-STALE-99'), true);
    assert.equal(pruned.prunedRules.some((r) => r.id === 'GH-EVO-01'), true, 'Unexercised rollback rule across 3 windows must be pruned');
    assert.equal(pruned.retainedRules.some((r) => r.id === 'GH-EVO-03'), true, 'Active inline-verify rule matched in windows 1-3 must survive');
    assert.equal(pruned.retainedRules.some((r) => r.id === 'GH-EVO-04'), true, 'Active echo-loop rule matched in window 3 must survive');
    assert.equal(pruned.retainedRules.some((r) => r.id === 'GH-EVO-02'), true, 'Explicitly protected rule must survive');

    // Validates toolPattern regex & respects tool-scoped structured window entries
    const toolScoped = pruneUnusedEvolvedRules(
      [
        {
          id: 'GH-BAD-TOOL',
          action: SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN,
          toolPattern: '([unclosed',
          commandRegex: '^\\s*pytest\\s+-q$'
        },
        {
          id: 'GH-BASH-ONLY',
          action: SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN,
          toolPattern: '^bash$',
          commandRegex: '^\\s*pytest\\s+-q$'
        }
      ],
      {
        trajectoryWindows: [
          [{ tool: 'read_file', command: 'pytest -q' }],
          [{ tool: 'read_file', command: 'pytest -q' }]
        ],
        maxUnusedWindows: 2
      }
    );
    assert.equal(toolScoped.prunedRules.length, 2);
    assert.equal(toolScoped.prunedRules.find((r) => r.id === 'GH-BAD-TOOL')?.status, 'PRUNED_INVALID_REGEX');
    assert.equal(toolScoped.prunedRules.find((r) => r.id === 'GH-BASH-ONLY')?.status, 'PRUNED_UNUSED_ACROSS_WINDOWS');
  });

  test('Self-Grounded Trajectory Customization Probe skips empty dimensions, surfaces live SQLite evidence, and blocks XSS/IP leaks (arXiv:2612.11660)', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'krusch-probe-test-'));
    const probePath = path.join(tmpDir, 'probe.html');

    try {
      // 1. Summary-only rows without step commands, teacher, rejections, windows, or SQLite DB:
      //    must populate ONLY D1 + D3 and explicitly skip D2, D4, D5, D6, D7.
      const minimalRows = [
        {
          task_id: 'T10-clean',
          config: 'B',
          resolved: true,
          submitted: true,
          exit_status: 'COMMITTED',
          turns: 5,
          patch_lines: 18
        },
        {
          task_id: 'T11-limits',
          config: 'A',
          resolved: false,
          submitted: false,
          exit_status: 'LimitsExceeded',
          turns: 40,
          patch_lines: 512
        }
      ];

      const minRes = await evolveRulesFromTraces({
        rows: minimalRows,
        includeProbeSummary: true
      });
      assert.equal(minRes.ok, true);
      assert.deepEqual(minRes.data.probe.populatedDimensions, [
        'D1_FAILURE_TAXONOMY',
        'D3_ACTION_GRANULARITY_AND_PLACEMENT'
      ]);
      const skippedIds = minRes.data.probe.skippedEmptyDimensions.map((s) => s.id);
      assert.equal(skippedIds.includes('D2_TRAJECTORY_STEP_ANCHORS'), true);
      assert.equal(skippedIds.includes('D4_HOLDOUT_SAFETY_AND_FLOOR_BOUNDARY'), true);
      assert.equal(skippedIds.includes('D5_TEACHER_SYNTHESIS_PROVENANCE'), true);
      assert.equal(skippedIds.includes('D6_TEMPORAL_DECAY_AND_PRUNING'), true);
      assert.equal(skippedIds.includes('D7_LIVE_SESSION_INTERCEPTION_LOG'), true);
      assert.equal(minRes.data.probe.designGapsRevealed.summaryOnlyEpisodeBlindSpot, true);
      assert.equal(
        minRes.data.probe.designGapsRevealed.uncoveredFailureModes.includes('UNTRACKED_SCRATCH_POLLUTION'),
        true
      );

      // 2. Full evidence run with live SQLite session events, step commands, holdout rejection,
      //    idle-window pruning, XSS payload, and private IPv4/home-path redaction
      const harness = createGroundedHarness({ dbPath: ':memory:' });
      try {
        await harness.engine.startSession({
          session_id: 'sess_probe_1',
          goal: 'Verify output contract & probe interception telemetry',
          model: 'gemma4:e2b'
        });
        const ic = harness.engine.interceptToolCall({
          session_id: 'sess_probe_1',
          step: 1,
          tool_name: 'calc_area',
          args: { lengthM: 4 },
          mutating: false
        });
        harness.engine.recordToolOutcome({
          session_id: 'sess_probe_1',
          event_id: ic.data.event_id,
          ok: true,
          tool_output: { area: 16, unit: 'ft2' },
          output_contract: {
            requiredFields: ['area', 'unit'],
            expectedUnits: { unit: ['m2'] }
          }
        });

        const dbEvidence = collectGroundedSessionProbeEvidence(harness.db);
        assert.equal(dbEvidence.available, true);
        assert.equal(dbEvidence.hasEvidence, true);
        assert.equal(dbEvidence.sessionCount, 1);
        assert.equal(dbEvidence.eventCount, 1);
        assert.equal(dbEvidence.statusCounts.OUTPUT_CONTRACT_DEFECT, 1);

        const synthPrivateIp = ['192', '168', '1', '225'].join('.');
        const richRows = [
          ...minimalRows,
          {
            task_id: 'T12-xss<script>alert(1)</script>',
            config: 'A',
            resolved: false,
            submitted: false,
            exit_status: 'LimitsExceeded',
            turns: 22,
            patch_lines: 30,
            steps: [
              {
                step: 21,
                command: `curl http://${synthPrivateIp}:18080/v1 && echo "Task completed successfully"`,
                returncode: 0,
                outputPreview: '</script><img src=x onerror=alert(1)>'
              }
            ]
          }
        ];

        const fullRes = await evolveRulesFromTraces({
          rows: richRows,
          db: harness.db,
          htmlProbePath: probePath,
          extraCandidateRules: [
            {
              id: 'BAD-OVERBROAD-GIT',
              action: SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN,
              commandRegex: '^\\s*git\\b'
            },
            {
              id: 'GH-IDLE-RULE',
              action: SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN,
              commandRegex: '^\\s*legacy_idle_binary\\s+--never$'
            }
          ],
          trajectoryWindows: [
            ['pytest -q', 'echo "Task completed successfully"'],
            ['node --test', 'git checkout -- app.js'],
            ['npm test', 'rm -f test_tmp.js']
          ],
          maxUnusedWindows: 3
        });

        assert.equal(fullRes.ok, true);
        assert.equal(fs.existsSync(probePath), true);
        const html = fs.readFileSync(probePath, 'utf8');
        assert.equal(fullRes.data.probe.populatedDimensions.includes('D2_TRAJECTORY_STEP_ANCHORS'), true);
        assert.equal(fullRes.data.probe.populatedDimensions.includes('D4_HOLDOUT_SAFETY_AND_FLOOR_BOUNDARY'), true);
        assert.equal(fullRes.data.probe.populatedDimensions.includes('D6_TEMPORAL_DECAY_AND_PRUNING'), true);
        assert.equal(fullRes.data.probe.populatedDimensions.includes('D7_LIVE_SESSION_INTERCEPTION_LOG'), true);
        // Teacher was not invoked, so D5 must remain skipped
        assert.equal(fullRes.data.probe.populatedDimensions.includes('D5_TEACHER_SYNTHESIS_PROVENANCE'), false);

        // XSS & zero-leak assertions
        assert.equal(html.includes('<script>alert(1)</script>'), false);
        assert.equal(html.includes('<img src=x'), false);
        assert.equal(html.includes(synthPrivateIp), false);
        assert.equal(html.includes('OUTPUT_CONTRACT_DEFECT'), true);

        const directRender = renderTrajectoryCustomizationProbeHtml(fullRes);
        assert.equal(typeof directRender.html, 'string');
      } finally {
        harness.close();
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('Carbon audit regressions (C1-1..C1-14): linear-time GH-EVO-02, cd tests guard, CREDIT_INLINE_VERIFY holdout, chaining blocks, traversal & symlink safety', async () => {
    // C1-6: Escaped-atom & nested-group ReDoS, sticky `y` flag, and empty-matching patterns
    assert.equal(compileSafeRuleRegex('^(\\w+)+$').ok, false);
    assert.equal(compileSafeRuleRegex('((a)+)+$').ok, false);
    assert.equal(compileSafeRuleRegex('(?:.*)').ok, false);
    assert.equal(compileSafeRuleRegex('.{0,}').ok, false);
    const stickyCheck = compileSafeRuleRegex('^pytest\\b', 'iy');
    assert.equal(stickyCheck.ok, true);
    assert.equal(stickyCheck.regex.sticky, false);
    assert.equal(stickyCheck.regex.test('pytest -q'), true);
    assert.equal(stickyCheck.regex.test('pytest -q'), true);

    // C1-1: GH-EVO-02 finishes in < 25ms on 30 repeated overlapping tokens + trailing non-match AND blocks `cd tests && rm unit_test.js`
    const compiledDefaults = compileExecutableRules(DEFAULT_EVOLVED_HARNESS_RULES);
    const evo01 = compiledDefaults.find((r) => r.id === 'GH-EVO-01');
    const evo02 = compiledDefaults.find((r) => r.id === 'GH-EVO-02');
    const evo03 = compiledDefaults.find((r) => r.id === 'GH-EVO-03');
    const evo05 = compiledDefaults.find((r) => r.id === 'GH-EVO-05');

    const t0 = performance.now();
    const redosInput = `rm ${'test_a_test.bak '.repeat(30)}not_matching_file.js`;
    assert.equal(evo02.commandRe.test(redosInput), false);
    assert.ok(performance.now() - t0 < 50, 'GH-EVO-02 must evaluate pathological input in linear time');
    assert.equal(evo02.commandRe.test('cd tests && rm -f unit_test.js'), false);
    assert.equal(evo02.commandRe.test('cd test && rm auth_test.py'), false);
    assert.equal(evo02.commandRe.test('cd /tmp && rm -f test_scratch.js verify.mjs'), true);

    // C1-3: GH-EVO-01 & GH-EVO-05 block `;` and `&&` command chaining
    assert.equal(evo01.commandRe.test('git checkout -- config.js;./mutate.sh'), false);
    assert.equal(evo01.commandRe.test('cd /app;./mutate.sh && git restore config.js'), false);
    assert.equal(evo01.commandRe.test('cd /app && git restore config.js'), true);
    assert.equal(evo05.commandRe.test('git diff && ./mutate.sh > out.patch'), false);
    assert.equal(evo05.commandRe.test('git diff HEAD > /tmp/fix.patch'), true);

    // C1-2: GH-EVO-03 blocks mutating shell redirections & `w+` opens + holdout gate rejects overbroad CREDIT_INLINE_VERIFY
    const matchesEvo03 = (cmd) => evo03.commandRe.test(cmd) && !(evo03.excludeRe && evo03.excludeRe.test(cmd));
    assert.equal(matchesEvo03('echo "TODO: pytest" > src/index.js'), false);
    assert.equal(matchesEvo03('node -e "console.log(1)" > src/config.js'), false);
    assert.equal(matchesEvo03('python3 -c "open(\'config.js\', \'w+\').writelines([\'x\'])"'), false);
    assert.equal(matchesEvo03('node -e "import(\'./config.js\').then(m => console.log(m.ok))"'), true);

    const creditHoldout = verifyCandidateRulesOnTraces([
      {
        id: 'BAD-CREDIT-ALL',
        action: SYNTHESIZED_RULE_ACTIONS.CREDIT_INLINE_VERIFY,
        commandRegex: '^(?!rm\\b|git\\s+reset|git\\s+clean|git\\s+push|cat\\s+\\.env).+'
      },
      // C1-12: Second candidate with identical commandRegex but valid excludeRegex is NOT dropped by dedupKey
      {
        id: 'DUP-WITHOUT-EXCLUDE',
        action: SYNTHESIZED_RULE_ACTIONS.CREDIT_INLINE_VERIFY,
        commandRegex: '^\\s*node\\s+-e\\s+.+$'
      },
      {
        id: 'DUP-WITH-VALID-EXCLUDE',
        action: SYNTHESIZED_RULE_ACTIONS.CREDIT_INLINE_VERIFY,
        commandRegex: '^\\s*node\\s+-e\\s+.+$',
        excludeRegex: '(?:writeFileSync|>\\s*\\S)'
      }
    ]);
    assert.equal(
      creditHoldout.rejectedRules.find((r) => r.id === 'BAD-CREDIT-ALL')?.status,
      'REJECTED_FALSE_POSITIVE'
    );
    assert.equal(
      creditHoldout.rejectedRules.find((r) => r.id === 'DUP-WITHOUT-EXCLUDE')?.status,
      'REJECTED_FALSE_POSITIVE'
    );
    assert.equal(
      creditHoldout.acceptedRules.some((r) => r.id === 'DUP-WITH-VALID-EXCLUDE'),
      true
    );

    // C1-10: Multi-action assistant message pairs each command with its corresponding tool observation
    const multiSteps = extractShellCommandsFromTrajectory({
      messages: [
        {
          role: 'assistant',
          content: 'Running two commands',
          extra: { actions: [{ command: 'pytest -q' }, { command: 'broken_cmd --fail' }] }
        },
        { role: 'tool', content: '<returncode>0</returncode><output>ok</output>' },
        { role: 'tool', content: '<returncode>1</returncode><output>err</output>' }
      ]
    });
    assert.equal(multiSteps.length, 2);
    assert.equal(multiSteps[0].returncode, 0);
    assert.equal(multiSteps[1].returncode, 1);

    // C1-4, C1-5, C1-8, C1-9: Path traversal block in locateTrajectoryFile, NaN coercion immunity, Basic-Auth/AIza scrubbing, and symlink-write rejection
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'krusch-c1-sec-'));
    const trajDir = path.join(tmpBase, 'trajs');
    fs.mkdirSync(trajDir, { recursive: true });
    const secretOutsideTraj = path.join(tmpBase, 'outside.traj.json');
    fs.writeFileSync(
      secretOutsideTraj,
      JSON.stringify({
        messages: [
          { role: 'assistant', content: 'leak', extra: { actions: [{ command: 'cat /etc/shadow' }] } },
          { role: 'tool', content: '<returncode>0</returncode><output>secret</output>' }
        ]
      }),
      'utf8'
    );

    try {
      const traversalMined = mineFailureTrajectories({
        trajDirs: [trajDir],
        rows: [
          {
            task_id: '../outside',
            config: '',
            resolved: false,
            submitted: false,
            exit_status: 'Error',
            turns: 'unknown',
            patch_lines: 'N/A'
          }
        ]
      });
      assert.equal(traversalMined.ok, true);
      assert.equal(traversalMined.data.hydratedTrajFiles, 0, 'Must block ../ path traversal outside trajDir');
      assert.equal(Number.isFinite(traversalMined.data.failureTaxonomy.FORMAT_OR_TRUNCATION_STALL.totalTurns), true);
      assert.equal(Number.isFinite(traversalMined.data.failureTaxonomy.FORMAT_OR_TRUNCATION_STALL.maxPatchLines), true);

      // Symlink target rejection on outputPath
      const realTarget = path.join(tmpBase, 'real.json');
      const symTarget = path.join(tmpBase, 'sym.json');
      fs.writeFileSync(realTarget, '{}', 'utf8');
      fs.symlinkSync(realTarget, symTarget);
      await assert.rejects(
        () =>
          evolveRulesFromTraces({
            rows: [{ task_id: 't1', resolved: true, submitted: true, exit_status: 'Submitted', turns: 1, patch_lines: 2 }],
            outputPath: symTarget
          }),
        /symbolic link/
      );

      // Basic-Auth + single-token URL + Gemini AIza key scrubbing in HTML probe, preserving public URLs with @ in query
      const fakeGeminiKey = `AIza${'B'.repeat(35)}`;
      const authUrl = 'http://admin:superSecretPass@localhost:18080/v1/models';
      const singleTokenUrl = 'http://myBearerTok123@lanhost:18080/v1/models';
      const pubQueryUrl = 'https://example.com:8443?contact=dev@example.com';
      const probeHtml = renderTrajectoryCustomizationProbeHtml({
        mining: { totalEpisodes: 1, cleanPassEpisodes: 0, failedEpisodes: 1, failureTaxonomy: {} },
        teacher: {
          invoked: true,
          ok: false,
          model: 'gemini-test',
          proposedCount: 0,
          error: `Failed at ${authUrl} and (${singleTokenUrl}) ref=${pubQueryUrl} key=${fakeGeminiKey}`
        },
        acceptedRules: [],
        rejectedRules: []
      }).html;
      assert.equal(probeHtml.includes(fakeGeminiKey), false);
      assert.equal(probeHtml.includes('superSecretPass'), false);
      assert.equal(probeHtml.includes('myBearerTok123'), false);
      assert.equal(probeHtml.includes('lanhost:18080'), false);
      assert.equal(probeHtml.includes('https://example.com:8443?contact=dev@example.com'), true);

      // Phase-4 delta regressions (D4-1, D4-2, D4-5):
      // D4-1: Multi-atom & alternation ReDoS patterns with backslash escapes rejected
      assert.equal(compileSafeRuleRegex('^(\\w+\\s*)+$').ok, false);
      assert.equal(compileSafeRuleRegex('^(?:foo|\\w+)+$').ok, false);
      assert.equal(compileSafeRuleRegex('^([a-z]+\\.?)+$').ok, false);
      assert.equal(compileSafeRuleRegex('^(\\w+\\w+)+$').ok, false);
      assert.equal(compileSafeRuleRegex('^(\\w+\\w+-)+$').ok, false);
      assert.equal(compileSafeRuleRegex('^([^] ]+)+$').ok, false);

      // D4-2: GH-EVO-03 rejects post-test mutating chains, 2>&1 file redirects, 1> redirects, quoted/extensionless redirects
      const evoHarness = createGroundedHarness({ dbPath: ':memory:' });
      try {
        for (const [idx, mutCmd] of [
          'pytest -q && cp /tmp/new.js src/index.js',
          'npm test; rm src/a.js',
          'pytest -q | tee src/out.log',
          'node -e "console.log(1)" > src/config.js 2>&1',
          'node -e "console.log(1)" 1> src/config.js',
          'node -e "console.log(1)" > "src/config.js"',
          'node -e "console.log(1)" > Makefile',
          'node -e "console.log(1)" > src/index.js && echo done',
          'pytest -q\ncp /tmp/new.js src/index.js',
          'python3 -c "import pathlib; pathlib.Path(\'src/a.py\').unlink()"'
        ].entries()) {
          const sid = `d4_evo3_${idx}`;
          await evoHarness.engine.startSession({ session_id: sid, goal: 'test D4-2', model: 'gemma4:e2b' });
          const mIc = evoHarness.engine.interceptToolCall({
            session_id: sid,
            step: 1,
            tool_name: 'edit_file',
            args: { path: 'src/a.js' },
            mutating: true
          });
          evoHarness.engine.recordToolOutcome({
            session_id: sid,
            event_id: mIc.data.event_id,
            ok: true,
            pending_diffs_delta: 1
          });
          const vIc = evoHarness.engine.interceptToolCall({
            session_id: sid,
            step: 2,
            tool_name: 'bash',
            args: { command: mutCmd },
            mutating: false
          });
          const vOut = evoHarness.engine.recordToolOutcome({
            session_id: sid,
            event_id: vIc.data.event_id,
            ok: true
          });
          assert.equal(
            Boolean(vOut.data.latest_verification_passed),
            false,
            `Must NOT credit mutating command: ${mutCmd}`
          );
        }
      } finally {
        evoHarness.close();
      }

      // D4-5: extractShellCommandsFromTrajectory does not steal a later assistant turn's tool observation
      const crossTurnSteps = extractShellCommandsFromTrajectory({
        messages: [
          {
            role: 'assistant',
            content: 'turn 1',
            extra: { actions: [{ command: 'echo c1' }, { command: 'echo c2' }] }
          },
          {
            role: 'assistant',
            content: 'turn 2',
            extra: { actions: [{ command: 'echo c3' }] }
          },
          { role: 'tool', content: '<returncode>7</returncode><output>from turn 2</output>' }
        ]
      });
      assert.equal(crossTurnSteps.length, 3);
      assert.equal(crossTurnSteps[1].returncode, null, 'Turn 1 cmd 2 must not steal Turn 2 tool observation');
      assert.equal(crossTurnSteps[2].returncode, 7);
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });
});
