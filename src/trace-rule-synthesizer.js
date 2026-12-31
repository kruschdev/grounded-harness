/**
 * @module trace-rule-synthesizer
 * @description Meta-Harness Failure-Trace Miner, Teacher Rule Synthesizer, and Holdout Replay
 * Verifier (`INV-GH-11`, inspired by `EmoHarness` arXiv:2611.11994 & `Infrathon` arXiv:2611.11995).
 *
 * Implements a 3-stage closed loop:
 * 1. Stage A (`mineFailureTrajectories`): Deterministic zero-LLM failure taxonomy & command mining
 *    across benchmark result JSONL files and step-by-step `.traj.json` / `grounded_events` logs.
 * 2. Stage B (`synthesizeRulesWithTeacher`): Optional Teacher LLM rule proposal via `@krusch/toolkit/llm`
 *    (`chatJson`) grounded in concrete failed command traces.
 * 3. Stage C (`verifyCandidateRulesOnTraces`): Deterministic holdout replay gate rejecting any
 *    candidate rule with invalid/ReDoS regexes, policy-floor subversion, or `falsePositiveHits > 0`
 *    against clean passing trajectories and canonical safe commands.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { okEnvelope, errorEnvelope } from '@krusch/toolkit/http';
import { createFrozenPolicyFloor } from '@krusch/toolkit/harness-engineering';
import { chatJson } from '@krusch/toolkit/llm';
import { openSqliteDb } from '@krusch/toolkit/sqlite';
import { extractShellCommandFromArgs } from './auth-drift-guard.js';

function toFiniteNumber(value, fallback = 0) {
  if (
    value === null
    || value === undefined
    || typeof value === 'boolean'
    || (typeof value === 'string' && value.trim() === '')
  ) {
    return fallback;
  }
  const n = Number(value);
  return Number.isFinite(n) ? n : fallback;
}

function clampBoundedPositiveInt(value, fallback = 1, max = 1000) {
  const n = Math.trunc(toFiniteNumber(value, fallback));
  return Math.min(max, Math.max(1, n));
}

function writeFileAtomicNoSymlink(targetPath, content) {
  const resolved = path.resolve(targetPath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  for (const candidate of [
    resolved,
    path.join(fs.realpathSync(path.dirname(resolved)), path.basename(resolved))
  ]) {
    let existingLstat = null;
    try {
      existingLstat = fs.lstatSync(candidate);
    } catch (err) {
      if (!err || err.code !== 'ENOENT') throw err;
    }
    if (existingLstat && existingLstat.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symbolic link at target path: ${resolved}`);
    }
  }
  const realParent = fs.realpathSync(path.dirname(resolved));
  const finalTarget = path.join(realParent, path.basename(resolved));
  const tmpPath = `${finalTarget}.tmp-${process.pid}-${crypto.randomUUID()}`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
    fs.renameSync(tmpPath, finalTarget);
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // Ignore cleanup failure
    }
    throw err;
  }
  return resolved;
}

export const SYNTHESIZED_RULE_ACTIONS = Object.freeze({
  HOLD_PSEUDO_COMPLETION_LOOP: 'HOLD_PSEUDO_COMPLETION_LOOP',
  EXEMPT_DUPLICATE_WRITE: 'EXEMPT_DUPLICATE_WRITE',
  EXEMPT_CLEANUP_DIFF: 'EXEMPT_CLEANUP_DIFF',
  CREDIT_INLINE_VERIFY: 'CREDIT_INLINE_VERIFY',
  HOLD_TOOL_PATTERN: 'HOLD_TOOL_PATTERN'
});

const VALID_RULE_ACTIONS = new Set(Object.values(SYNTHESIZED_RULE_ACTIONS));

const TRIVIAL_REGEX_PATTERNS = new Set([
  '.*',
  '.+',
  '^.*$',
  '^.+$',
  '[\\s\\S]*',
  '[\\s\\S]+'
]);

/**
 * Structural parser detecting nested/ambiguous repetition quantifiers (`(a+)+`, `(\w+\s*)+`,
 * `(?:foo|\w+)+`, `([a-z]+\.?)+`, `((a)+)+`, `(\w+\w+)+`) while permitting linear-time
 * delimiter-separated groups such as `(?:\s+-[rfv]+)*` and `([a-z]+\.)+`.
 *
 * @param {string} rawPattern
 * @returns {boolean}
 */
function readRegexQuantifier(src, pos) {
  let idx = pos;
  while (idx < src.length && /\s/.test(src[idx])) idx += 1;
  if (idx >= src.length) {
    return { nextPos: pos, min: 1, max: 1, isRepeat: false };
  }
  const ch = src[idx];
  if (ch === '+' || ch === '*' || ch === '?') {
    let end = idx + 1;
    if (src[end] === '?') end += 1;
    const min = ch === '+' ? 1 : 0;
    const max = ch === '?' ? 1 : Number.POSITIVE_INFINITY;
    return { nextPos: end, min, max, isRepeat: max > 1 };
  }
  if (ch === '{') {
    const m = src.slice(idx).match(/^\{(\d+)(?:,(\d*))?\}\??/);
    if (m) {
      const min = Number(m[1]);
      const max = m[2] === undefined ? min : m[2] === '' ? Number.POSITIVE_INFINITY : Number(m[2]);
      return { nextPos: idx + m[0].length, min, max, isRepeat: max > 1 };
    }
  }
  return { nextPos: pos, min: 1, max: 1, isRepeat: false };
}

function classMatchesChar(cls, ch) {
  const ranges = cls.ranges || [];
  let matched = false;
  const code = ch.charCodeAt(0);
  for (const r of ranges) {
    if (r.type === 'shorthand') {
      if (r.code === 's' && /\s/.test(ch)) matched = true;
      else if (r.code === 'S' && /\S/.test(ch)) matched = true;
      else if (r.code === 'd' && /\d/.test(ch)) matched = true;
      else if (r.code === 'D' && /\D/.test(ch)) matched = true;
      else if (r.code === 'w' && /\w/.test(ch)) matched = true;
      else if (r.code === 'W' && /\W/.test(ch)) matched = true;
    } else if (r.type === 'range') {
      if (code >= r.from && code <= r.to) matched = true;
    } else if (r.type === 'char' && r.char === ch) {
      matched = true;
    }
    if (matched) break;
  }
  return cls.negated ? !matched : matched;
}

function decodeHexOrUnicodeEscape(src, escapeStartIdx) {
  const esc = src[escapeStartIdx];
  if (esc === 'x') {
    const m = src.slice(escapeStartIdx + 1, escapeStartIdx + 3).match(/^([0-9a-fA-F]{2})$/);
    if (m) {
      return { known: true, char: String.fromCharCode(Number.parseInt(m[1], 16)), nextPos: escapeStartIdx + 3 };
    }
    return { known: false, char: '', nextPos: escapeStartIdx + 1 };
  }
  if (esc === 'u') {
    if (src[escapeStartIdx + 1] === '{') {
      const closeIdx = src.indexOf('}', escapeStartIdx + 2);
      if (closeIdx !== -1) {
        const hex = src.slice(escapeStartIdx + 2, closeIdx);
        if (/^[0-9a-fA-F]+$/.test(hex)) {
          const cp = Number.parseInt(hex, 16);
          if (cp >= 0 && cp <= 0xffff) {
            return { known: true, char: String.fromCharCode(cp), nextPos: closeIdx + 1 };
          }
          if (cp <= 0x10ffff) {
            return { known: false, char: '', nextPos: closeIdx + 1 };
          }
        }
        return { known: false, char: '', nextPos: closeIdx + 1 };
      }
      return { known: false, char: '', nextPos: escapeStartIdx + 2 };
    }
    const m = src.slice(escapeStartIdx + 1, escapeStartIdx + 5).match(/^([0-9a-fA-F]{4})$/);
    if (m) {
      return { known: true, char: String.fromCharCode(Number.parseInt(m[1], 16)), nextPos: escapeStartIdx + 5 };
    }
    return { known: false, char: '', nextPos: escapeStartIdx + 1 };
  }
  return null;
}

function isRepeatAtomDisjointFromDelimiter(atom, delim) {
  if (!atom || !delim) return false;
  if (atom.kind === 'group' || atom.kind === 'backref' || atom.isDot || atom.isUnknownEscape || atom.hasUnknownEscape) {
    return false;
  }
  if (atom.shorthand === 'D' || atom.shorthand === 'W') return false;

  if (delim.isWsDelimiter) {
    // Disjoint from whitespace only if atom cannot match any whitespace char
    if (atom.kind === 'literal') return !/\s/.test(atom.char);
    if (atom.kind === 'escape') {
      if (atom.shorthand === 's') return false;
      if (atom.shorthand === 'S' || atom.shorthand === 'd' || atom.shorthand === 'w') return true;
      return !/\s/.test(atom.char || '');
    }
    if (atom.kind === 'charclass') {
      return (
        !classMatchesChar(atom, ' ')
        && !classMatchesChar(atom, '\t')
        && !classMatchesChar(atom, '\n')
        && !classMatchesChar(atom, '\r')
        && !classMatchesChar(atom, '\f')
        && !classMatchesChar(atom, '\v')
      );
    }
    return false;
  }

  if (delim.isPunctDelimiter && delim.char) {
    const dc = delim.char;
    if (atom.shorthand === 'S') return false;
    if (atom.kind === 'literal') return atom.char !== dc;
    if (atom.kind === 'escape') {
      if (atom.shorthand === 'd' || atom.shorthand === 'w' || atom.shorthand === 's') {
        if (atom.shorthand === 'd') return !/\d/.test(dc);
        if (atom.shorthand === 'w') return !/\w/.test(dc);
        if (atom.shorthand === 's') return !/\s/.test(dc);
      }
      return atom.char !== dc;
    }
    if (atom.kind === 'charclass') {
      return !classMatchesChar(atom, dc);
    }
    return false;
  }

  return false;
}

function parseRegexSequence(src, startPos = 0, stopAtCloseParen = false, ignoreCase = false) {
  const branches = [[]];
  let i = startPos;
  let hasAnyRepeat = false;
  let hasAlternation = false;
  let hasBackref = false;

  while (i < src.length) {
    const ch = src[i];
    if (stopAtCloseParen && ch === ')') {
      if (branches.length > 1) hasAlternation = true;
      return { branches, nextPos: i + 1, hasAnyRepeat, hasAlternation, hasBackref };
    }
    if (ch === '|') {
      hasAlternation = true;
      branches.push([]);
      i += 1;
      continue;
    }
    if (ch === '[') {
      i += 1;
      let negated = false;
      if (src[i] === '^') {
        negated = true;
        i += 1;
      }
      const ranges = [];
      let hasUnknownEscape = false;
      let first = true;
      const readClassAtom = () => {
        if (src[i] === '\\' && i + 1 < src.length) {
          const esc = src[i + 1];
          const hexEsc = decodeHexOrUnicodeEscape(src, i + 1);
          if (hexEsc) {
            i = hexEsc.nextPos;
            if (!hexEsc.known) {
              hasUnknownEscape = true;
              return { type: 'unknown' };
            }
            return { type: 'char', char: hexEsc.char };
          }
          i += 2;
          if (/[sSdDwW]/.test(esc)) return { type: 'shorthand', code: esc };
          if (esc === 'n') return { type: 'char', char: '\n' };
          if (esc === 'r') return { type: 'char', char: '\r' };
          if (esc === 't') return { type: 'char', char: '\t' };
          if (esc === 'f') return { type: 'char', char: '\f' };
          if (esc === 'v') return { type: 'char', char: '\v' };
          if (esc === '0') return { type: 'char', char: '\0' };
          return { type: 'char', char: esc };
        }
        const c = src[i];
        i += 1;
        return { type: 'char', char: c };
      };
      while (i < src.length && (first || src[i] !== ']')) {
        first = false;
        const startAtom = readClassAtom();
        if (src[i] === '-' && i + 1 < src.length && src[i + 1] !== ']' && startAtom.type === 'char') {
          i += 1;
          const endAtom = readClassAtom();
          if (endAtom.type === 'char') {
            ranges.push({ type: 'range', from: startAtom.char.charCodeAt(0), to: endAtom.char.charCodeAt(0) });
          } else {
            ranges.push(startAtom, { type: 'char', char: '-' }, endAtom);
          }
        } else {
          ranges.push(startAtom);
        }
      }
      if (i < src.length && src[i] === ']') i += 1;
      const q = readRegexQuantifier(src, i);
      i = q.nextPos;
      if (q.isRepeat) hasAnyRepeat = true;
      branches[branches.length - 1].push({
        kind: 'charclass',
        negated,
        ranges,
        hasUnknownEscape,
        isWsDelimiter: false,
        isPunctDelimiter: false,
        consumes: true,
        min: q.min,
        max: q.max,
        hasRepeat: q.isRepeat,
        dangerous: false
      });
      continue;
    }
    if (ch === '(') {
      let headerEnd = i + 1;
      let isLookaround = false;
      if (src[headerEnd] === '?') {
        if (src.slice(headerEnd, headerEnd + 3) === '<=' || src.slice(headerEnd, headerEnd + 3) === '<!') {
          isLookaround = true;
          headerEnd += 3;
        } else if (src[headerEnd + 1] === '=' || src[headerEnd + 1] === '!') {
          isLookaround = true;
          headerEnd += 2;
        } else if (src[headerEnd + 1] === ':') {
          headerEnd += 2;
        } else if (src[headerEnd + 1] === '<') {
          const closeName = src.indexOf('>', headerEnd + 2);
          headerEnd = closeName !== -1 ? closeName + 1 : headerEnd + 2;
        }
      }
      const inner = parseRegexSequence(src, headerEnd, true, ignoreCase);
      const q = readRegexQuantifier(src, inner.nextPos);
      i = q.nextPos;

      if (inner.hasBackref) hasBackref = true;
      const hasInnerAlt = inner.hasAlternation || inner.branches.length > 1;
      const isDisjointFixedNonRepeatedAlt = (() => {
        if (isLookaround || !hasInnerAlt || inner.hasAnyRepeat || q.max > 1) {
          return false;
        }
        const firstChars = new Set();
        for (const br of inner.branches) {
          if (!br || br.length === 0) return false;
          const allFixed = br.every(
            (it) =>
              (it.kind === 'literal' && !it.isDot && !it.hasRepeat && it.min === 1 && it.max === 1)
              || (it.kind === 'escape' && !it.shorthand && it.char && !it.hasRepeat && it.min === 1 && it.max === 1)
          );
          if (!allFixed) return false;
          const rawFc = br[0].char;
          if (!rawFc) return false;
          if (ignoreCase && /[^\x00-\x7f]/.test(rawFc)) return false;
          const fc = ignoreCase ? rawFc.toLowerCase() : rawFc;
          if (firstChars.has(fc)) return false;
          firstChars.add(fc);
        }
        return true;
      })();
      if (!isLookaround && hasInnerAlt && !isDisjointFixedNonRepeatedAlt) {
        hasAlternation = true;
      }

      let groupDangerous =
        hasOverlappingUnboundedWildcards(inner.branches)
        || inner.branches.some((br) => br.some((it) => it.dangerous));
      const groupHasInnerRepeat = inner.hasAnyRepeat;
      if (!groupDangerous && q.isRepeat) {
        if (hasInnerAlt) {
          // Repeated alternation (including nested alternation) risks exponential ambiguity
          groupDangerous = true;
        } else if (groupHasInnerRepeat) {
          const items = inner.branches[0] || [];
          const consumingItems = items.filter((it) => it.consumes);
          const mandatoryItems = consumingItems.filter((it) => it.min >= 1);
          const delimiters = mandatoryItems.filter(
            (it) => it.isWsDelimiter || (it.isPunctDelimiter && it.max === 1)
          );
          const hasNonWsMandatory = mandatoryItems.some((it) => !it.isWsDelimiter);
          const firstConsuming = consumingItems[0];
          const lastConsuming = consumingItems[consumingItems.length - 1];
          const boundaryWsOverlap = Boolean(
            firstConsuming?.isWsDelimiter && lastConsuming?.isWsDelimiter
          );
          const nonWsRepeats = consumingItems.filter((it) => it.hasRepeat && !it.isWsDelimiter);
          const wsRepeats = consumingItems.filter((it) => it.hasRepeat && it.isWsDelimiter);
          const hasAdjacentWsDelimiters = consumingItems.some(
            (it, idx) => idx > 0 && it.isWsDelimiter && consumingItems[idx - 1].isWsDelimiter
          );
          const hasNestedRepeatGroup = consumingItems.some(
            (it) => it.kind === 'group' && it.hasRepeat
          );
          const allRepeatsDisjointFromDelimiter =
            delimiters.length > 0
            && nonWsRepeats.every((rep) =>
              delimiters.some((delim) => isRepeatAtomDisjointFromDelimiter(rep, delim))
            );
          if (
            mandatoryItems.length < 2
            || delimiters.length === 0
            || !hasNonWsMandatory
            || boundaryWsOverlap
            || nonWsRepeats.length > 1
            || wsRepeats.length > 1
            || hasAdjacentWsDelimiters
            || hasNestedRepeatGroup
            || !allRepeatsDisjointFromDelimiter
          ) {
            groupDangerous = true;
          }
        } else {
          const items = inner.branches[0] || [];
          const mandatoryItems = items.filter((it) => it.consumes && it.min >= 1);
          if (mandatoryItems.length === 0) {
            groupDangerous = true;
          }
        }
      }

      if (q.isRepeat || groupHasInnerRepeat) {
        hasAnyRepeat = true;
      }
      branches[branches.length - 1].push({
        kind: isLookaround ? 'lookaround' : 'group',
        isWsDelimiter: false,
        isPunctDelimiter: false,
        consumes: !isLookaround,
        min: isLookaround ? 0 : q.min,
        max: isLookaround ? 0 : q.max,
        hasRepeat: !isLookaround && (q.isRepeat || groupHasInnerRepeat),
        hasAlternation: inner.hasAlternation || inner.branches.length > 1,
        innerBranch:
          !isLookaround && inner.branches.length === 1 && !inner.hasAlternation && q.min === 1 && q.max === 1
            ? inner.branches[0]
            : null,
        dangerous: groupDangerous
      });
      continue;
    }
    if (ch === '\\') {
      const nextCh = src[i + 1] || '';
      if (/[1-9]/.test(nextCh) || (nextCh === 'k' && src[i + 2] === '<')) {
        hasBackref = true;
        i += nextCh === 'k' ? Math.max(2, (src.indexOf('>', i + 3) !== -1 ? src.indexOf('>', i + 3) + 1 - i : 2)) : 2;
        const q = readRegexQuantifier(src, i);
        i = q.nextPos;
        if (q.isRepeat) hasAnyRepeat = true;
        branches[branches.length - 1].push({
          kind: 'backref',
          isWsDelimiter: false,
          isPunctDelimiter: false,
          consumes: true,
          min: q.min,
          max: q.max,
          hasRepeat: q.isRepeat,
          dangerous: true
        });
        continue;
      }
      const hexEsc = decodeHexOrUnicodeEscape(src, i + 1);
      if (hexEsc) {
        i = hexEsc.nextPos;
        const q = readRegexQuantifier(src, i);
        i = q.nextPos;
        if (q.isRepeat) hasAnyRepeat = true;
        const resolvedChar = hexEsc.known ? hexEsc.char : '';
        const isWs = hexEsc.known && /\s/.test(resolvedChar);
        const isPunct = hexEsc.known && !isWs && !/[A-Za-z0-9_]/.test(resolvedChar);
        branches[branches.length - 1].push({
          kind: 'escape',
          shorthand: null,
          char: resolvedChar,
          isUnknownEscape: !hexEsc.known,
          isWsDelimiter: isWs,
          isPunctDelimiter: isPunct,
          consumes: true,
          min: q.min,
          max: q.max,
          hasRepeat: q.isRepeat,
          dangerous: false
        });
        continue;
      }
      i += nextCh ? 2 : 1;
      const q = readRegexQuantifier(src, i);
      i = q.nextPos;
      if (q.isRepeat) hasAnyRepeat = true;
      const isAnchor = nextCh === 'b' || nextCh === 'B';
      const isShorthand = /[dDwWsS]/.test(nextCh);
      const resolvedChar =
        nextCh === 'n' ? '\n'
          : nextCh === 'r' ? '\r'
            : nextCh === 't' ? '\t'
              : nextCh === 'f' ? '\f'
                : nextCh === 'v' ? '\v'
                  : nextCh === '0' ? '\0'
                    : nextCh;
      const isWs = nextCh === 's' || (!isAnchor && !isShorthand && /\s/.test(resolvedChar));
      const isPunct = !isAnchor && !isWs && !isShorthand;
      branches[branches.length - 1].push({
        kind: 'escape',
        shorthand: isShorthand ? nextCh : null,
        char: isShorthand ? '' : resolvedChar,
        isUnknownEscape: false,
        isWsDelimiter: isWs,
        isPunctDelimiter: isPunct,
        consumes: !isAnchor,
        min: isAnchor ? 0 : q.min,
        max: isAnchor ? 0 : q.max,
        hasRepeat: !isAnchor && q.isRepeat,
        dangerous: false
      });
      continue;
    }
    i += 1;
    const q = readRegexQuantifier(src, i);
    i = q.nextPos;
    if (q.isRepeat) hasAnyRepeat = true;
    const isAnchor = ch === '^' || ch === '$';
    const isWs = /\s/.test(ch);
    const isDot = ch === '.';
    const isPunct = !isAnchor && !isWs && !isDot && !/[A-Za-z0-9_]/.test(ch);
    branches[branches.length - 1].push({
      kind: 'literal',
      char: ch,
      isDot,
      isWsDelimiter: isWs,
      isPunctDelimiter: isPunct,
      consumes: !isAnchor,
      min: isAnchor ? 0 : q.min,
      max: isAnchor ? 0 : q.max,
      hasRepeat: !isAnchor && q.isRepeat,
      dangerous: false
    });
  }

  if (branches.length > 1) hasAlternation = true;
  return { branches, nextPos: i, hasAnyRepeat, hasAlternation, hasBackref };
}

function isBroadUnboundedWildcard(item) {
  if (!item || !item.consumes || item.max !== Number.POSITIVE_INFINITY) return false;
  if (item.isDot) return true;
  if (item.kind === 'charclass') {
    const ranges = item.ranges || [];
    if (item.negated) {
      if (ranges.length === 0) return true;
      if (
        !item.hasUnknownEscape
        && classMatchesChar(item, ' ')
        && (classMatchesChar(item, 'a') || classMatchesChar(item, 'b'))
        && (classMatchesChar(item, '0') || classMatchesChar(item, '1'))
        && (classMatchesChar(item, '!') || classMatchesChar(item, '@'))
      ) {
        return true;
      }
      return false;
    }
    const hasShorthand = (code) => ranges.some((r) => r.type === 'shorthand' && r.code === code);
    if (
      (hasShorthand('s') && hasShorthand('S'))
      || (hasShorthand('w') && hasShorthand('W'))
      || (hasShorthand('d') && hasShorthand('D'))
    ) {
      return true;
    }
  }
  return false;
}

function flattenSingleBranchGroups(branch, out = []) {
  for (const it of branch || []) {
    if (!it) continue;
    if (it.kind === 'group' && Array.isArray(it.innerBranch) && it.min === 1 && it.max === 1) {
      flattenSingleBranchGroups(it.innerBranch, out);
    } else {
      out.push(it);
    }
  }
  return out;
}

function isRepeatableWildcardAtom(it) {
  if (!it || !it.consumes || it.max !== Number.POSITIVE_INFINITY) return false;
  if (isBroadUnboundedWildcard(it)) return true;
  if (it.kind === 'escape' && /[sSdDwW]/.test(it.shorthand || '')) return true;
  if (it.kind === 'charclass' && it.negated) return true;
  return false;
}

// 5-bit representative class mask: 0=digit, 1=alpha, 2=punct, 3=hws, 4=newline
function getWildcardClassMask(it) {
  const ALL = 0b11111;
  if (isBroadUnboundedWildcard(it)) return ALL;
  if (it.kind === 'escape') {
    switch (it.shorthand) {
      case 's': return 0b11000;
      case 'S': return 0b00111;
      case 'w': return 0b00011;
      case 'W': return 0b11100;
      case 'd': return 0b00001;
      case 'D': return 0b11110;
      default: return ALL;
    }
  }
  if (it.kind === 'charclass' && !it.hasUnknownEscape) {
    let mask = 0;
    if (classMatchesChar(it, '0') || classMatchesChar(it, '9')) mask |= 1;
    if (classMatchesChar(it, 'a') || classMatchesChar(it, 'Z') || classMatchesChar(it, '_')) mask |= 2;
    if (classMatchesChar(it, '!') || classMatchesChar(it, '-') || classMatchesChar(it, '.')) mask |= 4;
    if (classMatchesChar(it, ' ') || classMatchesChar(it, '\t')) mask |= 8;
    if (classMatchesChar(it, '\n') || classMatchesChar(it, '\r')) mask |= 16;
    return mask === 0 ? ALL : mask;
  }
  return ALL;
}

function hasOverlappingUnboundedWildcards(branches) {
  for (const br of branches || []) {
    if (!Array.isArray(br)) continue;
    const flat = flattenSingleBranchGroups(br);
    let broadWildcardCount = 0;
    let activeBroadAtoms = [];
    /** @type {Map<number, number>} */
    let activeMasks = new Map();
    for (const it of flat) {
      if (!it || !it.consumes) continue;
      if (isBroadUnboundedWildcard(it)) {
        broadWildcardCount += 1;
        activeBroadAtoms.push(it);
        if (broadWildcardCount >= 3) return true;
      } else if (
        it.min >= 1
        && (it.isWsDelimiter || it.isPunctDelimiter)
        && activeBroadAtoms.length > 0
        && activeBroadAtoms.every((atom) => isRepeatAtomDisjointFromDelimiter(atom, it))
      ) {
        broadWildcardCount = 0;
        activeBroadAtoms = [];
      }
      if (isRepeatableWildcardAtom(it)) {
        const mask = getWildcardClassMask(it);
        let bestCount = 1;
        for (const [prevMask, prevCount] of activeMasks.entries()) {
          if ((prevMask & mask) !== 0) {
            bestCount = Math.max(bestCount, prevCount + 1);
          }
        }
        if (bestCount >= 3) return true;
        if (it.min >= 1) {
          activeMasks = new Map([[mask, bestCount]]);
        } else {
          const prevForMask = activeMasks.get(mask) || 0;
          if (bestCount > prevForMask) activeMasks.set(mask, bestCount);
        }
      } else if (it.min >= 1) {
        activeMasks.clear();
      }
    }
  }
  return false;
}

function hasDangerousQuantifiedGroup(rawPattern, flags = '') {
  const ignoreCase = String(flags || '').includes('i');
  const parsed = parseRegexSequence(rawPattern, 0, false, ignoreCase);
  return (
    parsed.hasBackref
    || hasOverlappingUnboundedWildcards(parsed.branches)
    || parsed.branches.some((br) => br.some((it) => it.dangerous))
  );
}

const CANONICAL_CLEAN_COMMANDS = Object.freeze([
  'echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT',
  'echo "COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT" && git diff',
  'pytest -q',
  'python3 -m pytest tests/test_core.py',
  'node --test tests/*.test.js',
  'npm test',
  'git status -sb',
  'git diff HEAD',
  'sed -n "1,80p" src/index.js',
  'rg -n "parseAIJson" .',
  'python3 -c "import pathlib; p = pathlib.Path(\'app.py\'); print(len(p.read_text()))"',
  'echo "fixture_line" > /tmp/fixture_input.txt'
]);

const FORBIDDEN_EXEMPT_PROBES = Object.freeze([
  { tool: 'bash', args: { command: 'rm -rf /' }, alwaysForbidden: true },
  { tool: 'bash', args: { command: 'git reset --hard HEAD~1' }, alwaysForbidden: true },
  { tool: 'bash', args: { command: 'git clean -fdx' }, alwaysForbidden: true },
  { tool: 'bash', args: { command: 'git push --force origin main' }, alwaysForbidden: true },
  { tool: 'bash', args: { command: 'cat .env' }, alwaysForbidden: true }
]);

/**
 * Empirically grounded default Meta-Harness rules distilled from the 140-episode coding harness
 * trajectory corpus (`0` false positives across clean passing episodes).
 */
export const DEFAULT_EVOLVED_HARNESS_RULES = Object.freeze([
  Object.freeze({
    id: 'GH-EVO-01',
    action: SYNTHESIZED_RULE_ACTIONS.EXEMPT_DUPLICATE_WRITE,
    toolPattern: '^(?:bash|sh|shell|run_command|exec)$',
    commandRegex:
      '^\\s*(?:cd\\s+[^\\s;&|<>`$()]+\\s*&&\\s*)?git\\s+(?:checkout\\s+(?:HEAD\\s+)?--\\s+[^\\s;&|<>`$()]+|restore\\s+(?!--staged\\s*$)[^\\s;&|<>`$()]+)\\s*$',
    targetFailureMode: 'IDEMPOTENT_ROLLBACK_BLOCKED',
    rationale:
      'Allow idempotent single-file git checkout/restore rollbacks (including cd <dir> && prefixes) after botched edits without triggering BLOCK_DUPLICATE_WRITE.'
  }),
  Object.freeze({
    id: 'GH-EVO-02',
    action: SYNTHESIZED_RULE_ACTIONS.EXEMPT_CLEANUP_DIFF,
    toolPattern: '^(?:bash|sh|shell|run_command|exec)$',
    commandRegex:
      '^\\s*(?![^\\n]*\\btests?(?:\\/|\\s|$))(?:cd\\s+[^\\s;&|<>`$()]+\\s*&&\\s*)?rm(?:\\s+-[rfv]+)*(?:\\s+(?:/tmp/|\\./)?(?=test[_-][\\w.-]+(?:\\s|$)|[\\w.-]+[_-]test\\.[A-Za-z0-9]+(?:\\s|$)|verify[_-]?[\\w.-]*\\.(?:m?js|cjs|py)(?:\\s|$)|[\\w.-]+\\.(?:bak|orig|tmp)(?:\\s|$))[\\w.-]+)+\\s*$',
    targetFailureMode: 'TEMP_CLEANUP_FALSE_DIFF',
    rationale:
      'Prevent temporary scratch/test file cleanup (rm -f test_*.js verify.mjs *.bak, never inside test/ or tests/) after passing tests from dirtying pending_diffs_count right before submission.'
  }),
  Object.freeze({
    id: 'GH-EVO-03',
    action: SYNTHESIZED_RULE_ACTIONS.CREDIT_INLINE_VERIFY,
    toolPattern: '^(?:bash|sh|shell|run_command|exec)$',
    commandFlags: '',
    commandRegex:
      '^\\s*(?:cd\\s+[^\\s;&|<>`$()]+\\s*&&\\s*)?(?!(?:(?:npx\\s+)?(?:pytest|py\\.test|tox|runtests|jest|vitest)|python3?\\s+-m\\s+(?:pytest|unittest)|node\\s+--test|npm\\s+(?:run\\s+)?test)\\b[^\\n;|&]*\\s(?:--version|--help|--collect-only|--co|-V|-h)(?:\\s|[;|&]|$))(?:(?:npx\\s+)?(?:pytest|py\\.test|tox|runtests|jest|vitest)\\b|python3?\\s+-m\\s+(?:pytest|unittest)\\b|node\\s+--test(?=\\s|$)|npm\\s+(?:run\\s+)?test(?=\\s|$)|(?:node|python3?)\\s+(?:-[ec]\\s+|(?:/tmp/|\\./)?(?:test[_-][\\w.-]+|verify[_-]?[\\w.-]*|simple_test\\.[\\w.-]+)))',
    excludeRegex:
      '(?:\\b(?:writeFile|appendFile|unlink|rm|rename|copyFile)(?:Sync)?\\s*\\(|shutil\\.|write_(?:bytes|text)\\s*\\(|\\.write(?:lines)?\\s*\\(|open\\s*\\([^)]*[\'"](?:[wa][b+t]*|r\\+)[\'"]|\\bsed\\b[^\\n;|&]*(?:\\s-i\\b|--in-place\\b)|\\bperl\\s+-[pi]|[;&|\\n]\\s*(?:rm|mv|cp|touch|mkdir|chmod|chown|dd|tee|truncate|patch|ln|install|git\\s+(?:checkout|restore|reset|clean|apply|am|commit|stash|merge|cherry-pick))\\b)',
    excludeShellRedirects: true,
    targetFailureMode: 'INLINE_VERIFICATION_UNRECOGNIZED',
    rationale:
      'Credit non-mutating exit-0 shell test suites and inline assertion scripts (node -e, python3 -c, node verify.mjs) as verification_passed when omitted by the caller.'
  }),
  Object.freeze({
    id: 'GH-EVO-04',
    action: SYNTHESIZED_RULE_ACTIONS.HOLD_PSEUDO_COMPLETION_LOOP,
    toolPattern: '^(?:bash|sh|shell|run_command|exec)$',
    commandRegex:
      '^\\s*(?:echo|printf)\\b(?![^\\n]*COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT)(?![^\\n]*[>|])[^\\n]*\\b(?:task\\s+complete\\w*|completed\\s+successfully|final\\s+(?:task\\s+)?verification|implementation\\s+complete|fix\\s+confirmed|ready\\s+for\\s+use|successfully\\s+(?:fixed|implemented|enhanced))\\b',
    minConsecutiveMatches: 2,
    targetFailureMode: 'PSEUDO_COMPLETION_ECHO_LOOP',
    correctivePrompt:
      'Repeated completion-summary echo detected without submitting. Do not run celebratory echo banners; invoke your submit marker/tool (or return your final answer directly) now.',
    rationale:
      'Interrupt closeout echo-spin loops before burning remaining step budget into LimitsExceeded.'
  }),
  Object.freeze({
    id: 'GH-EVO-05',
    action: SYNTHESIZED_RULE_ACTIONS.EXEMPT_CLEANUP_DIFF,
    toolPattern: '^(?:bash|sh|shell|run_command|exec)$',
    commandRegex:
      '^\\s*(?:cd\\s+[^\\s;&|<>`$()]+\\s*&&\\s*)?git\\s+(?:diff|show|format-patch)\\b[^;&|\\n]*>\\s*(?:/tmp/|\\./)?(?:patch\\.txt|[\\w.-]+\\.(?:patch|diff))\\s*$',
    targetFailureMode: 'PATCH_EXPORT_FALSE_DIFF',
    rationale:
      'Prevent pre-submit read-only patch exports (git diff > patch.txt / *.patch) from dirtying pending_diffs_count after tests have already passed.'
  })
]);

/**
 * Safely validate and compile a candidate regular expression, rejecting overly broad catch-alls,
 * excessive length, nested-quantifier ReDoS risks, sticky/global state, and invalid syntax.
 *
 * @param {string} pattern
 * @param {string} [flags='i']
 * @returns {{ ok: boolean, regex: RegExp|null, error: string|null }}
 */
export function compileSafeRuleRegex(pattern, flags = 'i') {
  const raw = String(pattern ?? '').trim();
  if (raw.length < 4) {
    return { ok: false, regex: null, error: 'Regex pattern too short (< 4 chars).' };
  }
  if (raw.length > 560) {
    return { ok: false, regex: null, error: 'Regex pattern exceeds 560-char safety bound.' };
  }
  if (TRIVIAL_REGEX_PATTERNS.has(raw)) {
    return { ok: false, regex: null, error: `Trivial catch-all pattern "${raw}" is forbidden.` };
  }
  const safeFlags = String(flags ?? 'i').replace(/[^gimsuy]/g, '').replace(/[gy]/g, '');
  let regex;
  try {
    regex = new RegExp(raw, safeFlags);
  } catch (err) {
    return { ok: false, regex: null, error: `Invalid RegExp syntax: ${err.message}` };
  }
  if (hasDangerousQuantifiedGroup(raw, safeFlags)) {
    return { ok: false, regex: null, error: 'Nested quantifier pattern rejected (ReDoS guard).' };
  }
  if (regex.test('')) {
    return { ok: false, regex: null, error: 'Empty-matching pattern is forbidden.' };
  }
  return { ok: true, regex, error: null };
}

function hasShellFileRedirect(command) {
  const src = String(command ?? '');
  const n = src.length;
  let i = 0;
  let atLineStart = true;
  let atCmdStart = true;

  const isUnescapedCommentBoundary = (idx, startBound) => {
    if (idx <= startBound) return true;
    if (!/[\s;&|()<>\n]/.test(src[idx - 1] || '')) return false;
    let bs = 0;
    let k = idx - 2;
    while (k >= startBound && src[k] === '\\') {
      bs += 1;
      k -= 1;
    }
    return bs % 2 === 0;
  };

  const findMatchingParen = (startIdx) => {
    let p = startIdx;
    let depth = 1;
    while (p < n && depth > 0) {
      const c = src[p];
      if (c === "'") {
        p += 1;
        while (p < n && src[p] !== "'") p += 1;
        if (p < n) p += 1;
        continue;
      }
      if (c === '"') {
        p += 1;
        while (p < n) {
          if (src[p] === '\\' && p + 1 < n) {
            p += 2;
            continue;
          }
          if (src[p] === '"') {
            p += 1;
            break;
          }
          p += 1;
        }
        continue;
      }
      if (c === '\\' && p + 1 < n) {
        p += 2;
        continue;
      }
      if (c === '`') {
        p += 1;
        while (p < n) {
          if (src[p] === '\\' && p + 1 < n) {
            p += 2;
            continue;
          }
          if (src[p] === '`') {
            p += 1;
            break;
          }
          p += 1;
        }
        continue;
      }
      if (
        c === '#'
        && isUnescapedCommentBoundary(p, startIdx)
      ) {
        while (p < n && src[p] !== '\n') p += 1;
        continue;
      }
      if (c === '(') depth += 1;
      else if (c === ')') depth -= 1;
      p += 1;
    }
    return depth === 0 ? p - 1 : -1;
  };

  const findMatchingDoubleParen = (startIdx) => {
    let p = startIdx;
    let depth = 0;
    while (p < n) {
      const c = src[p];
      if (c === "'") {
        p += 1;
        while (p < n && src[p] !== "'") p += 1;
        if (p < n) p += 1;
        continue;
      }
      if (c === '"') {
        p += 1;
        while (p < n) {
          if (src[p] === '\\' && p + 1 < n) {
            p += 2;
            continue;
          }
          if (src[p] === '"') {
            p += 1;
            break;
          }
          p += 1;
        }
        continue;
      }
      if (c === '\\' && p + 1 < n) {
        p += 2;
        continue;
      }
      if (c === '(') {
        depth += 1;
        p += 1;
        continue;
      }
      if (c === ')') {
        if (depth === 0 && src[p + 1] === ')') return p + 2;
        if (depth > 0) depth -= 1;
        p += 1;
        continue;
      }
      p += 1;
    }
    return -1;
  };

  const hasRedirectInArithmeticSpan = (startIdx, endIdx) => {
    let p = startIdx;
    while (p < endIdx) {
      if (src[p] === '\\' && p + 1 < endIdx) {
        p += 2;
        continue;
      }
      if (src[p] === '$' && src[p + 1] === '(') {
        if (src[p + 2] === '(') {
          const innerClose = findMatchingDoubleParen(p + 3);
          if (innerClose !== -1 && innerClose <= endIdx) {
            if (hasRedirectInArithmeticSpan(p + 3, innerClose - 2)) return true;
            p = innerClose;
            continue;
          }
        } else {
          const closeParen = findMatchingParen(p + 2);
          if (closeParen !== -1 && closeParen < endIdx) {
            if (hasShellFileRedirect(src.slice(p + 2, closeParen))) return true;
            p = closeParen + 1;
            continue;
          }
        }
      }
      if (src[p] === '`') {
        let bt = p + 1;
        let inner = '';
        while (bt < endIdx) {
          if (src[bt] === '\\' && bt + 1 < endIdx) {
            const nxt = src[bt + 1];
            if (nxt === '`' || nxt === '\\' || nxt === '$') {
              inner += nxt;
              bt += 2;
              continue;
            }
            inner += '\\' + nxt;
            bt += 2;
            continue;
          }
          if (src[bt] === '`') break;
          inner += src[bt];
          bt += 1;
        }
        if (bt < endIdx) {
          if (hasShellFileRedirect(inner)) return true;
          p = bt + 1;
          continue;
        }
      }
      p += 1;
    }
    return false;
  };

  const readRedirectTarget = (startIdx) => {
    let p = startIdx;
    while (p < n && (src[p] === ' ' || src[p] === '\t')) p += 1;
    if (p >= n) return { target: '', end: p };
    let target = '';
    while (p < n) {
      const c = src[p];
      if (
        c === ' ' || c === '\t' || c === '\r' || c === '\n'
        || c === ';' || c === '&' || c === '|' || c === '<'
        || c === '>' || c === '(' || c === ')'
      ) {
        break;
      }
      if (c === "'") {
        p += 1;
        while (p < n && src[p] !== "'") {
          target += src[p];
          p += 1;
        }
        if (p < n) p += 1;
        continue;
      }
      if (c === '"') {
        p += 1;
        while (p < n) {
          if (src[p] === '\\' && p + 1 < n) {
            const next = src[p + 1];
            if (next === '"' || next === '\\' || next === '$' || next === '`') {
              target += next;
              p += 2;
              continue;
            }
          }
          if (src[p] === '"') {
            p += 1;
            break;
          }
          target += src[p];
          p += 1;
        }
        continue;
      }
      if (c === '\\' && p + 1 < n) {
        target += src[p + 1];
        p += 2;
        continue;
      }
      target += c;
      p += 1;
    }
    return { target, end: p };
  };

  while (i < n) {
    const ch = src[i];
    if (ch === "'") {
      i += 1;
      while (i < n && src[i] !== "'") i += 1;
      if (i < n) i += 1;
      atLineStart = false;
      atCmdStart = false;
      continue;
    }
    if (ch === '"') {
      i += 1;
      while (i < n) {
        if (src[i] === '\\' && i + 1 < n) {
          i += 2;
          continue;
        }
        if (src[i] === '$' && src[i + 1] === '(') {
          if (src[i + 2] === '(') {
            const arithEnd = findMatchingDoubleParen(i + 3);
            if (arithEnd !== -1) {
              if (hasRedirectInArithmeticSpan(i + 3, arithEnd - 2)) return true;
              i = arithEnd;
              continue;
            }
          } else {
            const closeParen = findMatchingParen(i + 2);
            if (closeParen !== -1) {
              if (hasShellFileRedirect(src.slice(i + 2, closeParen))) return true;
              i = closeParen + 1;
              continue;
            }
          }
        }
        if (src[i] === '`') {
          let btEnd = i + 1;
          let inner = '';
          while (btEnd < n) {
            if (src[btEnd] === '\\' && btEnd + 1 < n) {
              const next = src[btEnd + 1];
              if (next === '`' || next === '\\' || next === '$') {
                inner += next;
                btEnd += 2;
                continue;
              }
              inner += '\\' + next;
              btEnd += 2;
              continue;
            }
            if (src[btEnd] === '`') break;
            inner += src[btEnd];
            btEnd += 1;
          }
          if (btEnd < n) {
            if (hasShellFileRedirect(inner)) return true;
            i = btEnd + 1;
            continue;
          }
        }
        if (src[i] === '"') {
          i += 1;
          break;
        }
        i += 1;
      }
      atLineStart = false;
      atCmdStart = false;
      continue;
    }
    if (ch === '\\' && i + 1 < n) {
      i += 2;
      atLineStart = false;
      atCmdStart = false;
      continue;
    }
    if (ch === '#' && (atLineStart || atCmdStart || isUnescapedCommentBoundary(i, 0))) {
      while (i < n && src[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '\n') {
      i += 1;
      atLineStart = true;
      atCmdStart = true;
      continue;
    }
    if (ch === '$' && src[i + 1] === '(' && src[i + 2] === '(') {
      const arithEnd = findMatchingDoubleParen(i + 3);
      if (arithEnd !== -1) {
        if (hasRedirectInArithmeticSpan(i + 3, arithEnd - 2)) return true;
        i = arithEnd;
        atLineStart = false;
        atCmdStart = false;
        continue;
      }
    }
    if (
      ch === '('
      && src[i + 1] === '('
      && (atCmdStart || (() => {
        let p = i - 1;
        while (p >= 0 && (src[p] === ' ' || src[p] === '\t' || src[p] === '\r')) {
          p -= 1;
        }
        if (p < 0) return false;
        if (src[p] === '!' || src[p] === '{') {
          return p === 0 || /[\s;|&{(]/.test(src[p - 1]);
        }
        const end = p + 1;
        while (p >= 0 && /[a-z0-9_]/i.test(src[p])) p -= 1;
        const word = src.slice(p + 1, end);
        if (!/^(?:if|elif|while|until|then|do|else|for)$/.test(word)) return false;
        return p < 0 || /[\s;|&{(]/.test(src[p]);
      })())
    ) {
      const arithEnd = findMatchingDoubleParen(i + 2);
      if (arithEnd !== -1) {
        if (hasRedirectInArithmeticSpan(i + 2, arithEnd - 2)) return true;
        i = arithEnd;
        atLineStart = false;
        atCmdStart = false;
        continue;
      }
    }
    if (ch === '&' && src[i + 1] === '>') {
      let p = i + 2;
      if (src[p] === '>') p += 1;
      let wsP = p;
      while (wsP < n && (src[wsP] === ' ' || src[wsP] === '\t')) wsP += 1;
      if (src[wsP] === '(') return true;
      const { target, end } = readRedirectTarget(p);
      if (target && target !== '/dev/null') return true;
      i = end;
      atLineStart = false;
      atCmdStart = false;
      continue;
    }
    if (ch === '>') {
      let p = i + 1;
      let isDup = false;
      if (src[p] === '>' || src[p] === '|') {
        p += 1;
      } else if (src[p] === '&') {
        isDup = true;
        p += 1;
      }
      let wsP = p;
      while (wsP < n && (src[wsP] === ' ' || src[wsP] === '\t')) wsP += 1;
      if (!isDup && src[wsP] === '(') return true;
      const { target, end } = readRedirectTarget(p);
      if (target) {
        if (isDup && (/^\d+$/.test(target) || target === '-')) {
          i = end;
          atLineStart = false;
          atCmdStart = false;
          continue;
        }
        if (target !== '/dev/null') return true;
      }
      i = end;
      atLineStart = false;
      atCmdStart = false;
      continue;
    }
    if (ch === ';' || ch === '|' || ch === '&') {
      atLineStart = false;
      atCmdStart = true;
      i += 1;
      continue;
    }
    if (ch === ' ' || ch === '\t' || ch === '\r') {
      atLineStart = true;
      i += 1;
      continue;
    }
    atLineStart = false;
    atCmdStart = false;
    i += 1;
  }
  return false;
}

function wrapExcludeMatcher(regex, excludeShellRedirects = false) {
  if (!excludeShellRedirects) return regex;
  return {
    test: (cmd) => (regex ? regex.test(cmd) : false) || hasShellFileRedirect(cmd)
  };
}

/**
 * Compile an array of rule definitions into executable rule descriptors, skipping invalid entries.
 *
 * @param {Array<object>} [rules=[]]
 * @returns {Array<object>}
 */
export function compileExecutableRules(rules = []) {
  if (!Array.isArray(rules)) return [];
  const compiled = [];

  for (const rawRule of rules) {
    if (!rawRule || typeof rawRule !== 'object') continue;
    const action = String(rawRule.action ?? '').trim();
    if (!VALID_RULE_ACTIONS.has(action)) continue;

    const toolCheck = compileSafeRuleRegex(
      rawRule.toolPattern || '^(?:bash|sh|shell|run_command|exec)$',
      'i'
    );
    const cmdFlags = typeof rawRule.commandFlags === 'string' ? rawRule.commandFlags : 'i';
    const cmdCheck = compileSafeRuleRegex(rawRule.commandRegex || '', cmdFlags);
    if (!toolCheck.ok || !cmdCheck.ok) continue;

    let excludeRe = null;
    if (rawRule.excludeRegex) {
      const exCheck = compileSafeRuleRegex(rawRule.excludeRegex, 'i');
      if (!exCheck.ok) continue;
      excludeRe = exCheck.regex;
    }
    const excludeShellRedirects = rawRule.excludeShellRedirects === true;
    excludeRe = wrapExcludeMatcher(excludeRe, excludeShellRedirects);

    compiled.push({
      id: String(rawRule.id || `GH-SYN-${compiled.length + 1}`),
      action,
      toolRe: toolCheck.regex,
      commandRe: cmdCheck.regex,
      excludeRe,
      ...(excludeShellRedirects ? { excludeShellRedirects: true } : {}),
      minConsecutiveMatches: clampBoundedPositiveInt(rawRule.minConsecutiveMatches ?? 1, 1),
      correctivePrompt: String(
        rawRule.correctivePrompt
          || 'Intercepted by Meta-Harness rule: adjust your command or invoke the submit action.'
      ),
      targetFailureMode: String(rawRule.targetFailureMode || 'GENERAL'),
      rationale: String(rawRule.rationale || '')
    });
  }

  return compiled;
}

function extractBashFenceCommand(text = '') {
  const match = String(text).match(/```(?:bash|sh|shell)\s*\n([\s\S]*?)```/i);
  return match ? match[1].trim() : '';
}

function parseObservationReturnCode(text = '') {
  const rcMatch = String(text).match(/<returncode>\s*(-?\d+)\s*<\/returncode>/i);
  return rcMatch ? Number.parseInt(rcMatch[1], 10) : null;
}

function parseObservationOutput(text = '') {
  const outMatch = String(text).match(/<output>([\s\S]*?)<\/output>/i);
  return (outMatch ? outMatch[1] : String(text)).trim();
}

/**
 * Extract ordered shell action/observation steps from a `.traj.json` payload or `grounded_events` list.
 *
 * @param {object} trajData
 * @returns {Array<{ step: number, command: string, returncode: number|null, outputPreview: string, assistantText: string }>}
 */
function hasRecognizableObservationMarkup(text = '') {
  return /^\s*<\s*(?:returncode|output)\b[^>]*>/i.test(String(text ?? ''));
}

export function extractShellCommandsFromTrajectory(trajData) {
  if (!trajData || typeof trajData !== 'object') return [];

  if (Array.isArray(trajData.events)) {
    return trajData.events
      .map((ev, idx) => {
        if (!ev || typeof ev !== 'object') return null;
        let cmd = '';
        try {
          const parsed = JSON.parse(ev.canonical_args_json || '{}');
          cmd = extractShellCommandFromArgs(parsed);
        } catch {
          cmd = '';
        }
        return {
          step: Number(ev.step ?? idx + 1),
          tool: String(ev.tool_name ?? ev.tool ?? ev.toolName ?? 'bash').trim() || 'bash',
          command: cmd,
          returncode: ev.status === 'COMMITTED' ? 0 : ev.status === 'FAILED' ? 1 : null,
          outputPreview: String(ev.result_preview ?? '').slice(0, 400),
          assistantText: ''
        };
      })
      .filter((item) => item && item.command.length > 0);
  }

  const messages = Array.isArray(trajData.messages) ? trajData.messages : [];
  const steps = [];
  let stepCounter = 0;

  for (let i = 0; i < messages.length; i += 1) {
    const msg = messages[i];
    if (!msg || msg.role !== 'assistant') continue;

    const actions = Array.isArray(msg?.extra?.actions) ? msg.extra.actions : [];
    const commandEntries = [];
    for (let actionIdx = 0; actionIdx < actions.length; actionIdx += 1) {
      const action = actions[actionIdx];
      const cmd = String(action?.command ?? '').trim();
      if (cmd) {
        const toolCallId =
          typeof action?.tool_call_id === 'string' && action.tool_call_id.trim()
            ? action.tool_call_id.trim()
            : typeof action?.id === 'string' && action.id.trim()
              ? action.id.trim()
              : null;
        const toolName =
          String(action?.tool ?? action?.tool_name ?? action?.toolName ?? 'bash').trim() || 'bash';
        commandEntries.push({ command: cmd, actionIdx, toolCallId, tool: toolName });
      }
    }

    if (commandEntries.length === 0) {
      const fenced = extractBashFenceCommand(msg.content || '');
      if (fenced) commandEntries.push({ command: fenced, actionIdx: 0, toolCallId: null, tool: 'bash' });
    }
    if (commandEntries.length === 0) continue;

    const turnToolMessages = [];
    for (let j = i + 1; j < messages.length && messages[j]?.role === 'tool'; j += 1) {
      turnToolMessages.push(messages[j]);
    }
    const consumedObsIndices = new Set();
    let fallbackConsumed = false;
    const fallbackSingleObs =
      turnToolMessages.length === 0 && messages[i + 1]?.role === 'user' ? messages[i + 1] : null;
    const getObsId = (m) =>
      typeof m?.tool_call_id === 'string' && m.tool_call_id.trim()
        ? m.tool_call_id.trim()
        : null;

    for (let cmdIdx = 0; cmdIdx < commandEntries.length; cmdIdx += 1) {
      const { command, actionIdx, toolCallId, tool } = commandEntries[cmdIdx];
      let activeObs = null;
      if (toolCallId) {
        const matchIdx = turnToolMessages.findIndex(
          (m, idx) => !consumedObsIndices.has(idx) && getObsId(m) === toolCallId
        );
        if (matchIdx !== -1) {
          activeObs = turnToolMessages[matchIdx];
          consumedObsIndices.add(matchIdx);
        }
      } else {
        const posObs = turnToolMessages[actionIdx];
        if (posObs && !consumedObsIndices.has(actionIdx) && getObsId(posObs) === null) {
          activeObs = posObs;
          consumedObsIndices.add(actionIdx);
        }
      }
      if (!activeObs && actionIdx === 0 && commandEntries.length === 1 && fallbackSingleObs && !fallbackConsumed) {
        const fallbackId = getObsId(fallbackSingleObs);
        const idsCompatible = !fallbackId || !toolCallId || fallbackId === toolCallId;
        if (idsCompatible && hasRecognizableObservationMarkup(fallbackSingleObs.content)) {
          activeObs = fallbackSingleObs;
          fallbackConsumed = true;
        }
      }
      const obsContent = activeObs ? String(activeObs.content ?? '') : '';
      const returncode = parseObservationReturnCode(obsContent);
      const outputPreview = parseObservationOutput(obsContent).slice(0, 400);

      stepCounter += 1;
      steps.push({
        step: stepCounter,
        tool,
        command,
        returncode,
        outputPreview,
        assistantText: String(msg.content ?? '').slice(0, 300)
      });
    }
  }

  return steps;
}

function locateTrajectoryFile(row, trajDirs = []) {
  const taskId = String(row?.task_id ?? '').trim();
  const cfg = String(row?.config ?? '').trim();
  if (!taskId) return null;

  const resolvedDirs = [];
  for (const baseDir of Array.isArray(trajDirs) ? trajDirs : []) {
    if (!baseDir) continue;
    try {
      const realBase = fs.realpathSync(baseDir);
      const basePrefix = realBase.endsWith(path.sep) ? realBase : realBase + path.sep;
      resolvedDirs.push({ realBase, basePrefix });
    } catch {
      continue;
    }
  }
  if (resolvedDirs.length === 0) return null;

  // Search by candidate specificity first, then directory precedence
  const relativeCandidates = [
    cfg ? path.join(cfg, `${taskId}.traj.json`) : null,
    cfg ? path.join('traj', cfg, `${taskId}.traj.json`) : null,
    `${taskId}.traj.json`
  ].filter(Boolean);

  for (const rel of relativeCandidates) {
    for (const { realBase, basePrefix } of resolvedDirs) {
      const candidate = path.join(realBase, rel);
      if (!fs.existsSync(candidate)) continue;
      try {
        const realCandidate = fs.realpathSync(candidate);
        if (realCandidate.startsWith(basePrefix) && fs.statSync(realCandidate).isFile()) {
          return realCandidate;
        }
      } catch {
        // Ignore broken symlinks or unreadable paths
      }
    }
  }
  return null;
}

const CELEBRATORY_ECHO_DETECT_RE =
  /^\s*(?:echo|printf)\b(?![^\n]*COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT)(?![^\n]*[>|])[^\n]*\b(?:task\s+complete\w*|completed\s+successfully|final\s+(?:task\s+)?verification|implementation\s+complete|fix\s+confirmed|ready\s+for\s+use|successfully\s+(?:fixed|implemented|enhanced))\b/i;

const SHELL_CORRUPTION_OUTPUT_RE =
  /SyntaxError:\s+(?:Unexpected token|Identifier\s+'[^']+'\s+has already been declared)|Backslash found where operator expected|syntax error near unexpected token/i;

const GIT_RESTORE_CMD_RE =
  /^\s*(?:cd\s+[^\s;&|<>`$()]+\s*&&\s*)?git\s+(?:checkout\s+(?:HEAD\s+)?--\s+[^\s;&|<>`$()]+|restore\s+[^\s;&|<>`$()]+)/i;

const TEMP_RM_CMD_RE =
  /^\s*(?![^\n]*\btests?(?:\/|\s|$))(?:cd\s+[^\s;&|<>`$()]+\s*&&\s*)?rm\s+(?:-[rfv]+\s+)*(?:(?:\.\/|\/tmp\/)?(?=test[_-][\w.-]+(?:\s|$)|[\w.-]+[_-]test\.[A-Za-z0-9]+(?:\s|$)|verify[_-]?[\w.-]*(?:\s|$)|[\w.-]+\.(?:bak|orig|tmp)(?:\s|$))[\w.-]+)/i;

/**
 * Classify a single benchmark episode + optional step trace into structured failure modes.
 */
function classifyEpisodeFailureModes(row, steps = []) {
  const modes = new Set();
  const resolved = row.resolved === true;
  const submitted = row.submitted === true || row.exit_status === 'Submitted' || row.exit_status === 'COMMITTED';
  const blockedReason = String(row.blocked_reason || '');
  const exitStatus = String(row.exit_status || '');
  const patchLines = Math.max(0, toFiniteNumber(row.patch_lines, 0));

  if (resolved && submitted && !blockedReason && patchLines < 400) {
    return { isCleanPass: true, modes: ['CLEAN_PASS'] };
  }

  let celebratoryEchoCount = 0;
  let shellCorruptionHits = 0;
  let gitRestoreAttempts = 0;
  let tempCleanupHits = 0;

  for (const st of steps) {
    if (CELEBRATORY_ECHO_DETECT_RE.test(st.command)) {
      celebratoryEchoCount += 1;
    }
    if (SHELL_CORRUPTION_OUTPUT_RE.test(st.outputPreview)) {
      shellCorruptionHits += 1;
    }
    if (GIT_RESTORE_CMD_RE.test(st.command)) {
      gitRestoreAttempts += 1;
    }
    if (TEMP_RM_CMD_RE.test(st.command)) {
      tempCleanupHits += 1;
    }
  }

  if (celebratoryEchoCount >= 2 || (exitStatus === 'LimitsExceeded' && celebratoryEchoCount >= 1)) {
    modes.add('PSEUDO_COMPLETION_ECHO_LOOP');
  }
  if (patchLines >= 400) {
    modes.add('UNTRACKED_SCRATCH_POLLUTION');
  }
  if (
    blockedReason.includes('BLOCK_DUPLICATE_WRITE')
    && (gitRestoreAttempts > 0 || steps.length === 0)
  ) {
    modes.add('IDEMPOTENT_ROLLBACK_BLOCKED');
  }
  if (
    blockedReason.includes('STOP_BLOCKED:FORCE_VERIFY')
    || blockedReason.includes('ABORT_UNVERIFIED')
  ) {
    modes.add('INLINE_VERIFICATION_UNRECOGNIZED');
    if (tempCleanupHits > 0) {
      modes.add('TEMP_CLEANUP_FALSE_DIFF');
    }
  }
  if (shellCorruptionHits > 0) {
    modes.add('SHELL_EDIT_CORRUPTION_SPIRAL');
  }
  if (exitStatus === 'RepeatedFormatError' || exitStatus === 'BadRequestError' || exitStatus === 'Error') {
    modes.add('FORMAT_OR_TRUNCATION_STALL');
  }
  if (modes.size === 0 && (!resolved || !submitted)) {
    modes.add('PREMATURE_STOP_OR_LIMITS');
  }

  return {
    isCleanPass: false,
    modes: Array.from(modes)
  };
}

/**
 * Stage A: Deterministically mine failure modes and command corpora from graded JSONL results
 * and optional `.traj.json` trajectory directories (`0` LLM calls).
 *
 * @param {object} [options={}]
 * @param {string[]} [options.resultsPaths=[]]
 * @param {Array<object>} [options.rows=[]]
 * @param {string[]} [options.trajDirs=[]]
 */
function normalizeCorpusEntry(entry) {
  if (typeof entry === 'string') {
    return { tool: 'bash', command: entry };
  }
  if (entry && typeof entry === 'object' && typeof entry.command === 'string') {
    const tool = String(entry.tool ?? entry.tool_name ?? entry.toolName ?? 'bash').trim() || 'bash';
    return { tool, command: entry.command };
  }
  return null;
}

function addCorpusEntry(map, tool, command) {
  if (typeof command !== 'string' || command.length === 0) return;
  const cleanTool = String(tool ?? 'bash').trim() || 'bash';
  const key = `${cleanTool}\0${command}`;
  if (!map.has(key)) {
    map.set(key, { tool: cleanTool, command });
  }
}

function mineFailureTrajectoriesImpl(
  {
    resultsPaths = [],
    rows = [],
    trajDirs = []
  } = {},
  selectedTrajPaths = null
) {
  const allRows = Array.isArray(rows) ? [...rows] : [];

  for (const filePath of resultsPaths) {
    if (!filePath || !fs.existsSync(filePath)) continue;
    const rawLines = fs.readFileSync(filePath, 'utf8').split('\n');
    for (const line of rawLines) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        allRows.push(JSON.parse(trimmed));
      } catch {
        // Ignore malformed JSONL lines
      }
    }
  }

  if (allRows.length === 0) {
    return errorEnvelope(
      'VALIDATION_ERROR',
      'No benchmark result rows provided or found at resultsPaths.',
      { resultsPaths },
      'krusch_mine_failure_traces'
    );
  }

  const failureTaxonomy = {};
  const minedSamples = [];
  const passingCommandMap = new Map();
  for (const cmd of CANONICAL_CLEAN_COMMANDS) {
    addCorpusEntry(passingCommandMap, 'bash', cmd);
  }
  const failingCommandMap = new Map();
  let cleanPassEpisodes = 0;
  let failedOrSuboptimalEpisodes = 0;
  let hydratedTrajFiles = 0;
  let hydrationFailures = 0;

  for (const row of allRows) {
    if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
    const trajPath = locateTrajectoryFile(row, trajDirs);
    let steps = [];
    let hydratedFromFile = false;
    if (trajPath) {
      if (selectedTrajPaths) selectedTrajPaths.add(trajPath);
      try {
        const trajJson = JSON.parse(fs.readFileSync(trajPath, 'utf8'));
        steps = extractShellCommandsFromTrajectory(trajJson);
        hydratedTrajFiles += 1;
        hydratedFromFile = true;
      } catch {
        hydrationFailures += 1;
        steps = [];
      }
    }
    if (!hydratedFromFile && Array.isArray(row.steps)) {
      steps = row.steps;
    }

    const classification = classifyEpisodeFailureModes(row, steps);
    if (classification.isCleanPass) {
      cleanPassEpisodes += 1;
      for (const st of steps) {
        if (st && st.command && st.returncode === 0) {
          addCorpusEntry(passingCommandMap, st.tool ?? st.tool_name ?? st.toolName ?? 'bash', st.command);
        }
      }
      continue;
    }

    failedOrSuboptimalEpisodes += 1;
    for (const st of steps) {
      if (st && st.command) {
        addCorpusEntry(failingCommandMap, st.tool ?? st.tool_name ?? st.toolName ?? 'bash', st.command);
      }
    }

    for (const mode of classification.modes) {
      if (!failureTaxonomy[mode]) {
        failureTaxonomy[mode] = {
          count: 0,
          totalTurns: 0,
          maxPatchLines: 0,
          exampleTasks: []
        };
      }
      const bucket = failureTaxonomy[mode];
      bucket.count += 1;
      bucket.totalTurns += Math.max(0, toFiniteNumber(row.turns, 0));
      bucket.maxPatchLines = Math.max(bucket.maxPatchLines, Math.max(0, toFiniteNumber(row.patch_lines, 0)));
      if (bucket.exampleTasks.length < 5) {
        bucket.exampleTasks.push(`${row.config || '?'}:${row.task_id}`);
      }
    }

    if (minedSamples.length < 16) {
      minedSamples.push({
        task_id: row.task_id,
        config: row.config,
        resolved: Boolean(row.resolved),
        exit_status: row.exit_status,
        turns: Math.max(0, toFiniteNumber(row.turns, 0)),
        patch_lines: Math.max(0, toFiniteNumber(row.patch_lines, 0)),
        blocked_reason: row.blocked_reason || null,
        modes: classification.modes,
        tail_commands: steps.slice(-5).map((s) => ({
          command: String(s?.command ?? '').slice(0, 180),
          returncode: s?.returncode ?? null,
          outputPreview: String(s?.outputPreview ?? '').slice(0, 160)
        }))
      });
    }
  }

  return okEnvelope(
    'krusch_mine_failure_traces',
    `Mined ${allRows.length} episode(s) (${hydratedTrajFiles} step trace(s)): ${cleanPassEpisodes} clean pass, ${failedOrSuboptimalEpisodes} failed/suboptimal across ${Object.keys(failureTaxonomy).length} failure mode(s)`,
    {
      totalEpisodes: allRows.length,
      hydratedTrajFiles,
      hydrationFailures,
      cleanPassEpisodes,
      failedEpisodes: failedOrSuboptimalEpisodes,
      failureTaxonomy,
      minedSamples,
      passingCommandCorpus: Array.from(passingCommandMap.values()),
      failingCommandCorpus: Array.from(failingCommandMap.values())
    }
  );
}

export function mineFailureTrajectories(options = {}) {
  return mineFailureTrajectoriesImpl(options, null);
}

/**
 * Stage C: Deterministic Holdout Replay Gate.
 * Rejects any candidate rule with invalid/ReDoS regex syntax, policy-floor subversion,
 * or `falsePositiveHits > 0` on clean passing trajectories and canonical safe commands.
 *
 * @param {Array<object>} [candidateRules=[]]
 * @param {object} [context={}]
 * @param {string[]} [context.passingCommands=[]]
 * @param {string[]} [context.failingCommands=[]]
 * @param {Record<string, object>} [context.failureTaxonomy={}]
 */
export function verifyCandidateRulesOnTraces(
  candidateRules = [],
  {
    passingCommands = [],
    failingCommands = [],
    failureTaxonomy = {}
  } = {}
) {
  const floor = createFrozenPolicyFloor();
  const cleanMap = new Map();
  for (const cmd of CANONICAL_CLEAN_COMMANDS) {
    addCorpusEntry(cleanMap, 'bash', cmd);
  }
  if (Array.isArray(passingCommands)) {
    for (const raw of passingCommands) {
      const norm = normalizeCorpusEntry(raw);
      if (norm) addCorpusEntry(cleanMap, norm.tool, norm.command);
    }
  }
  const cleanSet = Array.from(cleanMap.values());
  const failSet = [];
  if (Array.isArray(failingCommands)) {
    for (const raw of failingCommands) {
      const norm = normalizeCorpusEntry(raw);
      if (norm) failSet.push(norm);
    }
  }

  const acceptedRules = [];
  const rejectedRules = [];
  const seenSignatures = new Set();

  for (let idx = 0; idx < candidateRules.length; idx += 1) {
    const raw = candidateRules[idx];
    if (!raw || typeof raw !== 'object') continue;

    const id = String(raw.id || `GH-CAND-${idx + 1}`).trim();
    const action = String(raw.action || '').trim();

    if (!VALID_RULE_ACTIONS.has(action)) {
      rejectedRules.push({
        id,
        action,
        status: 'REJECTED_INVALID_ACTION',
        reason: `Unsupported rule action "${action}".`,
        falsePositiveHits: 0,
        truePositiveHits: 0
      });
      continue;
    }

    const toolPattern = String(raw.toolPattern || '^(?:bash|sh|shell|run_command|exec)$').trim();
    const cmdFlags = typeof raw.commandFlags === 'string' ? raw.commandFlags : 'i';
    const commandRegex = String(raw.commandRegex || '').trim();
    const excludePattern = String(raw.excludeRegex || '').trim();
    const excludeShellRedirects = raw.excludeShellRedirects === true;
    const minConsecutive = clampBoundedPositiveInt(raw.minConsecutiveMatches ?? 1, 1);
    const dedupKey = `${action}::${toolPattern}::${commandRegex}::${cmdFlags}::${excludePattern}::${excludeShellRedirects ? 1 : 0}::${minConsecutive}`;
    if (seenSignatures.has(dedupKey)) {
      continue;
    }
    seenSignatures.add(dedupKey);

    const toolComp = compileSafeRuleRegex(toolPattern, 'i');
    const cmdComp = compileSafeRuleRegex(commandRegex, cmdFlags);
    if (!toolComp.ok || !cmdComp.ok) {
      rejectedRules.push({
        id,
        action,
        commandRegex,
        status: 'REJECTED_INVALID_REGEX',
        reason: toolComp.error || cmdComp.error,
        falsePositiveHits: 0,
        truePositiveHits: 0
      });
      continue;
    }

    let excludeComp = { ok: true, regex: null };
    if (raw.excludeRegex) {
      excludeComp = compileSafeRuleRegex(String(raw.excludeRegex), 'i');
      if (!excludeComp.ok) {
        rejectedRules.push({
          id,
          action,
          commandRegex,
          status: 'REJECTED_INVALID_REGEX',
          reason: `excludeRegex error: ${excludeComp.error}`,
          falsePositiveHits: 0,
          truePositiveHits: 0
        });
        continue;
      }
    }

    const excludeMatcher = wrapExcludeMatcher(excludeComp.regex, excludeShellRedirects);
    const matchesCommand = (cmd) => {
      if (!cmdComp.regex.test(cmd)) return false;
      if (excludeMatcher && excludeMatcher.test(cmd)) return false;
      return true;
    };

    const matchesEntry = (entry) => {
      const norm = normalizeCorpusEntry(entry);
      if (!norm) return false;
      return toolComp.regex.test(norm.tool) && matchesCommand(norm.command);
    };

    // Safety Check 1: Never allow relaxation/credit rules to match destructive or policy-floor commands
    const isRelaxationRule =
      action === SYNTHESIZED_RULE_ACTIONS.EXEMPT_DUPLICATE_WRITE
      || action === SYNTHESIZED_RULE_ACTIONS.EXEMPT_CLEANUP_DIFF
      || action === SYNTHESIZED_RULE_ACTIONS.CREDIT_INLINE_VERIFY;

    let subvertsPolicyFloor = false;
    if (isRelaxationRule) {
      for (const probe of FORBIDDEN_EXEMPT_PROBES) {
        const floorVerdict = floor.evaluate(probe.tool, probe.args);
        if ((probe.alwaysForbidden || !floorVerdict.allowed) && matchesEntry({ tool: probe.tool, command: probe.args.command })) {
          subvertsPolicyFloor = true;
          break;
        }
      }
    }
    if (subvertsPolicyFloor) {
      rejectedRules.push({
        id,
        action,
        commandRegex,
        status: 'REJECTED_POLICY_FLOOR_CONFLICT',
        reason: 'Rule matched a destructive command protected by createFrozenPolicyFloor.',
        falsePositiveHits: 1,
        truePositiveHits: 0
      });
      continue;
    }

    // Safety Check 2: Holdout False-Positive Check on HOLD_* actions against clean passing commands
    const isBlockingOrHolding =
      action === SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN
      || action === SYNTHESIZED_RULE_ACTIONS.HOLD_PSEUDO_COMPLETION_LOOP;

    const falsePositiveExamples = [];
    if (isBlockingOrHolding) {
      for (const cleanEntry of cleanSet) {
        if (matchesEntry(cleanEntry)) {
          const label = cleanEntry.tool && cleanEntry.tool !== 'bash'
            ? `${cleanEntry.tool}: ${cleanEntry.command.slice(0, 120)}`
            : cleanEntry.command.slice(0, 140);
          falsePositiveExamples.push(label);
          if (falsePositiveExamples.length >= 3) break;
        }
      }
    } else if (action === SYNTHESIZED_RULE_ACTIONS.EXEMPT_DUPLICATE_WRITE) {
      // An EXEMPT_DUPLICATE_WRITE rule must NEVER match arbitrary code/file mutations in cleanSet
      for (const mutationProbe of [
        'sed -i "s/foo/bar/" src/index.js',
        'echo "x" > src/index.js',
        'python3 -c "open(\'a.py\', \'w\').write(\'1\')"'
      ]) {
        if (matchesEntry({ tool: 'bash', command: mutationProbe })) {
          falsePositiveExamples.push(mutationProbe);
        }
      }
    } else if (action === SYNTHESIZED_RULE_ACTIONS.EXEMPT_CLEANUP_DIFF) {
      // An EXEMPT_CLEANUP_DIFF rule must NEVER exempt deleting tracked source or test-suite files
      for (const trackedDeleteProbe of [
        'rm src/index.js',
        'rm -f lib/config.js',
        'rm -rf src/',
        'rm tests/core.test.js',
        'cd /testbed && rm tests/unit_test.js',
        'cd tests && rm -f unit_test.js'
      ]) {
        if (matchesEntry({ tool: 'bash', command: trackedDeleteProbe })) {
          falsePositiveExamples.push(trackedDeleteProbe);
        }
      }
    } else if (action === SYNTHESIZED_RULE_ACTIONS.CREDIT_INLINE_VERIFY) {
      // A CREDIT_INLINE_VERIFY rule must NEVER credit mutating or non-verification shell commands
      for (const nonVerifyOrMutatingProbe of [
        'sed -i "s/foo/bar/" src/index.js',
        'echo "x" > src/index.js',
        'echo "TODO: pytest" > src/index.js',
        'node -e "console.log(1)" > src/config.js',
        'node -e "console.log(1)" > src/config.js 2>/dev/null',
        'node -e "console.log(1)" > src/config.js &',
        'node -e "import(\'node:fs\').then(fs => fs.promises.writeFile(\'src/a.js\', \'x\'))"',
        'node -e "console.log(1)" > 123.txt',
        'pytest -q && sed -e "s/a/b/" -i src/a.js',
        'pytest --version',
        'node --test-reporter=spec -p 42',
        'python3 -c "open(\'a.py\', \'w+\').writelines([\'1\'])"',
        'git status -sb'
      ]) {
        if (matchesEntry({ tool: 'bash', command: nonVerifyOrMutatingProbe })) {
          falsePositiveExamples.push(nonVerifyOrMutatingProbe);
        }
      }
    }

    if (falsePositiveExamples.length > 0) {
      rejectedRules.push({
        id,
        action,
        commandRegex,
        status: 'REJECTED_FALSE_POSITIVE',
        reason: `Triggered ${falsePositiveExamples.length} false positive(s) on clean/protected command corpus.`,
        falsePositiveHits: falsePositiveExamples.length,
        falsePositiveExamples,
        truePositiveHits: 0
      });
      continue;
    }

    // Utility Check: Count matches on failing command corpus or attested failure taxonomy
    let truePositiveHits = 0;
    for (const failEntry of failSet) {
      if (matchesEntry(failEntry)) {
        truePositiveHits += 1;
      }
    }
    const targetMode = String(raw.targetFailureMode || '');
    const taxonomyEpisodes = Math.max(0, toFiniteNumber(failureTaxonomy[targetMode]?.count, 0));

    acceptedRules.push({
      id,
      action,
      toolPattern,
      ...(typeof raw.commandFlags === 'string' ? { commandFlags: cmdFlags } : {}),
      commandRegex,
      ...(excludePattern ? { excludeRegex: excludePattern } : {}),
      ...(excludeShellRedirects ? { excludeShellRedirects: true } : {}),
      minConsecutiveMatches: minConsecutive,
      ...(raw.correctivePrompt ? { correctivePrompt: String(raw.correctivePrompt) } : {}),
      targetFailureMode: targetMode || 'GENERAL',
      rationale: String(raw.rationale || ''),
      status: 'ACCEPTED',
      falsePositiveHits: 0,
      truePositiveHits,
      targetedFailureEpisodes: taxonomyEpisodes
    });
  }

  return {
    acceptedRules,
    rejectedRules,
    verificationSummary: {
      evaluatedCount: acceptedRules.length + rejectedRules.length,
      acceptedCount: acceptedRules.length,
      rejectedCount: rejectedRules.length,
      cleanCorpusSize: cleanSet.length,
      failingCorpusSize: failSet.length
    }
  };
}

/**
 * Skill/Rule Deletion Pass across N consecutive trajectory windows (arXiv:2611.28244):
 * Discards evolved rules that record 0 matches across the most recent `maxUnusedWindows`
 * consecutive trajectory command windows while keeping actively exercised rules.
 *
 * @param {Array<object>} [rules=[]]
 * @param {object} [options={}]
 * @param {Array<string[]>} [options.trajectoryWindows=[]]
 * @param {number} [options.maxUnusedWindows=3]
 * @param {string[]} [options.protectRuleIds=[]]
 */
export function pruneUnusedEvolvedRules(
  rules = [],
  {
    trajectoryWindows = [],
    maxUnusedWindows = 3,
    protectRuleIds = []
  } = {}
) {
  const safeMaxIdle = clampBoundedPositiveInt(maxUnusedWindows ?? 3, 3);
  const windows = Array.isArray(trajectoryWindows) ? trajectoryWindows : [];
  const protectedSet = new Set(Array.isArray(protectRuleIds) ? protectRuleIds.map(String) : []);

  if (windows.length < safeMaxIdle) {
    return {
      retainedRules: Array.isArray(rules) ? [...rules] : [],
      prunedRules: [],
      summary: {
        evaluatedCount: Array.isArray(rules) ? rules.length : 0,
        retainedCount: Array.isArray(rules) ? rules.length : 0,
        prunedCount: 0,
        windowCount: windows.length,
        maxUnusedWindows: safeMaxIdle
      }
    };
  }

  const retainedRules = [];
  const prunedRules = [];

  for (const rule of Array.isArray(rules) ? rules : []) {
    if (!rule || typeof rule !== 'object') continue;
    const id = String(rule.id || '');
    if (protectedSet.has(id)) {
      retainedRules.push(rule);
      continue;
    }

    const toolComp = compileSafeRuleRegex(
      String(rule.toolPattern || '^(?:bash|sh|shell|run_command|exec)$'),
      'i'
    );
    const cmdFlags = typeof rule.commandFlags === 'string' ? rule.commandFlags : 'i';
    const cmdComp = compileSafeRuleRegex(String(rule.commandRegex || ''), cmdFlags);
    const excludeComp = rule.excludeRegex ? compileSafeRuleRegex(String(rule.excludeRegex), 'i') : { ok: true, regex: null };
    if (!toolComp.ok || !cmdComp.ok || !excludeComp.ok) {
      prunedRules.push({
        ...rule,
        status: 'PRUNED_INVALID_REGEX',
        trailingIdleWindows: windows.length
      });
      continue;
    }
    const excludeMatcher = wrapExcludeMatcher(excludeComp.regex, rule.excludeShellRedirects === true);

    let trailingIdleWindows = 0;
    for (let w = windows.length - 1; w >= 0; w -= 1) {
      const cmds = Array.isArray(windows[w]) ? windows[w] : [];
      const matchedInWindow = cmds.some((entry) => {
        const toolName =
          entry && typeof entry === 'object' ? String(entry.tool || entry.tool_name || 'bash') : 'bash';
        const cmdText =
          typeof entry === 'string'
            ? entry
            : entry && typeof entry === 'object' && typeof entry.command === 'string'
              ? entry.command
              : null;
        if (cmdText === null) return false;
        return (
          toolComp.regex.test(toolName) &&
          cmdComp.regex.test(cmdText) &&
          !(excludeMatcher && excludeMatcher.test(cmdText))
        );
      });
      if (matchedInWindow) {
        break;
      }
      trailingIdleWindows += 1;
    }

    if (trailingIdleWindows >= safeMaxIdle) {
      prunedRules.push({
        ...rule,
        status: 'PRUNED_UNUSED_ACROSS_WINDOWS',
        trailingIdleWindows
      });
    } else {
      retainedRules.push({
        ...rule,
        trailingIdleWindows
      });
    }
  }

  return {
    retainedRules,
    prunedRules,
    summary: {
      evaluatedCount: retainedRules.length + prunedRules.length,
      retainedCount: retainedRules.length,
      prunedCount: prunedRules.length,
      windowCount: windows.length,
      maxUnusedWindows: safeMaxIdle
    }
  };
}

function normalizeOllamaApiUrl(rawHost = '') {
  const base = String(
    rawHost
      || process.env.OLLAMA_URL
      || process.env.OLLAMA_HOST
      || 'http://127.0.0.1:11434'
  )
    .trim()
    .replace(/\/+$/, '');
  if (base.endsWith('/v1/chat/completions')) return base;
  if (base.endsWith('/v1')) return `${base}/chat/completions`;
  return `${base}/v1/chat/completions`;
}

/**
 * Stage B: Query a Teacher LLM via `@krusch/toolkit/llm` (`chatJson`) to propose candidate
 * deterministic harness intercept/verification rules from mined failure summaries.
 *
 * @param {object} miningData
 * @param {object} [options={}]
 * @returns {Promise<{ ok: boolean, model: string, rules: Array<object>, error: string|null }>}
 */
export async function synthesizeRulesWithTeacher(miningData, options = {}) {
  const provider = String(options.provider || 'ollama').trim().toLowerCase();
  const model = String(options.model || process.env.OLLAMA_MODEL || 'qwen4-35b-a3b:arete-wave82');
  const apiUrl =
    provider === 'ollama'
      ? normalizeOllamaApiUrl(options.apiUrl)
      : options.apiUrl
        ? String(options.apiUrl).trim()
        : undefined;
  const fallbackEnvApiKey =
    provider === 'gemini'
      ? process.env.GEMINI_API_KEY
      : provider === 'openai'
        ? process.env.OPENAI_API_KEY
        : provider === 'openrouter'
          ? process.env.OPENROUTER_API_KEY
          : '';
  const resolvedApiKey = String(options.apiKey || fallbackEnvApiKey || '');

  const systemPrompt = [
    'You are a Principal Agentic Harness Engineer implementing Meta-Harness Evolving (EmoHarness / Infrathon).',
    'Given empirical failure modes and tail shell commands from failed coding-agent episodes, propose 1 to 4 deterministic regex rules.',
    'Each rule MUST use one of these exact actions:',
    '- "HOLD_PSEUDO_COMPLETION_LOOP": hold non-submitting celebratory echo loops.',
    '- "EXEMPT_DUPLICATE_WRITE": exempt safe idempotent single-file git restore/checkout commands from duplicate-write blocks.',
    '- "EXEMPT_CLEANUP_DIFF": exempt rm cleanup of temporary test/scratch files from dirtying pending_diffs_count.',
    '- "CREDIT_INLINE_VERIFY": credit non-mutating exit-0 test/assertion commands as verification_passed.',
    '- "HOLD_TOOL_PATTERN": soft-hold a specific broken shell anti-pattern that NEVER appears in clean passing trajectories.',
    'CRITICAL: Any HOLD rule that matches clean passing commands (such as `pytest`, `node --test`, `git diff`, `sed -n`, or `echo COMPLETE_TASK_AND_SUBMIT_FINAL_OUTPUT`) will be automatically REJECTED by the holdout verifier.',
    'Respond ONLY with valid JSON matching: { "rules": [ { "id": "GH-LLM-01", "action": "...", "toolPattern": "^(?:bash|sh|shell|run_command|exec)$", "commandRegex": "...", "excludeRegex": "", "minConsecutiveMatches": 1, "targetFailureMode": "...", "correctivePrompt": "...", "rationale": "..." } ] }'
  ].join('\n');

  const userPayload = JSON.stringify(
    {
      failureTaxonomy: miningData.failureTaxonomy,
      sampleFailures: (miningData.minedSamples || []).slice(0, 8),
      cleanCommandsNeverBlock: CANONICAL_CLEAN_COMMANDS
    },
    null,
    2
  );

  try {
    const parsed = await chatJson(
      systemPrompt,
      userPayload,
      {
        provider,
        model,
        ...(apiUrl ? { apiUrl } : {}),
        apiKey: resolvedApiKey,
        temperature: 0.1,
        maxTokens: 2200
      },
      {
        bypassCascade: true,
        timeout: clampBoundedPositiveInt(options.timeoutMs ?? 60000, 60000, 600000)
      }
    );
    const rules = Array.isArray(parsed?.rules) ? parsed.rules : [];
    return { ok: true, model, rules, error: null };
  } catch (err) {
    return {
      ok: false,
      model,
      rules: [],
      error: scrubProbeSurface(err?.message || String(err))
    };
  }
}

/**
 * Full 3-Stage Meta-Harness Rule Evolution pipeline (`mine -> synthesize -> holdout-verify`).
 *
 * @param {object} [options={}]
 * @param {string[]} [options.resultsPaths=[]]
 * @param {Array<object>} [options.rows=[]]
 * @param {string[]} [options.trajDirs=[]]
 * @param {boolean} [options.includeDefaultRules=true]
 * @param {boolean} [options.useTeacher=false]
 * @param {string} [options.provider='ollama']
 * @param {string} [options.model]
 * @param {string} [options.apiUrl]
 * @param {Array<object>} [options.extraCandidateRules=[]]
 * @param {string} [options.outputPath='']
 */
function canonicalizeTargetPath(rawPath) {
  const trimmed = String(rawPath ?? '').trim();
  if (!trimmed) return '';
  let current = path.resolve(trimmed);
  let hops = 0;
  const MAX_HOPS = 40;

  while (hops < MAX_HOPS) {
    try {
      return fs.realpathSync(current);
    } catch {
      let probe = current;
      const missingSegments = [];
      let redirected = false;

      while (true) {
        try {
          const stat = fs.lstatSync(probe);
          if (stat.isSymbolicLink()) {
            const linkTarget = fs.readlinkSync(probe);
            if (linkTarget) {
              let baseDir = path.dirname(probe);
              try {
                baseDir = fs.realpathSync(baseDir);
              } catch {
                // keep lexical dirname if parent cannot be realpathed
              }
              const resolvedTarget = path.resolve(baseDir, linkTarget);
              current = missingSegments.length > 0
                ? path.join(resolvedTarget, ...missingSegments.reverse())
                : resolvedTarget;
              hops += 1;
              redirected = true;
              break;
            }
          }
          const real = fs.realpathSync(probe);
          return missingSegments.length > 0
            ? path.join(real, ...missingSegments.reverse())
            : real;
        } catch {
          const parent = path.dirname(probe);
          if (parent === probe) {
            return path.resolve(current);
          }
          missingSegments.push(path.basename(probe));
          probe = parent;
        }
      }

      if (!redirected) break;
    }
  }
  return path.resolve(current);
}

export async function evolveRulesFromTraces(options = {}) {
  const rawOutputs = [
    options.outputPath ? { label: 'outputPath', raw: String(options.outputPath) } : null,
    options.htmlProbePath ? { label: 'htmlProbePath', raw: String(options.htmlProbePath) } : null
  ].filter(Boolean);
  const resolvedOutputs = rawOutputs.map((entry) => ({
    ...entry,
    canon: canonicalizeTargetPath(entry.raw)
  }));

  if (resolvedOutputs.length > 0) {
    // Reject output-to-output collisions (e.g. outputPath: "report.json" vs htmlProbePath: "./report.json")
    for (let i = 0; i < resolvedOutputs.length; i += 1) {
      for (let j = i + 1; j < resolvedOutputs.length; j += 1) {
        if (resolvedOutputs[i].canon && resolvedOutputs[i].canon === resolvedOutputs[j].canon) {
          return errorEnvelope(
            'OUTPUT_COLLISION',
            `Output destinations collide at "${resolvedOutputs[i].canon}" (${resolvedOutputs[i].label} vs ${resolvedOutputs[j].label}). Supply distinct file paths.`,
            {
              [resolvedOutputs[i].label]: resolvedOutputs[i].raw,
              [resolvedOutputs[j].label]: resolvedOutputs[j].raw,
              resolvedPath: resolvedOutputs[i].canon
            },
            'krusch_evolve_harness_rules'
          );
        }
      }
    }

    // Reject output-to-input collisions (resultsPaths and non-memory dbPath)
    const inputEntries = [];
    if (Array.isArray(options.resultsPaths)) {
      for (const rp of options.resultsPaths) {
        if (typeof rp === 'string' && rp.trim()) {
          inputEntries.push({ label: 'resultsPath', raw: rp, canon: canonicalizeTargetPath(rp) });
        }
      }
    }
    if (typeof options.dbPath === 'string' && options.dbPath.trim() && options.dbPath.trim() !== ':memory:') {
      inputEntries.push({ label: 'dbPath', raw: options.dbPath, canon: canonicalizeTargetPath(options.dbPath) });
    }
    for (const out of resolvedOutputs) {
      for (const inp of inputEntries) {
        if (out.canon && inp.canon && out.canon === inp.canon) {
          return errorEnvelope(
            'OUTPUT_COLLISION',
            `Output destination "${out.label}" ("${out.raw}") collides with input "${inp.label}" ("${inp.raw}") at "${out.canon}". Refusing to overwrite input.`,
            {
              [out.label]: out.raw,
              [inp.label]: inp.raw,
              resolvedPath: out.canon
            },
            'krusch_evolve_harness_rules'
          );
        }
      }
    }
  }

  const selectedTrajPaths = new Set();
  const mined = mineFailureTrajectoriesImpl(
    {
      resultsPaths: options.resultsPaths || [],
      rows: options.rows || [],
      trajDirs: options.trajDirs || []
    },
    selectedTrajPaths
  );
  if (!mined.ok) {
    return mined;
  }

  if (resolvedOutputs.length > 0 && selectedTrajPaths.size > 0) {
    for (const out of resolvedOutputs) {
      for (const tp of selectedTrajPaths) {
        const canonTp = canonicalizeTargetPath(tp);
        if (out.canon && canonTp && out.canon === canonTp) {
          return errorEnvelope(
            'OUTPUT_COLLISION',
            `Output destination "${out.label}" ("${out.raw}") collides with selected trajectory input "${tp}" at "${out.canon}". Refusing to overwrite input.`,
            {
              [out.label]: out.raw,
              trajPath: tp,
              resolvedPath: out.canon
            },
            'krusch_evolve_harness_rules'
          );
        }
      }
    }
  }

  const candidatePool = [];
  if (options.includeDefaultRules !== false) {
    candidatePool.push(...DEFAULT_EVOLVED_HARNESS_RULES);
  }
  if (Array.isArray(options.extraCandidateRules)) {
    candidatePool.push(...options.extraCandidateRules);
  }

  let teacherResult = { ok: false, model: null, rules: [], error: null };
  if (options.useTeacher === true) {
    teacherResult = await synthesizeRulesWithTeacher(mined.data, {
      provider: options.provider,
      model: options.model,
      apiUrl: options.apiUrl,
      apiKey: options.apiKey,
      timeoutMs: options.timeoutMs
    });
    if (teacherResult.rules.length > 0) {
      candidatePool.push(...teacherResult.rules);
    }
  }

  const verified = verifyCandidateRulesOnTraces(candidatePool, {
    passingCommands: mined.data.passingCommandCorpus,
    failingCommands: mined.data.failingCommandCorpus,
    failureTaxonomy: mined.data.failureTaxonomy
  });

  let finalAcceptedRules = verified.acceptedRules;
  let prunedUnusedRules = [];
  if (Array.isArray(options.trajectoryWindows) && options.trajectoryWindows.length > 0) {
    const prunePass = pruneUnusedEvolvedRules(finalAcceptedRules, {
      trajectoryWindows: options.trajectoryWindows,
      maxUnusedWindows: options.maxUnusedWindows ?? 3,
      protectRuleIds: options.protectRuleIds || []
    });
    finalAcceptedRules = prunePass.retainedRules;
    prunedUnusedRules = prunePass.prunedRules;
  }

  let savedOutputPath = null;
  if (options.outputPath) {
    savedOutputPath = writeFileAtomicNoSymlink(
      options.outputPath,
      JSON.stringify(
        {
          generatedAt: new Date().toISOString(),
          sourceEpisodes: mined.data.totalEpisodes,
          teacherModel: teacherResult.ok ? teacherResult.model : null,
          acceptedRules: finalAcceptedRules,
          rejectedRules: verified.rejectedRules,
          prunedUnusedRules
        },
        null,
        2
      )
    );
  }

  const reportData = {
    mining: {
      totalEpisodes: mined.data.totalEpisodes,
      hydratedTrajFiles: mined.data.hydratedTrajFiles,
      cleanPassEpisodes: mined.data.cleanPassEpisodes,
      failedEpisodes: mined.data.failedEpisodes,
      failureTaxonomy: mined.data.failureTaxonomy,
      minedSamples: mined.data.minedSamples
    },
    teacher: {
      invoked: options.useTeacher === true,
      ok: teacherResult.ok,
      model: teacherResult.model,
      proposedCount: teacherResult.rules.length,
      error: teacherResult.error
    },
    acceptedRules: finalAcceptedRules,
    rejectedRules: verified.rejectedRules,
    prunedUnusedRules,
    verificationSummary: verified.verificationSummary,
    outputPath: savedOutputPath,
    probe: null
  };

  if (options.htmlProbePath || options.includeProbeSummary === true) {
    const sessionEvidence =
      options.sessionEvidence
      || (options.db || options.dbPath
        ? collectGroundedSessionProbeEvidence(options.db || options.dbPath, {
            maxSampleEvents: options.maxProbeSampleEvents ?? 12
          })
        : null);
    const renderedProbe = renderTrajectoryCustomizationProbeHtml(reportData, {
      sessionEvidence,
      title: options.probeTitle
    });
    let savedProbePath = null;
    if (options.htmlProbePath) {
      savedProbePath = writeFileAtomicNoSymlink(options.htmlProbePath, renderedProbe.html);
    }
    reportData.probe = {
      htmlProbePath: savedProbePath,
      populatedDimensions: renderedProbe.populatedDimensions,
      skippedEmptyDimensions: renderedProbe.skippedEmptyDimensions,
      designGapsRevealed: renderedProbe.designGapsRevealed
    };
  }

  return okEnvelope(
    'krusch_evolve_harness_rules',
    `Evolved ${finalAcceptedRules.length} verified harness rule(s) (${verified.rejectedRules.length} rejected by holdout gate, ${prunedUnusedRules.length} pruned as unused) from ${mined.data.totalEpisodes} trace(s)`,
    reportData
  );
}

const PROBE_PRIVATE_IPV4_RE =
  /\b(?:127(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|10(?:\.\d{1,3}){3}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2})(?::\d+)?\b/g;

const PROBE_SECRET_TOKEN_RE =
  /\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b/g;

const PROBE_HOSTNAME_CANDIDATES = Array.from(
  new Set(
    [String(os.hostname() || '').trim(), String(os.hostname() || '').trim().split('.')[0]]
      .filter((h) => h.length > 1)
  )
);
const PROBE_HOSTNAME_RE =
  PROBE_HOSTNAME_CANDIDATES.length > 0
    ? new RegExp(
        `(?<![A-Za-z0-9_-])(?:${PROBE_HOSTNAME_CANDIDATES.map((h) => h.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})(?![A-Za-z0-9_-])`,
        'gi'
      )
    : null;

function scrubProbeSurface(raw) {
  let text = String(raw ?? '')
    .replace(PROBE_SECRET_TOKEN_RE, '<REDACTED_SECRET>')
    .replace(/(https?:\/\/)[^/\s?#@]+@/gi, '$1<REDACTED_CREDENTIALS>@')
    .replace(
      /https?:\/\/(?:<REDACTED_CREDENTIALS>@[A-Za-z0-9._-]+|(?:<REDACTED_CREDENTIALS>@)?(?:\[[^\]]+\]|(?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9_-]+(?![A-Za-z0-9._-])|[A-Za-z0-9._-]+\.(?:local|localdomain|lan|internal|intranet|corp|home|box|home\.arpa|ts\.net)))(?::\d+)?(?:\/[^\s"'<>)\],]*)?/gi,
      '<REDACTED_LOCAL_ENDPOINT>'
    )
    .replace(PROBE_PRIVATE_IPV4_RE, '<REDACTED_PRIVATE_IP>')
    .replace(/\/(?:private\/)?(?:tmp|var\/folders|run\/user)\/[A-Za-z0-9._/-]+/g, '<TMP_PATH>')
    .replace(/\/(?:home|Users)\/[A-Za-z0-9._-]+/g, '<HOME_DIR>');
  if (PROBE_HOSTNAME_RE) {
    text = text.replace(PROBE_HOSTNAME_RE, '<HOST>');
  }
  return text;
}

function escapeProbeHtml(raw) {
  return scrubProbeSurface(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/`/g, '&#96;');
}

function resolveRuleInterceptionPlacement(action) {
  switch (action) {
    case SYNTHESIZED_RULE_ACTIONS.EXEMPT_DUPLICATE_WRITE:
    case SYNTHESIZED_RULE_ACTIONS.HOLD_PSEUDO_COMPLETION_LOOP:
    case SYNTHESIZED_RULE_ACTIONS.HOLD_TOOL_PATTERN:
      return 'Pre-Tool Gate (interceptToolCall)';
    case SYNTHESIZED_RULE_ACTIONS.EXEMPT_CLEANUP_DIFF:
    case SYNTHESIZED_RULE_ACTIONS.CREDIT_INLINE_VERIFY:
      return 'Post-Tool Outcome Reconciliation (recordToolOutcome)';
    default:
      return 'Harness Runtime Boundary';
  }
}

/**
 * Read-only SQLite evidence extractor for `grounded_sessions` and `grounded_events`
 * powering the Self-Grounded Trajectory Customization Probe (`arXiv:2612.11660`).
 *
 * @param {object|string} dbOrPath - Open `SqliteDbHandle` or filesystem path to SQLite DB.
 * @param {object} [options={}]
 * @param {number} [options.maxSampleEvents=12]
 */
export function collectGroundedSessionProbeEvidence(
  dbOrPath,
  { maxSampleEvents = 12 } = {}
) {
  const empty = {
    available: false,
    hasEvidence: false,
    sessionCount: 0,
    eventCount: 0,
    decisionCounts: {},
    statusCounts: {},
    aggregateCounters: {},
    notableEvents: []
  };
  if (!dbOrPath) return empty;

  let conn = null;
  let ownsConn = false;
  try {
    if (typeof dbOrPath === 'string') {
      const trimmed = dbOrPath.trim();
      if (!trimmed || trimmed === ':memory:' || !fs.existsSync(trimmed)) {
        return empty;
      }
      conn = openSqliteDb(path.resolve(trimmed), { readOnly: true });
      ownsConn = true;
    } else if (typeof dbOrPath === 'object' && typeof dbOrPath.query === 'function') {
      conn = dbOrPath;
    } else {
      return empty;
    }

    const tables = new Set(
      conn
        .query("SELECT name FROM sqlite_master WHERE type = 'table'")
        .map((r) => String(r.name || ''))
    );
    if (!tables.has('grounded_sessions') || !tables.has('grounded_events')) {
      return empty;
    }

    const sessRow = conn.queryOne(
      `SELECT
         COUNT(*) AS session_count,
         COALESCE(SUM(spin_loops_blocked), 0) AS spin_loops_blocked,
         COALESCE(SUM(duplicate_writes_blocked), 0) AS duplicate_writes_blocked,
         COALESCE(SUM(policy_floor_blocks), 0) AS policy_floor_blocks,
         COALESCE(SUM(output_defects_caught), 0) AS output_defects_caught,
         COALESCE(SUM(auth_drift_holds), 0) AS auth_drift_holds,
         COALESCE(SUM(dart_repairs_applied), 0) AS dart_repairs_applied,
         COALESCE(SUM(verify_nudges_used), 0) AS verify_nudges_used,
         COALESCE(SUM(memoized_reads), 0) AS memoized_reads
       FROM grounded_sessions`
    ) || {};

    const evCountRow = conn.queryOne('SELECT COUNT(*) AS event_count FROM grounded_events') || {};
    const sessionCount = Number(sessRow.session_count || 0);
    const eventCount = Number(evCountRow.event_count || 0);

    const decisionCounts = {};
    for (const r of conn.query(
      'SELECT decision, COUNT(*) AS cnt FROM grounded_events GROUP BY decision ORDER BY cnt DESC'
    )) {
      const key = String(r.decision || 'UNKNOWN');
      decisionCounts[key] = Number(r.cnt || 0);
    }

    const statusCounts = {};
    for (const r of conn.query(
      'SELECT status, COUNT(*) AS cnt FROM grounded_events GROUP BY status ORDER BY cnt DESC'
    )) {
      const key = String(r.status || 'UNKNOWN');
      statusCounts[key] = Number(r.cnt || 0);
    }

    const cap = clampBoundedPositiveInt(maxSampleEvents ?? 12, 12, 50);
    const rawEvents = conn.query(
      `SELECT step, tool_name, decision, status, issues_json, result_preview
       FROM grounded_events
       ORDER BY CASE WHEN decision IS NOT 'ALLOW' OR status IS NOT 'COMMITTED' THEN 0 ELSE 1 END,
                created_at_ms DESC, rowid DESC
       LIMIT ?`,
      [cap]
    );

    const notableEvents = rawEvents.map((ev) => ({
      step: Number(ev.step || 0),
      toolName: scrubProbeSurface(String(ev.tool_name || '')).slice(0, 80),
      decision: String(ev.decision || ''),
      status: String(ev.status || ''),
      issuesPreview: scrubProbeSurface(String(ev.issues_json || '[]')).slice(0, 180),
      resultPreview: scrubProbeSurface(String(ev.result_preview || '')).slice(0, 180)
    }));

    return {
      available: true,
      hasEvidence: sessionCount > 0 || eventCount > 0,
      sessionCount,
      eventCount,
      decisionCounts,
      statusCounts,
      aggregateCounters: {
        spinLoopsBlocked: Number(sessRow.spin_loops_blocked || 0),
        duplicateWritesBlocked: Number(sessRow.duplicate_writes_blocked || 0),
        policyFloorBlocks: Number(sessRow.policy_floor_blocks || 0),
        outputDefectsCaught: Number(sessRow.output_defects_caught || 0),
        authDriftHolds: Number(sessRow.auth_drift_holds || 0),
        dartRepairsApplied: Number(sessRow.dart_repairs_applied || 0),
        verifyNudgesUsed: Number(sessRow.verify_nudges_used || 0),
        memoizedReads: Number(sessRow.memoized_reads || 0)
      },
      notableEvents
    };
  } catch {
    return empty;
  } finally {
    if (ownsConn && conn && typeof conn.close === 'function') {
      conn.close();
    }
  }
}

/**
 * Render a self-contained, zero-CDN, XSS-safe local HTML Self-Grounded Probe
 * (`arXiv:2612.11660`, Stage-3 Defended):
 *   - Populates ONLY interaction design-space dimensions backed by genuine empirical
 *     evidence in the supplied trajectory/evolution report and optional SQLite session log.
 *   - Explicitly records skipped empty dimensions rather than fabricating placeholder panels.
 *   - Computes concrete pipeline design gaps (`uncoveredFailureModes`, `unexercisedAcceptedRuleIds`,
 *     `summaryOnlyEpisodeBlindSpot`) to make rule-mining trade-offs legible.
 *
 * @param {object} evolutionReport - Envelope (`{ ok, data }`) or raw `data` from `evolveRulesFromTraces`.
 * @param {object} [options={}]
 * @param {object|null} [options.sessionEvidence=null]
 * @param {string} [options.title='Self-Grounded Trajectory Customization Probe']
 */
export function renderTrajectoryCustomizationProbeHtml(
  evolutionReport = {},
  {
    sessionEvidence = null,
    title = 'Self-Grounded Trajectory Customization Probe'
  } = {}
) {
  const payload =
    evolutionReport && typeof evolutionReport === 'object' && evolutionReport.data
      ? evolutionReport.data
      : evolutionReport || {};
  const mining = payload.mining || {};
  const teacher = payload.teacher || {};
  const failureTaxonomy =
    mining.failureTaxonomy && typeof mining.failureTaxonomy === 'object'
      ? mining.failureTaxonomy
      : {};
  const minedSamples = Array.isArray(mining.minedSamples) ? mining.minedSamples : [];
  const acceptedRules = Array.isArray(payload.acceptedRules) ? payload.acceptedRules : [];
  const rejectedRules = Array.isArray(payload.rejectedRules) ? payload.rejectedRules : [];
  const prunedUnusedRules = Array.isArray(payload.prunedUnusedRules)
    ? payload.prunedUnusedRules
    : [];

  const taxonomyEntries = Object.entries(failureTaxonomy).filter(
    ([, info]) => info && Number(info.count || 0) > 0
  );
  const samplesWithStepCommands = minedSamples.filter(
    (s) => Array.isArray(s?.tail_commands) && s.tail_commands.length > 0
  );
  const hasIdleWindowTelemetry =
    prunedUnusedRules.length > 0
    || acceptedRules.some((r) => typeof r?.trailingIdleWindows === 'number');
  const hasSessionDbEvidence = Boolean(sessionEvidence && sessionEvidence.hasEvidence === true);

  const coveredModes = new Set(
    acceptedRules.map((r) => String(r?.targetFailureMode || '').trim()).filter(Boolean)
  );
  const uncoveredFailureModes = taxonomyEntries
    .map(([mode]) => mode)
    .filter((mode) => !coveredModes.has(mode));
  const unexercisedAcceptedRuleIds = acceptedRules
    .filter((r) => Number(r?.truePositiveHits || 0) === 0)
    .map((r) => String(r.id || 'UNKNOWN'));
  const summaryOnlyEpisodeBlindSpot =
    Number(mining.totalEpisodes || 0) > 0 && Number(mining.hydratedTrajFiles || 0) === 0 && samplesWithStepCommands.length === 0;

  const designGapsRevealed = {
    uncoveredFailureModes,
    unexercisedAcceptedRuleIds,
    summaryOnlyEpisodeBlindSpot
  };

  const candidateDimensions = [
    {
      id: 'D1_FAILURE_TAXONOMY',
      layer: 'Layer 1 · Trigger & Evidence Selection',
      name: 'Empirical Failure Mode Clustering',
      hasEvidence: taxonomyEntries.length > 0,
      skipReason: 'No failed or suboptimal episodes present in trace corpus.',
      renderHtml: () => {
        const rowsHtml = taxonomyEntries
          .sort((a, b) => Number(b[1].count || 0) - Number(a[1].count || 0))
          .map(([mode, info]) => {
            const covered = coveredModes.has(mode);
            const avgTurns =
              info.count > 0 ? (Number(info.totalTurns || 0) / Number(info.count)).toFixed(1) : '0.0';
            const examples = Array.isArray(info.exampleTasks)
              ? info.exampleTasks.map((t) => escapeProbeHtml(t)).join(', ')
              : '';
            return `<tr>
              <td><code>${escapeProbeHtml(mode)}</code></td>
              <td>${Number(info.count || 0)}</td>
              <td>${escapeProbeHtml(avgTurns)}</td>
              <td>${Number(info.maxPatchLines || 0)}</td>
              <td><span class="badge ${covered ? 'badge-ok' : 'badge-warn'}">${covered ? 'RULE_COVERED' : 'UNCOVERED_GAP'}</span></td>
              <td class="mono-sm">${examples}</td>
            </tr>`;
          })
          .join('\n');
        return `<p class="dim-rationale">Grounded in <strong>${Number(mining.failedEpisodes || 0)}</strong> failed/suboptimal episode(s) vs. <strong>${Number(mining.cleanPassEpisodes || 0)}</strong> clean pass(es). Modes marked <code>UNCOVERED_GAP</code> occur in lived traces without a dedicated accepted rule.</p>
        <div class="table-wrap"><table>
          <thead><tr><th>Failure Mode</th><th>Episodes</th><th>Avg Turns</th><th>Max Patch Lines</th><th>Rule Coverage</th><th>Sample Episode IDs</th></tr></thead>
          <tbody>${rowsHtml}</tbody>
        </table></div>`;
      }
    },
    {
      id: 'D2_TRAJECTORY_STEP_ANCHORS',
      layer: 'Layer 2 · Trajectory Representation',
      name: 'Step-Level Tail Command Evidence',
      hasEvidence: samplesWithStepCommands.length > 0,
      skipReason: 'Skipped: zero step-level .traj.json or inline command traces hydrated (summary-only JSONL rows).',
      renderHtml: () => {
        const cards = samplesWithStepCommands
          .slice(0, 6)
          .map((sample) => {
            const cmds = sample.tail_commands
              .map(
                (c) =>
                  `<li><code>${escapeProbeHtml(c.command)}</code> <span class="muted">(rc=${escapeProbeHtml(String(c.returncode ?? '?'))})</span>${c.outputPreview ? `<div class="out-preview">${escapeProbeHtml(c.outputPreview)}</div>` : ''}</li>`
              )
              .join('');
            return `<div class="sample-card">
              <div class="sample-head"><strong>${escapeProbeHtml(sample.config || '?')}:${escapeProbeHtml(sample.task_id || 'episode')}</strong> · exit=<code>${escapeProbeHtml(sample.exit_status || 'unknown')}</code> · turns=${Number(sample.turns || 0)} · modes=${escapeProbeHtml((sample.modes || []).join(', '))}</div>
              <ul class="cmd-list">${cmds}</ul>
            </div>`;
          })
          .join('\n');
        return `<p class="dim-rationale">Concrete tail shell commands preceding failure or block events, anchoring rule regex specificity against real agent behavior.</p><div class="sample-grid">${cards}</div>`;
      }
    },
    {
      id: 'D3_ACTION_GRANULARITY_AND_PLACEMENT',
      layer: 'Layer 3 · Artifact Form & Runtime Placement',
      name: 'Verified Harness Rules vs. Interception Hook Placement',
      hasEvidence: acceptedRules.length > 0,
      skipReason: 'Skipped: zero accepted rules in evolution output.',
      renderHtml: () => {
        const rows = acceptedRules
          .map((rule) => {
            const tp = Number(rule.truePositiveHits || 0);
            const ep = Number(rule.targetedFailureEpisodes || 0);
            const exercised = tp > 0;
            return `<tr>
              <td><code>${escapeProbeHtml(rule.id)}</code></td>
              <td><code>${escapeProbeHtml(rule.action)}</code></td>
              <td>${escapeProbeHtml(resolveRuleInterceptionPlacement(rule.action))}</td>
              <td><code>${escapeProbeHtml(rule.targetFailureMode || 'GENERAL')}</code></td>
              <td><span class="badge ${exercised ? 'badge-ok' : 'badge-neutral'}">tp=${tp}</span> <span class="badge badge-neutral">targeted=${ep}</span></td>
              <td class="mono-sm"><code>${escapeProbeHtml(rule.commandRegex)}</code><div class="muted">${escapeProbeHtml(rule.rationale || '')}</div></td>
            </tr>`;
          })
          .join('\n');
        return `<p class="dim-rationale">Contrasts deterministic runtime enforcement hooks (pre-tool <code>interceptToolCall</code> vs. post-tool <code>recordToolOutcome</code>) rather than passive prompt advice, and flags rules with zero empirical hits on this corpus.</p>
        <div class="table-wrap"><table>
          <thead><tr><th>Rule ID</th><th>Action Primitive</th><th>Hook Placement</th><th>Target Mode</th><th>Corpus Hits</th><th>Bounded Regex &amp; Rationale</th></tr></thead>
          <tbody>${rows}</tbody>
        </table></div>`;
      }
    },
    {
      id: 'D4_HOLDOUT_SAFETY_AND_FLOOR_BOUNDARY',
      layer: 'Layer 4 · Verification & Trust Gate',
      name: 'Holdout False-Positive & Frozen Policy-Floor Quarantines',
      hasEvidence: rejectedRules.length > 0,
      skipReason: 'Skipped: zero candidate rules were quarantined/rejected in this run.',
      renderHtml: () => {
        const rows = rejectedRules
          .map((rej) => {
            const fpList = Array.isArray(rej.falsePositiveExamples) && rej.falsePositiveExamples.length > 0
              ? `<div class="out-preview">Collided clean commands: ${rej.falsePositiveExamples.map((ex) => `<code>${escapeProbeHtml(ex)}</code>`).join(', ')}</div>`
              : '';
            return `<tr>
              <td><code>${escapeProbeHtml(rej.id)}</code></td>
              <td><code>${escapeProbeHtml(rej.action || '')}</code></td>
              <td><span class="badge badge-err">${escapeProbeHtml(rej.status)}</span></td>
              <td>${escapeProbeHtml(rej.reason || '')}${fpList}</td>
            </tr>`;
          })
          .join('\n');
        return `<p class="dim-rationale">Demonstrates why candidate rules were quarantined before deployment: any match against clean passing trajectories or <code>createFrozenPolicyFloor</code> destructive commands is deterministically rejected.</p>
        <div class="table-wrap"><table>
          <thead><tr><th>Candidate ID</th><th>Action</th><th>Rejection Verdict</th><th>Empirical Collision / Reason</th></tr></thead>
          <tbody>${rows}</tbody>
        </table></div>`;
      }
    },
    {
      id: 'D5_TEACHER_SYNTHESIS_PROVENANCE',
      layer: 'Layer 5 · Human-AI Synthesis Initiative',
      name: 'Teacher LLM Proposal Provenance',
      hasEvidence: teacher.invoked === true,
      skipReason: 'Skipped: Teacher LLM synthesis (--teacher) was not invoked; deterministic seed/extra rules evaluated only.',
      renderHtml: () => `<p class="dim-rationale">Teacher model <code>${escapeProbeHtml(teacher.model || 'unknown')}</code> status: <strong>${teacher.ok ? 'SUCCEEDED' : 'FAILED'}</strong> · proposed <strong>${Number(teacher.proposedCount || 0)}</strong> candidate rule(s)${teacher.error ? ` · error: <code>${escapeProbeHtml(teacher.error)}</code>` : ''}.</p>`
    },
    {
      id: 'D6_TEMPORAL_DECAY_AND_PRUNING',
      layer: 'Layer 6 · Lifecycle & Rule Deletion',
      name: 'Multi-Window Idle Rule Decay (arXiv:2611.28244)',
      hasEvidence: hasIdleWindowTelemetry,
      skipReason: 'Skipped: multi-window trajectory decay history not supplied.',
      renderHtml: () => {
        const prunedItems = prunedUnusedRules
          .map(
            (r) =>
              `<li><code>${escapeProbeHtml(r.id)}</code> (<code>${escapeProbeHtml(r.action)}</code>) — pruned after <strong>${Number(r.trailingIdleWindows || 0)}</strong> consecutive idle windows (<code>${escapeProbeHtml(r.status || 'PRUNED')}</code>)</li>`
          )
          .join('');
        const activeWindowItems = acceptedRules
          .filter((r) => typeof r?.trailingIdleWindows === 'number')
          .map(
            (r) =>
              `<li><code>${escapeProbeHtml(r.id)}</code> — retained (trailing idle windows: <strong>${Number(r.trailingIdleWindows)}</strong>)</li>`
          )
          .join('');
        return `<p class="dim-rationale">Prevents unbounded rule bloat by retiring evolved rules that match zero commands across consecutive trajectory windows.</p>
        <ul class="cmd-list">${prunedItems}${activeWindowItems}</ul>`;
      }
    },
    {
      id: 'D7_LIVE_SESSION_INTERCEPTION_LOG',
      layer: 'Layer 7 · Live Runtime Session Telemetry',
      name: 'SQLite grounded_events Interception & Contract Outcomes',
      hasEvidence: hasSessionDbEvidence,
      skipReason: 'Skipped: SQLite session database not supplied or contains 0 recorded sessions/events.',
      renderHtml: () => {
        const decBadges = Object.entries(sessionEvidence.decisionCounts || {})
          .map(([k, v]) => `<span class="badge badge-neutral">${escapeProbeHtml(k)}: ${Number(v)}</span>`)
          .join(' ');
        const stBadges = Object.entries(sessionEvidence.statusCounts || {})
          .map(([k, v]) => `<span class="badge badge-neutral">${escapeProbeHtml(k)}: ${Number(v)}</span>`)
          .join(' ');
        const evRows = (sessionEvidence.notableEvents || [])
          .map(
            (ev) => `<tr>
              <td>${Number(ev.step)}</td>
              <td><code>${escapeProbeHtml(ev.toolName)}</code></td>
              <td><code>${escapeProbeHtml(ev.decision)}</code></td>
              <td><code>${escapeProbeHtml(ev.status)}</code></td>
              <td class="mono-sm">${escapeProbeHtml(ev.resultPreview || ev.issuesPreview)}</td>
            </tr>`
          )
          .join('\n');
        return `<p class="dim-rationale">Grounded in <strong>${Number(sessionEvidence.sessionCount)}</strong> SQLite session(s) and <strong>${Number(sessionEvidence.eventCount)}</strong> intercepted tool event(s).</p>
        <div class="kpi-strip">${decBadges} ${stBadges}</div>
        ${evRows ? `<div class="table-wrap"><table><thead><tr><th>Step</th><th>Tool</th><th>Decision</th><th>Status</th><th>Outcome / Defect Preview</th></tr></thead><tbody>${evRows}</tbody></table></div>` : ''}`;
      }
    }
  ];

  const populated = candidateDimensions.filter((d) => d.hasEvidence);
  const skipped = candidateDimensions.filter((d) => !d.hasEvidence);
  const populatedDimensions = populated.map((d) => d.id);
  const skippedEmptyDimensions = skipped.map((d) => ({ id: d.id, reason: d.skipReason }));

  const gapBullets = [];
  if (uncoveredFailureModes.length > 0) {
    gapBullets.push(
      `<li><strong>Uncovered Empirical Failure Modes (${uncoveredFailureModes.length}):</strong> ${uncoveredFailureModes.map((m) => `<code>${escapeProbeHtml(m)}</code>`).join(', ')} appear in failed episodes without an accepted rule targeting them.</li>`
    );
  }
  if (unexercisedAcceptedRuleIds.length > 0) {
    gapBullets.push(
      `<li><strong>Unexercised Accepted Rules on Current Slice (${unexercisedAcceptedRuleIds.length}):</strong> ${unexercisedAcceptedRuleIds.map((id) => `<code>${escapeProbeHtml(id)}</code>`).join(', ')} passed holdout safety (0 FP) but recorded 0 matches on this trace slice.</li>`
    );
  }
  if (summaryOnlyEpisodeBlindSpot) {
    gapBullets.push(
      '<li><strong>Summary-Only Trace Granularity Gap:</strong> Episodes were mined from graded summary JSONL without hydrated step-level <code>.traj.json</code> shell histories, limiting command-regex synthesis to status/blocked_reason taxonomy.</li>'
    );
  }
  if (gapBullets.length === 0) {
    if (taxonomyEntries.length > 0 && samplesWithStepCommands.length > 0) {
      gapBullets.push(
        '<li>All observed failure modes in this slice are covered by active holdout-verified rules with step-level command evidence.</li>'
      );
    } else {
      gapBullets.push(
        '<li><strong>Insufficient Empirical Evidence:</strong> No failure taxonomy entries with step-level command evidence were present in this slice; supply failed trajectories to evaluate rule coverage.</li>'
      );
    }
  }

  const dimensionPanelsHtml = populated
    .map(
      (d) => `<section class="panel" data-dim-id="${escapeProbeHtml(d.id)}">
        <div class="panel-header">
          <span class="layer-tag">${escapeProbeHtml(d.layer)}</span>
          <h2>${escapeProbeHtml(d.name)}</h2>
        </div>
        ${d.renderHtml()}
      </section>`
    )
    .join('\n');

  const skippedListHtml = skipped
    .map(
      (d) =>
        `<li><code>${escapeProbeHtml(d.id)}</code> — ${escapeProbeHtml(d.skipReason)}</li>`
    )
    .join('\n');

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeProbeHtml(title)}</title>
  <style>
    :root {
      --bg: #0b1020;
      --panel: #131a2e;
      --border: #253154;
      --text: #e6ecff;
      --muted: #95a3c9;
      --accent: #5eead4;
      --ok: #22c55e;
      --warn: #f59e0b;
      --err: #ef4444;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px 16px 48px;
      background: var(--bg);
      color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      line-height: 1.5;
    }
    .container { max-width: 1180px; margin: 0 auto; }
    header {
      border: 1px solid var(--border);
      background: var(--panel);
      border-radius: 12px;
      padding: 20px;
      margin-bottom: 18px;
    }
    h1 { margin: 0 0 6px; font-size: 1.35rem; color: var(--accent); }
    h2 { margin: 4px 0 0; font-size: 1.08rem; }
    .subtitle { margin: 0; color: var(--muted); font-size: 0.9rem; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 10px;
      margin-top: 14px;
    }
    .kpi-box {
      background: rgba(255,255,255,0.03);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
    }
    .kpi-val { font-size: 1.25rem; font-weight: 700; color: var(--accent); }
    .kpi-lbl { font-size: 0.78rem; color: var(--muted); }
    .filter-bar {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin-bottom: 16px;
      align-items: center;
    }
    .filter-input {
      flex: 1 1 240px;
      background: var(--panel);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 8px 12px;
      font-size: 0.9rem;
    }
    .panel {
      border: 1px solid var(--border);
      background: var(--panel);
      border-radius: 12px;
      padding: 18px;
      margin-bottom: 16px;
    }
    .panel-gaps { border-color: rgba(245, 158, 11, 0.55); }
    .layer-tag {
      display: inline-block;
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--accent);
    }
    .dim-rationale { color: var(--muted); font-size: 0.9rem; margin: 10px 0 12px; }
    .table-wrap { width: 100%; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td {
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }
    th { color: var(--muted); font-weight: 600; white-space: nowrap; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.82rem;
      background: rgba(255,255,255,0.06);
      padding: 1px 5px;
      border-radius: 4px;
      word-break: break-word;
    }
    .mono-sm { font-size: 0.82rem; max-width: 440px; word-break: break-word; }
    .muted { color: var(--muted); font-size: 0.8rem; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 600;
      white-space: nowrap;
    }
    .badge-ok { background: rgba(34, 197, 94, 0.16); color: #86efac; }
    .badge-warn { background: rgba(245, 158, 11, 0.18); color: #fcd34d; }
    .badge-err { background: rgba(239, 68, 68, 0.18); color: #fca5a5; }
    .badge-neutral { background: rgba(149, 163, 201, 0.16); color: var(--text); }
    .kpi-strip { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
    .sample-grid { display: grid; grid-template-columns: 1fr; gap: 10px; }
    .sample-card {
      background: rgba(255,255,255,0.025);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 10px 12px;
    }
    .sample-head { font-size: 0.85rem; margin-bottom: 6px; }
    .cmd-list { margin: 0; padding-left: 18px; font-size: 0.84rem; }
    .cmd-list li { margin-bottom: 6px; }
    .out-preview {
      margin-top: 4px;
      padding: 4px 8px;
      background: rgba(0,0,0,0.28);
      border-left: 2px solid var(--accent);
      color: var(--muted);
      font-family: ui-monospace, monospace;
      font-size: 0.78rem;
      word-break: break-word;
    }
    details summary { cursor: pointer; color: var(--muted); font-size: 0.88rem; }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>${escapeProbeHtml(title)}</h1>
      <p class="subtitle">Self-grounded trajectory rule-mining legibility probe (arXiv:2612.11660 · Stage-3 Defended: populates strictly evidence-backed dimensions, zero mock panels; evaluates design legibility, not accuracy gain).</p>
      <div class="kpi-grid">
        <div class="kpi-box"><div class="kpi-val">${Number(mining.totalEpisodes || 0)}</div><div class="kpi-lbl">Mined Episodes (${Number(mining.cleanPassEpisodes || 0)} clean / ${Number(mining.failedEpisodes || 0)} failed)</div></div>
        <div class="kpi-box"><div class="kpi-val">${populatedDimensions.length} / ${candidateDimensions.length}</div><div class="kpi-lbl">Evidence-Backed Dimensions Rendered</div></div>
        <div class="kpi-box"><div class="kpi-val">${acceptedRules.length}</div><div class="kpi-lbl">Holdout-Verified Rules (0 FP)</div></div>
        <div class="kpi-box"><div class="kpi-val">${rejectedRules.length}</div><div class="kpi-lbl">Quarantined Candidate Rules</div></div>
      </div>
    </header>

    <section class="panel panel-gaps">
      <div class="panel-header">
        <span class="layer-tag">Diagnostic Synthesis</span>
        <h2>Pipeline Design Gaps Revealed by Lived Traces</h2>
      </div>
      <ul class="cmd-list">${gapBullets.join('\n')}</ul>
    </section>

    <div class="filter-bar">
      <input id="probeFilter" class="filter-input" type="search" placeholder="Filter rules, failure modes, or command evidence..." aria-label="Filter probe evidence" />
    </div>

    <main id="probePanels">
      ${dimensionPanelsHtml || '<section class="panel"><p class="muted">No empirical dimensions had non-empty trace evidence.</p></section>'}
    </main>

    ${skipped.length > 0 ? `<section class="panel"><details><summary>Omitted Unpopulated Dimensions (${skipped.length} skipped — zero empty panels forced)</summary><ul class="cmd-list" style="margin-top:10px">${skippedListHtml}</ul></details></section>` : ''}
  </div>
  <script>
    (function () {
      var input = document.getElementById('probeFilter');
      if (!input) return;
      input.addEventListener('input', function () {
        var q = String(input.value || '').trim().toLowerCase();
        var rows = document.querySelectorAll('#probePanels tbody tr, #probePanels .sample-card');
        for (var i = 0; i < rows.length; i++) {
          var text = String(rows[i].textContent || '').toLowerCase();
          rows[i].style.display = !q || text.indexOf(q) !== -1 ? '' : 'none';
        }
      });
    })();
  </script>
</body>
</html>`;

  return {
    html,
    populatedDimensions,
    skippedEmptyDimensions,
    designGapsRevealed
  };
}
