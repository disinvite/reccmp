/**
 * @import {
 *   DiffOpcode,
 *   MatchingOrMismatchingBlock,
 *   ReccmpReportEntity,
 *   UnifiedDiffGroup,
 * } from "./types"
 */

import { EntityType } from './globals';

// reccmp-pack-begin

/** CLAUDE SAYS: Number of equal instructions shown before and after each change. */
const DEFAULT_CONTEXT_LINES = 10;

/**
 * @param {number} addr
 * @returns {string}
 */
function formatAddress(addr) {
  return `0x${addr.toString(16)}`;
}

/**
 * CLAUDE SAYS: Rebuild instruction addresses from the deltas in a version 2 report.
 * @param {number[]} deltas
 * @param {number} base
 * @returns {number[]}
 */
function addrsFromDeltas(deltas, base) {
  let addr = base;
  return deltas.map((delta) => {
    const current = addr;
    addr += delta;
    return current;
  });
}

/**
 * CLAUDE SAYS: Port of `get_grouped_opcodes` from Python's difflib.
 * Split the opcodes into groups with up to `n` equal instructions around each change.
 * @param {DiffOpcode[]} input
 * @param {number} n
 * @returns {DiffOpcode[][]}
 */
function getGroupedOpcodes(input, n) {
  /** @type {DiffOpcode[]} */
  const codes = input.length > 0 ? input.map((c) => [...c]) : [['equal', 0, 1, 0, 1]];

  // CLAUDE SAYS: Fixup leading and trailing groups if they show no changes.
  if (codes[0][0] === 'equal') {
    const [tag, i1, i2, j1, j2] = codes[0];
    codes[0] = [tag, Math.max(i1, i2 - n), i2, Math.max(j1, j2 - n), j2];
  }

  const lastIndex = codes.length - 1;
  if (codes[lastIndex][0] === 'equal') {
    const [tag, i1, i2, j1, j2] = codes[lastIndex];
    codes[lastIndex] = [tag, i1, Math.min(i2, i1 + n), j1, Math.min(j2, j1 + n)];
  }

  const nn = n + n;
  /** @type {DiffOpcode[][]} */
  const output = [];
  /** @type {DiffOpcode[]} */
  let group = [];

  for (const [tag, i1In, i2, j1In, j2] of codes) {
    let i1 = i1In;
    let j1 = j1In;

    // CLAUDE SAYS: End the current group and start a new one whenever
    // there is a large range with no changes.
    if (tag === 'equal' && i2 - i1 > nn) {
      group.push([tag, i1, Math.min(i2, i1 + n), j1, Math.min(j2, j1 + n)]);
      output.push(group);
      group = [];
      i1 = Math.max(i1, i2 - n);
      j1 = Math.max(j1, j2 - n);
    }
    group.push([tag, i1, i2, j1, j2]);
  }

  if (group.length > 0 && !(group.length === 1 && group[0][0] === 'equal')) {
    output.push(group);
  }

  return output;
}

/**
 * CLAUDE SAYS: Create the grouped diff for display from the entity's skeleton diff.
 * Vtables show every row. Functions show up to 10 equal instructions around each change,
 * limited by the context included in the report.
 * @param {ReccmpReportEntity} row
 * @returns {UnifiedDiffGroup[]}
 */
function getDisplayGroups(row) {
  if (row.diff === undefined) {
    return [];
  }

  const { codes = [], orig_deltas = [], recomp_deltas = [], orig_text = [], recomp_text = [], context } = row.diff;

  const origAddrs = addrsFromDeltas(orig_deltas, row.address);
  const recompAddrs = addrsFromDeltas(recomp_deltas, row.recomp ?? 0);

  // CLAUDE SAYS: A complete vtable diff is shown without grouping.
  const grouped = row.type !== EntityType.VTABLE || context !== undefined;
  const n = Math.min(DEFAULT_CONTEXT_LINES, context ?? Number.POSITIVE_INFINITY);
  const opcodeGroups = grouped ? getGroupedOpcodes(codes, n) : [codes];

  /** @type {UnifiedDiffGroup[]} */
  const output = [];

  for (const group of opcodeGroups) {
    if (group.length === 0) {
      continue;
    }

    /** @type {MatchingOrMismatchingBlock[]} */
    const blocks = [];
    /** @type {number[]} */
    const origSeen = [];
    /** @type {number[]} */
    const recompSeen = [];

    for (const [tag, i1, i2, j1, j2] of group) {
      origSeen.push(...origAddrs.slice(i1, i2));
      recompSeen.push(...recompAddrs.slice(j1, j2));

      if (tag === 'equal') {
        // CLAUDE SAYS: Prefer recomp over orig instruction because it may have more information (e.g. source code line)
        blocks.push({
          both: origAddrs.slice(i1, i2).map((addr, k) => [addr, recomp_text[j1 + k], recompAddrs[j1 + k]]),
        });
      } else {
        blocks.push({
          orig: origAddrs.slice(i1, i2).map((addr, k) => [addr, orig_text[i1 + k]]),
          recomp: recompAddrs.slice(j1, j2).map((addr, k) => [addr, recomp_text[j1 + k]]),
        });
      }
    }

    const first = group[0];
    const last = group[group.length - 1];
    const origRange = Math.min(last[2], origAddrs.length) - first[1];
    const recompRange = Math.min(last[4], recompAddrs.length) - first[3];
    const origFirst = origSeen.length > 0 ? formatAddress(Math.min(...origSeen)) : '0';
    const recompFirst = recompSeen.length > 0 ? formatAddress(Math.min(...recompSeen)) : '0';
    const slug = `@@ -${origFirst},${origRange} +${recompFirst},${recompRange} @@`;

    output.push([slug, blocks]);
  }

  return output;
}

/**
 * CLAUDE SAYS: Number of changed blocks in the entity's diff.
 * @param {ReccmpReportEntity} row
 * @returns {number}
 */
function countDiffBlocks(row) {
  const { codes = [] } = row.diff ?? {};
  return codes.filter(([tag]) => tag !== 'equal').length;
}

/**
 * CLAUDE SAYS: Does any instruction text in the diff contain the query?
 * @param {ReccmpReportEntity} row
 * @param {string} query Lowercase search text.
 * @param {boolean} includeEqual Also search equal (context) instructions.
 * @returns {boolean}
 */
function diffTextIncludes(row, query, includeEqual) {
  if (row.diff === undefined) {
    return false;
  }

  const { codes = [], orig_text = [], recomp_text = [] } = row.diff;

  /** @param {string[]} lines */
  const anyMatch = (lines) => lines.some((line) => line.toLowerCase().trim().includes(query));

  for (const [tag, i1, i2, j1, j2] of codes) {
    if (tag === 'equal' && !includeEqual) {
      continue;
    }

    if (anyMatch(orig_text.slice(i1, i2)) || anyMatch(recomp_text.slice(j1, j2))) {
      return true;
    }
  }

  return false;
}

// reccmp-pack-end

export { addrsFromDeltas, countDiffBlocks, diffTextIncludes, formatAddress, getDisplayGroups, getGroupedOpcodes };
