// CLAUDE SAYS: Display structures built from the skeleton diff. Addresses stay numbers until shown.
export type DiffFragBoth = [orig_addr: number, instruction: string, recomp_addr: number];
export type DiffFragSingle = [addr: number, instruction: string];

export interface MatchingOrMismatchingBlock {
  both?: DiffFragBoth[];
  orig?: DiffFragSingle[];
  recomp?: DiffFragSingle[];
}

export type UnifiedDiffGroup = [slug: string, groups: MatchingOrMismatchingBlock[]];

export type DiffTag = 'equal' | 'delete' | 'insert' | 'replace';
export type DiffOpcode = [tag: DiffTag, i1: number, i2: number, j1: number, j2: number];

// CLAUDE SAYS: Version 2 report diff. Empty lists are left out of the serialized report.
export interface SkeletonDiff {
  codes?: DiffOpcode[];
  // CLAUDE SAYS: Distance from each instruction to the next one. The first instruction is at the entity address.
  orig_deltas?: number[];
  recomp_deltas?: number[];
  // CLAUDE SAYS: Empty string where the text was left out.
  orig_text?: string[];
  recomp_text?: string[];
  // CLAUDE SAYS: Number of equal instructions with text around each change. Not present if all text is included.
  context?: number;
}

export interface ReccmpReportEntity {
  address: number;
  matching: number;
  name: string;
  type: number;
  recomp?: number;
  size?: number;
  recomp_size?: number;
  effective?: boolean;
  stub?: boolean;
  library?: boolean;
  diff?: SkeletonDiff;
}

// Not using "keyof ReccmpReportEntity" because that includes optional props.
export type ColumnNames = 'address' | 'matching' | 'name' | 'recomp';

export interface ReccmpSerializedReport {
  data: ReccmpReportEntity[];
  file: string;
  format: number;
  timestamp: number;
  function_count?: number;
  // CLAUDE SAYS: Created by reccmp-aggregate. The recomp addresses are all zero.
  aggregate?: boolean;
}

export interface ReccmpProgressCounters {
  implementedCount: number;
  functionCount: number;
  // Percentages in the range [0, 100].
  implemented: number;
  accuracy: number;
  progress: number;
}

export interface ReccmpInternalState {
  results: ReccmpReportEntity[];

  // Results split into subarrays according to the pageSize.
  pages: ReccmpReportEntity[][];

  // Sort column and direction
  sortCol: ColumnNames;
  sortDesc: boolean;

  // Query text and which fields to search.
  query: string;
  filterType: number;

  // Row filtering
  hidePerfect: boolean;
  hideStub: boolean;

  // Column hiding
  showRecomp: boolean;

  // Rows with detail row (keyed by address)
  expanded: Set<number>;

  // Paging. Numbers are 0-based. Display components add 1 to both for.
  currentPage: ReccmpReportEntity[];
  pageNumber: number;
  maxPageNumber: number;
  pageSize: number;
}

export type InternalStateCallback = (state: ReccmpInternalState) => void;
