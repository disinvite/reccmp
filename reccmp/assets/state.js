/**
 * @import {
 *   ColumnNames,
 *   ReccmpReportEntity,
 *   ReccmpInternalState,
 * } from "./types"
 */

import { diffTextIncludes, formatAddress } from './diff';

// reccmp-pack-begin
/**
 * Special internal values to ensure this sort order for matching column:
 * 1. Stub
 * 2. Any match percentage [0.0, 1.0)
 * 3. Effective match
 * 4. Actual 100% match
 * @param {ReccmpReportEntity} row
 * @returns {number}
 */
function getRowSortValue(row) {
  // Stubs appear at the bottom, below even a 0% match.
  if ('stub' in row) {
    return -1;
  }

  // An effective match sorts near the top
  // but under a non-effective match.
  if ('effective' in row) {
    return 1.0;
  }

  // Boost non-effective match so they appear at the top.
  if (row.matching === 1.0) {
    return 1000;
  }

  return row.matching;
}

/**
 * @param {Object} args
 * @param {ColumnNames} args.sortCol
 * @param {boolean} args.sortDesc
 * @returns {(x: ReccmpReportEntity, y: ReccmpReportEntity) => number}
 */
function createSortFunction({ sortCol, sortDesc }) {
  /**
   * @param {ReccmpReportEntity} rowA
   * @param {ReccmpReportEntity} rowB
   * @returns {number}
   */
  return (rowA, rowB) => {
    // CLAUDE SAYS: An entity without a recomp address sorts before any address.
    const valA = sortCol === 'matching' ? getRowSortValue(rowA) : (rowA[sortCol] ?? -1);
    const valB = sortCol === 'matching' ? getRowSortValue(rowB) : (rowB[sortCol] ?? -1);

    if (valA > valB) {
      return sortDesc ? -1 : 1;
    } else if (valA < valB) {
      return sortDesc ? 1 : -1;
    }

    return 0;
  };
}

/**
 * @param {Object} args
 * @param {boolean} args.hidePerfect
 * @param {boolean} args.hideStub
 * @param {string} args.query
 * @param {number} args.filterType
 * @returns {(row: ReccmpReportEntity) => boolean}
 */
function createFilterFunction({ hidePerfect, hideStub, query, filterType }) {
  const queryNormalized = query.toLowerCase().trim();

  /**
   * @param {ReccmpReportEntity} row
   * @returns {boolean}
   */
  return (row) => {
    // Destructuring sets defaults for optional values from this object.
    const { effective = false, stub = false, name, address, matching } = row;

    if (hidePerfect && (effective || matching >= 1)) {
      return false;
    }

    if (hideStub && stub) {
      return false;
    }

    if (queryNormalized === '') {
      return true;
    }

    // Name/addr search
    if (filterType === 1) {
      return formatAddress(address).includes(queryNormalized) || name.toLowerCase().includes(queryNormalized);
    }

    // CLAUDE SAYS: Search disassembly. Type 2 includes equal (context) instructions.
    return diffTextIncludes(row, queryNormalized, filterType === 2);
  };
}

/**
 * @param {ReccmpReportEntity[]} input
 * @param {number} chunkSize
 * @returns {ReccmpReportEntity[][]}
 */
function batched(input, chunkSize) {
  /**
   * @template T
   * @generator
   * @param {Array<T>} arr
   * @param {number} n
   * @yields {Array<T>}
   */
  function* gen(arr, n) {
    for (let i = 0; i < arr.length; i += n) {
      yield arr.slice(i, i + n);
    }
  }

  return [...gen(input, Math.max(1, chunkSize))];
}

class ReccmpState {
  /** @param {ReccmpReportEntity[]} dataset */
  constructor(dataset) {
    /**
     * @readonly
     * @type {ReccmpReportEntity[]}
     */
    this.dataset = dataset;

    /** @type {ReccmpInternalState} */
    this.state = {
      results: this.dataset,

      // Results split into subarrays according to the pageSize.
      pages: [],

      // Sort column and direction
      sortCol: 'address',
      sortDesc: false,

      // Query text and which fields to search.
      query: '',
      filterType: 1,

      // Row filtering
      hidePerfect: false,
      hideStub: false,

      // Column hiding
      showRecomp: false,

      // Rows with detail row (keyed by address)
      expanded: new Set(),

      // Paging. Numbers are 0-based. Display components add 1 to both for
      currentPage: [],
      pageNumber: 0,
      maxPageNumber: 0,
      pageSize: 200,
    };

    // Populate fields with default search options.
    this.updateResults();
  }

  /**
   * @param {number} desiredPage
   * @returns {number}
   */
  clampPage(desiredPage) {
    // Clamp desiredPage to (0, maxPageNumber] --> a page that actually exists.
    return Math.max(0, Math.min(desiredPage, this.state.maxPageNumber));
  }

  updateCurrentPage() {
    // Should be called whenever state.pageNumber changes.
    // If the current search filters yield no results, then there will be no pages
    // so don't try to index the pages array in that case.
    if (this.state.pages.length > 0) {
      this.state.currentPage = this.state.pages[this.state.pageNumber];
    } else {
      this.state.currentPage = [];
    }
  }

  updateResults() {
    const filterFn = createFilterFunction(this.state);
    const sortFn = createSortFunction(this.state);

    this.state.results = this.dataset.filter(filterFn).sort(sortFn);
    this.state.pages = batched(this.state.results, this.state.pageSize);
    this.state.maxPageNumber = Math.max(0, this.state.pages.length - 1);
    this.state.pageNumber = Math.min(this.state.pageNumber, this.state.maxPageNumber);
    this.updateCurrentPage();
  }

  /** @param {number} page */
  setPageNumber(page) {
    this.state.pageNumber = this.clampPage(page);
    this.updateCurrentPage();
  }

  /** @param {string} value */
  setFilterType(value) {
    // 1: Search by address or name.
    // 2: Search disassembly.
    // 3: Search disassembly, diff instructions only.
    const filterType = parseInt(value, 10);
    if (filterType >= 1 && filterType <= 3) {
      this.state.filterType = filterType;
    }

    this.updateResults();
  }

  /** @param {string} query */
  setQuery(query) {
    this.state.query = query;
    this.updateResults();
  }

  /** @param {boolean} value */
  setShowRecomp(value) {
    this.state.showRecomp = value;

    // Don't sort by the recomp column we are about to hide
    if (!this.state.showRecomp && this.state.sortCol === 'recomp') {
      this.state.sortCol = 'address';
      // Re-sort using the address column (GH issue #195)
      this.updateResults();
    }
  }

  /** @param {ColumnNames} column */
  setSortCol(column) {
    // Flip sort direction if this is the current sort column.
    if (column === this.state.sortCol) {
      this.state.sortDesc = !this.state.sortDesc;
    } else {
      this.state.sortCol = column;
    }
    this.state.sortCol = column;
    this.updateResults();
  }

  /** @param {boolean} value */
  setHidePerfect(value) {
    this.state.hidePerfect = value;
    this.updateResults();
  }

  /** @param {boolean} value */
  setHideStub(value) {
    this.state.hideStub = value;
    this.updateResults();
  }

  /** @param {string} value */
  setPageSize(value) {
    this.state.pageSize = parseInt(value, 10);
    this.updateResults();
  }

  /** @param {number} addr CLAUDE SAYS: Orig address */
  toggleExpanded(addr) {
    if (this.state.expanded.has(addr)) {
      this.state.expanded.delete(addr);
    } else {
      this.state.expanded.add(addr);
    }
  }
}

// reccmp-pack-end
export { ReccmpState };
