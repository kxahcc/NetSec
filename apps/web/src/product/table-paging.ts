/**
 * One paging implementation for every table in the console.
 *
 * The tables used to pass `pagination={{ pageSize: 20, showSizeChanger: true }}` and nothing
 * else.  That renders a size chooser that looks live and is not: the option can be picked,
 * the dropdown closes, and the table keeps its old page size, because `pageSize` is read as
 * a value the caller owns while nothing ever writes it back.  Measured in a browser on the
 * obligation list: choose "10 / page", rows stay 20, pager stays "20 / page".
 *
 * So paging is state, and this hook is the one place it lives.  Any component that renders a
 * table takes its `pagination` from here, which is also what `scripts/check-table-paging.mjs`
 * enforces -- the next table does not get to re-invent it.
 */

import { useCallback, useMemo, useState } from "react";

export const PAGE_SIZE_OPTIONS = ["10", "20", "50", "100"] as const;
export const DEFAULT_PAGE_SIZE = 20;

export interface PagingState {
  page: number;
  pageSize: number;
  /** Spread into the table's `pagination` prop. */
  pagination: {
    current: number;
    pageSize: number;
    showSizeChanger: boolean;
    pageSizeOptions: string[];
    showTotal: (total: number) => string;
    onChange: (page: number, pageSize: number) => void;
    onShowSizeChange: (page: number, pageSize: number) => void;
  };
  /** Call when the row set shrinks, so the reader is never parked on an empty page. */
  clampTo: (rowCount: number) => void;
  reset: () => void;
}

export function usePaging(
  initialPageSize: number = DEFAULT_PAGE_SIZE,
  labelTotal?: (total: number) => string,
  /**
   * `showSizeChanger` defaults to true: the chooser works here, so offering it is honest.
   * A caller with a short list can turn it off, and then there is simply no chooser.
   */
  options: { showSizeChanger?: boolean } = {},
): PagingState {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(initialPageSize);

  const onChange = useCallback((nextPage: number, nextSize: number) => {
    setPage(nextPage);
    // Changing the size keeps the reader at the top of the new first page rather than at a
    // page number that no longer means the same rows.
    if (nextSize !== pageSize) setPageSize(nextSize);
  }, [pageSize]);

  const onShowSizeChange = useCallback((_current: number, nextSize: number) => {
    setPageSize(nextSize);
    setPage(1);
  }, []);

  const clampTo = useCallback((rowCount: number) => {
    setPage((current) => {
      const lastPage = Math.max(1, Math.ceil(rowCount / pageSize));
      return current > lastPage ? lastPage : current;
    });
  }, [pageSize]);

  const reset = useCallback(() => setPage(1), []);

  const pagination = useMemo(
    () => ({
      current: page,
      pageSize,
      showSizeChanger: options.showSizeChanger !== false,
      pageSizeOptions: [...PAGE_SIZE_OPTIONS],
      showTotal: (total: number) => (labelTotal ? labelTotal(total) : `${total}`),
      onChange,
      onShowSizeChange,
    }),
    [page, pageSize, onChange, onShowSizeChange, labelTotal],
  );

  return { page, pageSize, pagination, clampTo, reset };
}
