import { Pagination } from "antd";
import { useEffect, type ReactNode } from "react";

import { usePaging } from "../product/table-paging";

export function PagedItems<T>({
  items,
  pageSize,
  renderItem,
  getKey,
  className,
  pagerClassName,
  resetKey,
}: {
  items: T[];
  pageSize: number;
  renderItem: (item: T) => ReactNode;
  getKey: (item: T, index: number) => string;
  className?: string;
  pagerClassName?: string;
  resetKey?: string;
}) {
  const paging = usePaging(pageSize, undefined, { showSizeChanger: false });
  const { clampTo, pagination, reset } = paging;
  useEffect(() => {
    reset();
  }, [reset, resetKey]);
  useEffect(() => {
    clampTo(items.length);
  }, [clampTo, items.length]);
  const start = (paging.page - 1) * paging.pageSize;
  const visible = items.slice(start, start + paging.pageSize);
  return (
    <>
      <div className={className}>
        {visible.map((item, index) => (
          <div key={getKey(item, start + index)}>{renderItem(item)}</div>
        ))}
      </div>
      {items.length > paging.pageSize ? (
        <div className={pagerClassName || "product-list-pager"}>
          <Pagination
            {...pagination}
            size="small"
            showSizeChanger={false}
            total={items.length}
          />
        </div>
      ) : null}
    </>
  );
}
