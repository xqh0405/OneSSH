import { CaretLeft, CaretRight } from '@phosphor-icons/react'
import { useId } from 'react'
import { cn } from '@/lib/cn'
import { Button } from './button'
import { Select } from './select'

/** 每页条数可选项；各页面共用同一份，避免同一产品里出现两套分页尺度 */
export const PAGE_SIZE_OPTIONS = [10, 20, 50, 100]

/**
 * 页码序列：总页数不多时全展开，多了就首尾常驻、当前页左右各一页，中间折成省略号。
 * 省略号只是视觉占位，不接受点击——跳页靠翻页按钮，不做「跳到任意页」的输入框。
 */
const pageItems = (page: number, totalPages: number): (number | 'ellipsis')[] => {
  if (totalPages <= 7) return Array.from({ length: totalPages }, (_, index) => index + 1)
  const start = Math.max(2, page - 1)
  const end = Math.min(totalPages - 1, page + 1)
  const items: (number | 'ellipsis')[] = [1]
  if (start > 2) items.push('ellipsis')
  for (let current = start; current <= end; current += 1) items.push(current)
  if (end < totalPages - 1) items.push('ellipsis')
  items.push(totalPages)
  return items
}

/**
 * 列表页脚：左侧是「第几到第几条、共多少条」，右侧是每页条数与翻页。
 * 纯受控组件，页码与条数都由页面持有——筛选条件变化时由页面负责回到第一页。
 * 宽度不够时左侧计数整行收上去，翻页控件不再被挤成一列。
 */
export function Pagination({
  page,
  pageSize,
  total,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = PAGE_SIZE_OPTIONS,
  unit = '条',
  className,
}: {
  page: number
  pageSize: number
  total: number
  onPageChange: (page: number) => void
  onPageSizeChange: (pageSize: number) => void
  pageSizeOptions?: number[]
  /** 计数单位，如「台」「个」「条」 */
  unit?: string
  className?: string
}) {
  const sizeId = useId()
  // 越界的页码也要能画出正确的一页：调用方来不及收敛状态时，渲染侧先钳住
  const totalPages = Math.max(1, Math.ceil(total / pageSize))
  const current = Math.min(Math.max(1, page), totalPages)
  const start = total === 0 ? 0 : (current - 1) * pageSize + 1
  const end = Math.min(current * pageSize, total)

  return (
    <nav
      aria-label="分页"
      className={cn(
        'flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-t border-border px-4 py-2.5 text-[12px] text-muted',
        className,
      )}
    >
      <p className="tabular-nums">
        第 {start}–{end} {unit}，共 {total} {unit}
      </p>
      <div className="flex items-center gap-1.5">
        <label htmlFor={sizeId} className="sr-only">
          每页{unit}数
        </label>
        <Select
          id={sizeId}
          // 定宽且不换行：文案「10 台/页」在 92px 里会被折成两行，dropdown 的箭头也跟着错位
          className="h-8 w-[104px] text-[12px] whitespace-nowrap"
          value={pageSize}
          onChange={onPageSizeChange}
          options={pageSizeOptions.map((size) => ({ value: size, label: `${size} ${unit}/页` }))}
        />
        <Button
          size="sm"
          variant="outline"
          className="w-8 px-0"
          aria-label="上一页"
          disabled={current <= 1}
          onClick={() => onPageChange(current - 1)}
        >
          <CaretLeft size={14} />
        </Button>
        {/* 页码在窄屏收起：一行放不下三个以上页码时，前后翻页与「第 x/y 页」够用 */}
        <div className="hidden items-center gap-1 sm:flex">
          {pageItems(current, totalPages).map((item, index) =>
            item === 'ellipsis' ? (
              <span key={`gap-${index}`} className="px-0.5 text-faint">
                …
              </span>
            ) : (
              <Button
                key={item}
                size="sm"
                variant={item === current ? 'secondary' : 'ghost'}
                className="w-8 px-0 tabular-nums"
                aria-label={`第 ${item} 页`}
                aria-current={item === current ? 'page' : undefined}
                onClick={() => onPageChange(item)}
              >
                {item}
              </Button>
            ),
          )}
        </div>
        <span className="tabular-nums sm:hidden">
          {current}/{totalPages}
        </span>
        <Button
          size="sm"
          variant="outline"
          className="w-8 px-0"
          aria-label="下一页"
          disabled={current >= totalPages}
          onClick={() => onPageChange(current + 1)}
        >
          <CaretRight size={14} />
        </Button>
      </div>
    </nav>
  )
}
