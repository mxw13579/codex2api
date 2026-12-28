import { useState } from "react";
import type { ComponentProps, FocusEvent } from "react";

import {
  commitDraftNumber,
  parseExactDraftNumber,
  updateDraftNumber,
} from "@/lib/numberInputDraft";
import { Input } from "@/components/ui/input";

export interface DraftNumberInputProps
  extends Omit<
    ComponentProps<"input">,
    "type" | "value" | "onChange" | "onBlur"
  > {
  value: number;
  onValueChange: (value: number) => void;
  onValueCommit?: (value: number) => void;
  /**
   * 提供后启用严格模式：输入过程只留在草稿里，失焦时非法值（为空、越界、
   * 非整数）恢复原值并回调，不会夹取后提交。
   */
  onValueReject?: () => void;
  integer?: boolean;
  emptyValue?: number;
  formatValue?: (value: number) => string;
}

function DraftNumberInput({
  value,
  onValueChange,
  onValueCommit,
  onValueReject,
  integer = true,
  emptyValue,
  formatValue = String,
  min,
  max,
  ...props
}: DraftNumberInputProps) {
  const [draft, setDraft] = useState<string | null>(null);
  const options = {
    integer,
    min: typeof min === "number" ? min : undefined,
    max: typeof max === "number" ? max : undefined,
    emptyValue,
  };

  const handleBlur = (_event: FocusEvent<HTMLInputElement>) => {
    if (onValueReject) {
      if (draft === null) return;
      const exact = parseExactDraftNumber(draft, options);
      setDraft(null);
      if (exact === null) {
        onValueReject();
        return;
      }
      if (exact !== value) onValueChange(exact);
      onValueCommit?.(exact);
      return;
    }
    const committed = commitDraftNumber(
      draft ?? formatValue(value),
      value,
      options,
    );
    setDraft(null);
    if (committed !== value) onValueChange(committed);
    onValueCommit?.(committed);
  };

  return (
    <Input
      {...props}
      type="number"
      min={min}
      max={max}
      value={draft ?? formatValue(value)}
      onChange={(event) => {
        const next = updateDraftNumber(event.currentTarget.value, value, options);
        setDraft(next.draft);
        if (next.changed && !onValueReject) onValueChange(next.value);
      }}
      onBlur={handleBlur}
    />
  );
}

export { DraftNumberInput };
