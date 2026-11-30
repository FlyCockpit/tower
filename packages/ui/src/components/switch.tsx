import { Switch as SwitchPrimitive } from "@base-ui/react/switch";
import { useId } from "react";
import { cn } from "../lib/utils.ts";

export interface SwitchProps {
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  label?: string;
  description?: string;
  disabled?: boolean;
  id?: string;
  className?: string;
  "aria-label"?: string;
}

export function Switch({
  checked,
  onCheckedChange,
  label,
  description,
  disabled = false,
  id,
  className,
  "aria-label": ariaLabel,
}: SwitchProps) {
  const generatedId = useId();
  const switchId = id ?? generatedId;
  const descId = description ? `${switchId}-desc` : undefined;

  const toggleControl = (
    <SwitchPrimitive.Root
      id={switchId}
      data-slot="switch"
      checked={checked}
      onCheckedChange={(nextChecked) => onCheckedChange(nextChecked)}
      disabled={disabled}
      aria-label={!label ? ariaLabel : undefined}
      aria-describedby={descId}
      className={cn(
        "relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-[background-color,border-color,box-shadow] duration-150 outline-none after:absolute after:top-1/2 after:left-1/2 after:h-full after:w-full after:min-h-11 after:min-w-11 after:-translate-x-1/2 after:-translate-y-1/2 after:content-[''] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring data-checked:border-primary data-checked:bg-primary data-unchecked:border-input data-unchecked:bg-muted data-disabled:pointer-events-none data-disabled:opacity-50",
        !label && !description && className,
      )}
    >
      <SwitchPrimitive.Thumb
        data-slot="switch-thumb"
        className="pointer-events-none block size-4 rounded-full shadow-xs transition-transform duration-150 data-checked:translate-x-5.5 data-checked:bg-primary-foreground data-unchecked:translate-x-1 data-unchecked:bg-foreground/80"
      />
    </SwitchPrimitive.Root>
  );

  if (!label && !description) {
    return toggleControl;
  }

  return (
    <div className={cn("flex items-center justify-between gap-3", className)}>
      <div className="min-w-0 flex-1">
        {label ? (
          <label
            htmlFor={switchId}
            className="block cursor-pointer text-sm font-medium text-foreground"
          >
            {label}
          </label>
        ) : null}
        {description ? (
          <p id={descId} className="text-xs text-muted-foreground">
            {description}
          </p>
        ) : null}
      </div>
      {toggleControl}
    </div>
  );
}
