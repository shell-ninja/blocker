import React, { useEffect, useRef, useState } from "react";

export interface ClaySelectOption {
  value: string;
  label: string;
}

interface ClaySelectProps {
  value: string;
  options: ClaySelectOption[];
  onChange: (value: string) => void;
  testId?: string;
  ariaLabel?: string;
}

export const ClaySelect: React.FC<ClaySelectProps> = ({
  value,
  options,
  onChange,
  testId,
  ariaLabel,
}) => {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onDocDown = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDocDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const current = options.find((o) => o.value === value) ?? options[0];

  return (
    <div className="clay-select-wrap" ref={rootRef}>
      <button
        type="button"
        role="combobox"
        aria-expanded={open}
        aria-label={ariaLabel}
        className="clay-input clay-select-btn"
        onClick={() => setOpen((v) => !v)}
        data-testid={testId}
      >
        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {current?.label ?? value}
        </span>
        <span
          aria-hidden="true"
          style={{
            marginLeft: 8,
            fontSize: 11,
            opacity: 0.75,
            transform: open ? "rotate(180deg)" : "rotate(0deg)",
            transition: "transform 160ms ease",
            flexShrink: 0,
          }}
        >
          ▼
        </span>
      </button>

      {open && (
        <ul role="listbox" className="clay-select-menu" data-testid={testId ? `${testId}-menu` : undefined}>
          {options.map((opt) => {
            const active = opt.value === value;
            return (
              <li
                key={opt.value}
                role="option"
                aria-selected={active}
                className={`clay-select-item ${active ? "active" : ""}`}
                onClick={() => {
                  onChange(opt.value);
                  setOpen(false);
                }}
              >
                {opt.label}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
};
