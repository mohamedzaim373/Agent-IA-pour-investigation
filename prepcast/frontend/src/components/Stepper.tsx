import { useEffect, useState } from "react";

interface Props {
  value: number;
  onChange: (value: number) => void;
  step?: number;
  min?: number;
  max?: number;
  label: string;
  disabled?: boolean;
}

/** − [value] + with free typing, committed on blur or Enter. */
export function Stepper({
  value,
  onChange,
  step = 1,
  min = 0,
  max = 10_000,
  label,
  disabled,
}: Props) {
  const [draft, setDraft] = useState(String(value));
  useEffect(() => setDraft(String(value)), [value]);
  const clamp = (v: number) => Math.min(max, Math.max(min, v));
  const commit = () => {
    const parsed = Number.parseInt(draft, 10);
    if (Number.isNaN(parsed)) return setDraft(String(value));
    if (clamp(parsed) !== value) onChange(clamp(parsed));
    else setDraft(String(value));
  };
  return (
    <div className="step">
      <button
        type="button"
        aria-label={`${label} : moins`}
        disabled={disabled || value <= min}
        onClick={() => onChange(clamp(value - step))}
      >
        −
      </button>
      <input
        value={draft}
        inputMode="numeric"
        aria-label={label}
        disabled={disabled}
        onChange={(e) => setDraft(e.target.value)}
        onBlur={commit}
        onKeyDown={(e) => e.key === "Enter" && commit()}
      />
      <button
        type="button"
        aria-label={`${label} : plus`}
        disabled={disabled || value >= max}
        onClick={() => onChange(clamp(value + step))}
      >
        +
      </button>
    </div>
  );
}
