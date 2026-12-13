import type { ReactNode } from "react";

interface Props {
  label: string;
  value: ReactNode;
  detail?: ReactNode;
  dark?: boolean;
}

export function KpiCard({ label, value, detail, dark }: Props) {
  return (
    <div className={`card${dark ? " d" : ""}`}>
      <div className="mut small">{label}</div>
      <div className={`big${dark ? "" : " serif"}`}>{value}</div>
      {detail && <div className="mut small">{detail}</div>}
    </div>
  );
}
