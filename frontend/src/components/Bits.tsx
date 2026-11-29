import type { ReactNode } from "react";
import { LABEL_TEXT, type Label } from "../previews";
import { rs } from "../format";

const LABEL_CLASS: Record<Label, string> = {
  USER_TYPED: "stamp stamp-user",
  USER_CONFIRMED: "stamp stamp-user",
  DERIVED: "stamp stamp-derived",
  UNTRUSTED: "stamp stamp-doc",
};

/** Where a value came from, printed next to the value itself. */
export function Stamp({ label }: { label: Label }) {
  return <span className={LABEL_CLASS[label]}>{LABEL_TEXT[label]}</span>;
}

/** Share of a limit already used today or this week. */
export function Meter({ used, limit, label }: { used: number; limit: number; label: string }) {
  const share = Math.min(1, limit > 0 ? used / limit : 0);
  return (
    <div className="meter">
      <div className="meter-text">
        <span>{label}</span>
        <span className="num">{rs(used)} of {rs(limit)}</span>
      </div>
      <div className="meter-track" role="meter" aria-label={label} aria-valuemin={0} aria-valuemax={limit} aria-valuenow={used}>
        <div className="meter-fill" style={{ width: `${share * 100}%` }} />
      </div>
    </div>
  );
}

export function Notice({ children, tone = "info" }: { children: ReactNode; tone?: "info" | "error" }) {
  return <p className={`notice notice-${tone}`} role={tone === "error" ? "alert" : "status"}>{children}</p>;
}

export function Loading() {
  return <p className="muted">Loading…</p>;
}
