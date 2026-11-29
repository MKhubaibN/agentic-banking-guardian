const num = new Intl.NumberFormat("en-PK", { maximumFractionDigits: 0 });

export const rs = (v: string | number | null | undefined) =>
  v === null || v === undefined ? "–" : `Rs ${num.format(Number(v))}`;

export const day = (iso: string) =>
  new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });

export const dayTime = (iso: string) =>
  new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

export function age(hours: number): string {
  if (hours < 1) return "less than an hour ago";
  if (hours < 24) return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  const d = Math.round(hours / 24);
  if (d < 60) return `${d} day${d === 1 ? "" : "s"} ago`;
  const m = Math.round(d / 30);
  if (m < 24) return `${m} months ago`;
  return `${Math.round(m / 12)} years ago`;
}

export const hoursSince = (iso: string) => Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 3.6e6));

export const groupAccount = (a: string) => a.replace(/(.{4})/g, "$1 ").trim();
