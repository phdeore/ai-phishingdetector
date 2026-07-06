import type { Verdict } from "@/lib/api/types";

const STYLES: Record<Verdict, string> = {
  safe: "bg-green-100 text-green-800",
  suspicious: "bg-amber-100 text-amber-800",
  phishing: "bg-red-100 text-red-800",
  unknown: "bg-gray-100 text-gray-800",
};

export function VerdictBadge({ verdict }: { verdict: Verdict }) {
  return (
    <span
      className={`inline-flex items-center rounded-full px-3 py-1 text-sm font-semibold uppercase tracking-wide ${STYLES[verdict]}`}
    >
      {verdict}
    </span>
  );
}
