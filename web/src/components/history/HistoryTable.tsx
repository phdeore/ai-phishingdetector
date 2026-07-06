import Link from "next/link";
import type { HistoryItem } from "@/lib/api/types";
import { VerdictBadge } from "@/components/result/VerdictBadge";

export function HistoryTable({ items }: { items: HistoryItem[] }) {
  if (items.length === 0) {
    return <p className="text-sm text-gray-500">No scans yet.</p>;
  }

  return (
    <table className="w-full text-left text-sm">
      <thead>
        <tr className="border-b border-gray-200 text-gray-500">
          <th className="py-2 font-medium">Type</th>
          <th className="py-2 font-medium">Status</th>
          <th className="py-2 font-medium">Verdict</th>
          <th className="py-2 font-medium">Risk</th>
          <th className="py-2 font-medium">Submitted</th>
        </tr>
      </thead>
      <tbody>
        {items.map((item) => (
          <tr key={item.task_id} className="border-b border-gray-100 last:border-0">
            <td className="py-2">
              <Link
                href={`/dashboard/history/${item.task_id}`}
                className="text-indigo-600 hover:underline"
              >
                {item.scan_type}
              </Link>
            </td>
            <td className="py-2 capitalize text-gray-700">{item.status}</td>
            <td className="py-2">{item.verdict ? <VerdictBadge verdict={item.verdict} /> : "—"}</td>
            <td className="py-2 text-gray-700">
              {item.risk_score !== null ? `${Math.round(item.risk_score * 100)}%` : "—"}
            </td>
            <td className="py-2 text-gray-500">{new Date(item.created_at).toLocaleString()}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
