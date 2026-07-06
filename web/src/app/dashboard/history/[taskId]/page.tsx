import Link from "next/link";
import { notFound } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { getResult } from "@/lib/api/client";
import { ApiError } from "@/lib/api/errors";
import { ResultCard } from "@/components/result/ResultCard";

export default async function ScanDetailPage({ params }: { params: { taskId: string } }) {
  const supabase = createClient();
  const {
    data: { session },
  } = await supabase.auth.getSession();

  let scan;
  try {
    scan = await getResult(session!.access_token, params.taskId);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404) {
      notFound();
    }
    throw err;
  }

  return (
    <div className="space-y-6">
      <div>
        <Link href="/dashboard/history" className="text-sm text-indigo-600 hover:underline">
          ← Back to history
        </Link>
        <h1 className="mt-2 text-2xl font-bold text-gray-900">Scan detail</h1>
        <p className="mt-1 break-all text-sm text-gray-500">{scan.input_content}</p>
      </div>

      {scan.status === "complete" && scan.result && (
        <ResultCard result={scan.result} scanId={scan.task_id} />
      )}
      {scan.status === "failed" && (
        <p className="text-sm text-red-600">Scan failed: {scan.error_message ?? "unknown error"}</p>
      )}
      {(scan.status === "pending" || scan.status === "processing") && (
        <p className="text-sm text-gray-600">This scan is still {scan.status}.</p>
      )}
    </div>
  );
}
