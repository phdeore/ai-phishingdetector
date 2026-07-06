"use client";

import { useEffect, useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { ScanTabs } from "@/components/scan/ScanTabs";
import { useScanPolling } from "@/components/scan/useScanPolling";
import { ResultCard } from "@/components/result/ResultCard";

export function DashboardClient() {
  const [token, setToken] = useState<string | null>(null);
  const [taskId, setTaskId] = useState<string | null>(null);

  useEffect(() => {
    const supabase = createClient();
    supabase.auth.getSession().then(({ data }) => setToken(data.session?.access_token ?? null));

    const {
      data: { subscription },
    } = supabase.auth.onAuthStateChange((_event, session) => {
      setToken(session?.access_token ?? null);
    });
    return () => subscription.unsubscribe();
  }, []);

  const { resultResponse, isPolling, pollTimedOut } = useScanPolling(taskId, token);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-gray-900">Scan a URL or email</h1>
        <p className="mt-1 text-sm text-gray-600">
          Submit a suspicious URL or paste the body of a suspicious email to check it for phishing
          indicators.
        </p>
      </div>

      <ScanTabs onSubmitted={setTaskId} />

      {taskId && (
        <div className="space-y-3">
          {isPolling && !resultResponse?.result && (
            <p className="text-sm text-gray-600">Scanning… this usually takes a few seconds.</p>
          )}

          {pollTimedOut && !resultResponse?.result && (
            <p className="text-sm text-amber-600">
              Still processing. Check your{" "}
              <a href="/dashboard/history" className="underline">
                history
              </a>{" "}
              in a bit.
            </p>
          )}

          {resultResponse?.status === "failed" && (
            <p className="text-sm text-red-600">
              Scan failed: {resultResponse.error_message ?? "unknown error"}
            </p>
          )}

          {resultResponse?.status === "complete" && resultResponse.result && (
            <ResultCard result={resultResponse.result} scanId={resultResponse.task_id} />
          )}
        </div>
      )}
    </div>
  );
}
