"use client";

import { useEffect, useRef, useState } from "react";
import { getResult } from "@/lib/api/client";
import type { ScanResultResponse } from "@/lib/api/types";

const POLL_INTERVAL_MS = 2000;
const MAX_POLLS = 30; // ~60s

export function useScanPolling(taskId: string | null, token: string | null) {
  const [resultResponse, setResultResponse] = useState<ScanResultResponse | null>(null);
  const [isPolling, setIsPolling] = useState(false);
  const [pollTimedOut, setPollTimedOut] = useState(false);
  const pollCountRef = useRef(0);

  useEffect(() => {
    setResultResponse(null);
    setPollTimedOut(false);
    pollCountRef.current = 0;

    if (!taskId || !token) {
      setIsPolling(false);
      return;
    }

    let cancelled = false;
    setIsPolling(true);

    const intervalId = setInterval(async () => {
      pollCountRef.current += 1;

      try {
        const response = await getResult(token, taskId);
        if (cancelled) return;

        setResultResponse(response);

        if (response.status === "complete" || response.status === "failed") {
          setIsPolling(false);
          clearInterval(intervalId);
          return;
        }
      } catch {
        // Transient errors are ignored — polling continues until it times out.
      }

      if (pollCountRef.current >= MAX_POLLS) {
        setIsPolling(false);
        setPollTimedOut(true);
        clearInterval(intervalId);
      }
    }, POLL_INTERVAL_MS);

    return () => {
      cancelled = true;
      clearInterval(intervalId);
    };
  }, [taskId, token]);

  return { resultResponse, isPolling, pollTimedOut };
}
