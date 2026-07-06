"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { submitFeedback } from "@/lib/api/client";
import type { Vote } from "@/lib/api/types";

export function FeedbackButtons({ scanId }: { scanId: string }) {
  const [vote, setVote] = useState<Vote | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  async function handleVote(nextVote: Vote) {
    if (submitting) return;
    setSubmitting(true);
    setErrorMessage(null);

    try {
      const supabase = createClient();
      const {
        data: { session },
      } = await supabase.auth.getSession();
      if (!session) throw new Error("Not signed in");

      await submitFeedback(session.access_token, { scan_id: scanId, vote: nextVote });
      setVote(nextVote);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to submit feedback");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="flex items-center gap-3">
      <span className="text-sm text-gray-600">Was this verdict helpful?</span>
      <button
        type="button"
        aria-label="Thumbs up"
        onClick={() => handleVote("up")}
        disabled={submitting}
        className={`rounded-md border px-2.5 py-1.5 text-lg leading-none ${
          vote === "up" ? "border-indigo-500 bg-indigo-50" : "border-gray-300 hover:bg-gray-50"
        }`}
      >
        👍
      </button>
      <button
        type="button"
        aria-label="Thumbs down"
        onClick={() => handleVote("down")}
        disabled={submitting}
        className={`rounded-md border px-2.5 py-1.5 text-lg leading-none ${
          vote === "down" ? "border-indigo-500 bg-indigo-50" : "border-gray-300 hover:bg-gray-50"
        }`}
      >
        👎
      </button>
      {errorMessage && <span className="text-sm text-red-600">{errorMessage}</span>}
    </div>
  );
}
