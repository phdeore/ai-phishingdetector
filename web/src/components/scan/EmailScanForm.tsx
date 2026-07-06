"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { submitScan } from "@/lib/api/client";

const MAX_LENGTH = 50_000;

export function EmailScanForm({ onSubmitted }: { onSubmitted: (taskId: string) => void }) {
  const [text, setText] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const tooLong = text.length > MAX_LENGTH;
  const canSubmit = text.trim().length > 0 && !tooLong;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorMessage(null);
    if (!canSubmit) return;

    setSubmitting(true);
    try {
      const supabase = createClient();
      const {
        data: { session },
      } = await supabase.auth.getSession();
      if (!session) throw new Error("Not signed in");

      const response = await submitScan(session.access_token, { type: "email", content: text });
      onSubmitted(response.task_id);
      setText("");
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to submit scan");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-3">
      <div>
        <label htmlFor="emailText" className="block text-sm font-medium text-gray-700">
          Paste email body
        </label>
        <textarea
          id="emailText"
          rows={10}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Paste the full email text here, including any links…"
          className="mt-1 w-full rounded-md border border-gray-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
        />
        <p className={`mt-1 text-xs ${tooLong ? "text-red-600" : "text-gray-500"}`}>
          {text.length.toLocaleString()} / {MAX_LENGTH.toLocaleString()} characters
        </p>
      </div>
      {errorMessage && <p className="text-sm text-red-600">{errorMessage}</p>}
      <button
        type="submit"
        disabled={submitting || !canSubmit}
        className="rounded-md bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
      >
        {submitting ? "Submitting…" : "Scan email"}
      </button>
    </form>
  );
}
