"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { submitScan } from "@/lib/api/client";
import { isValidUrlFormat } from "@/lib/validation/url";

export function UrlScanForm({ onSubmitted }: { onSubmitted: (taskId: string) => void }) {
  const [url, setUrl] = useState("");
  const [touched, setTouched] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const validation = isValidUrlFormat(url);
  const showValidationError = touched && url.length > 0 && !validation.valid;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setTouched(true);
    setErrorMessage(null);

    if (!validation.valid) return;

    setSubmitting(true);
    try {
      const supabase = createClient();
      const {
        data: { session },
      } = await supabase.auth.getSession();
      if (!session) throw new Error("Not signed in");

      const response = await submitScan(session.access_token, { type: "url", content: url.trim() });
      onSubmitted(response.task_id);
      setUrl("");
      setTouched(false);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : "Failed to submit scan");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-3">
      <div>
        <label htmlFor="url" className="block text-sm font-medium text-gray-700">
          URL to scan
        </label>
        <input
          id="url"
          type="text"
          placeholder="https://example.com/login"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          onBlur={() => setTouched(true)}
          className="mt-1 w-full rounded-md border border-gray-300 px-3 py-2 text-sm focus:border-indigo-500 focus:outline-none focus:ring-1 focus:ring-indigo-500"
        />
        {showValidationError && <p className="mt-1 text-sm text-red-600">{validation.reason}</p>}
      </div>
      {errorMessage && <p className="text-sm text-red-600">{errorMessage}</p>}
      <button
        type="submit"
        disabled={submitting || (touched && !validation.valid)}
        className="rounded-md bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
      >
        {submitting ? "Submitting…" : "Scan URL"}
      </button>
    </form>
  );
}
