"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";
import { getHistory } from "@/lib/api/client";
import type { HistoryResponse } from "@/lib/api/types";
import { HistoryTable } from "./HistoryTable";
import { PaginationControls } from "./PaginationControls";

export function HistoryClient({ initialData }: { initialData: HistoryResponse }) {
  const [data, setData] = useState(initialData);
  const [loading, setLoading] = useState(false);

  async function handlePageChange(nextOffset: number) {
    setLoading(true);
    try {
      const supabase = createClient();
      const {
        data: { session },
      } = await supabase.auth.getSession();
      if (!session) return;

      const response = await getHistory(session.access_token, data.limit, nextOffset);
      setData(response);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-4 rounded-lg border border-gray-200 bg-white p-6 shadow-sm">
      <HistoryTable items={data.items} />
      <PaginationControls
        total={data.total}
        limit={data.limit}
        offset={data.offset}
        onPageChange={handlePageChange}
      />
      {loading && <p className="text-xs text-gray-400">Loading…</p>}
    </div>
  );
}
