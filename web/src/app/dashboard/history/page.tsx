import { createClient } from "@/lib/supabase/server";
import { getHistory } from "@/lib/api/client";
import { HistoryClient } from "@/components/history/HistoryClient";

export default async function HistoryPage() {
  const supabase = createClient();
  const {
    data: { session },
  } = await supabase.auth.getSession();

  // Middleware/layout already guarantee a session exists for /dashboard/*.
  const initialData = await getHistory(session!.access_token, 20, 0);

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-gray-900">Scan history</h1>
      <HistoryClient initialData={initialData} />
    </div>
  );
}
