import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { NavBar } from "@/components/layout/NavBar";

export default async function DashboardLayout({ children }: { children: React.ReactNode }) {
  // Defense in depth: middleware is the primary gate, this catches edge cases
  // like matcher misconfiguration.
  const supabase = createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) {
    redirect("/login?next=/dashboard");
  }

  return (
    <div className="min-h-screen bg-gray-50">
      <NavBar />
      <div className="mx-auto max-w-4xl px-4 py-8">{children}</div>
    </div>
  );
}
