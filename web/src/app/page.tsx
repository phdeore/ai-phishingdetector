import Link from "next/link";
import { createClient } from "@/lib/supabase/server";

export default async function LandingPage() {
  const supabase = createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  return (
    <main className="flex min-h-screen flex-col items-center justify-center px-4 text-center">
      <h1 className="text-4xl font-bold tracking-tight text-gray-900">PhishGuard</h1>
      <p className="mt-4 max-w-xl text-lg text-gray-600">
        Paste a suspicious URL or email and get an instant risk verdict backed by lexical analysis,
        machine learning, and VirusTotal threat intelligence.
      </p>
      <div className="mt-8 flex gap-4">
        {user ? (
          <Link
            href="/dashboard"
            className="rounded-md bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500"
          >
            Go to dashboard
          </Link>
        ) : (
          <>
            <Link
              href="/signup"
              className="rounded-md bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500"
            >
              Get started
            </Link>
            <Link
              href="/login"
              className="rounded-md border border-gray-300 px-5 py-2.5 text-sm font-semibold text-gray-700 hover:bg-gray-50"
            >
              Sign in
            </Link>
          </>
        )}
      </div>
    </main>
  );
}
