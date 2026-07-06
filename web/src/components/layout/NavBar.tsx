import Link from "next/link";
import { createClient } from "@/lib/supabase/server";
import { SignOutButton } from "./SignOutButton";

export async function NavBar() {
  const supabase = createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  return (
    <nav className="flex items-center justify-between border-b border-gray-200 px-6 py-4">
      <div className="flex items-center gap-6">
        <Link href="/" className="text-lg font-bold text-gray-900">
          PhishGuard
        </Link>
        {user && (
          <>
            <Link href="/dashboard" className="text-sm font-medium text-gray-600 hover:text-gray-900">
              Scan
            </Link>
            <Link
              href="/dashboard/history"
              className="text-sm font-medium text-gray-600 hover:text-gray-900"
            >
              History
            </Link>
          </>
        )}
      </div>
      <div className="flex items-center gap-4">
        {user ? (
          <>
            <span className="text-sm text-gray-500">{user.email}</span>
            <SignOutButton />
          </>
        ) : (
          <>
            <Link href="/login" className="text-sm font-medium text-gray-600 hover:text-gray-900">
              Sign in
            </Link>
            <Link
              href="/signup"
              className="rounded-md bg-indigo-600 px-3 py-1.5 text-sm font-semibold text-white hover:bg-indigo-500"
            >
              Sign up
            </Link>
          </>
        )}
      </div>
    </nav>
  );
}
