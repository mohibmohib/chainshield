"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api, getStoredUser } from "@/lib/api";
import type { User } from "@/types/api";

export function Navbar() {
  const pathname = usePathname();
  const router = useRouter();
  const [user, setUser] = useState<User | null>(null);

  useEffect(() => {
    setUser(getStoredUser());
  }, [pathname]);

  async function handleLogout() {
    await api.logout();
    setUser(null);
    router.push("/login");
  }

  return (
    <header className="border-b border-slate-800 bg-slate-950/80 backdrop-blur">
      <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-3.5">
        <div className="flex items-center gap-6">
          <Link href="/" className="text-lg font-bold tracking-tight text-white">
            Chain<span className="text-emerald-400">Shield</span>
          </Link>
          <nav className="flex items-center gap-4 text-sm text-slate-300">
            {user && (
              <>
                <Link href="/dashboard" className="hover:text-white">
                  Dashboard
                </Link>
                <Link href="/contracts" className="hover:text-white">
                  Contracts
                </Link>
              </>
            )}
            <Link href="/verify" className="hover:text-white">
              Verify Audit
            </Link>
            {user?.role === "admin" && (
              <Link href="/admin" className="text-amber-300 hover:text-amber-200">
                Admin
              </Link>
            )}
          </nav>
        </div>

        <div className="flex items-center gap-3 text-sm">
          {user ? (
            <>
              <span className="hidden text-xs text-slate-400 sm:inline">
                {user.email} ({user.role})
              </span>
              <button
                type="button"
                onClick={handleLogout}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                Sign out
              </button>
            </>
          ) : (
            <>
              <Link
                href="/login"
                className="rounded-lg px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                Sign in
              </Link>
              <Link
                href="/register"
                className="rounded-lg bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
              >
                Register
              </Link>
            </>
          )}
        </div>
      </div>
    </header>
  );
}
