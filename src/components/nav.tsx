"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { cn } from "@/lib/utils";

const items = [
  { href: "/", label: "Dashboard" },
  { href: "/projects", label: "Projects" },
  { href: "/components", label: "Components" },
  { href: "/layers", label: "Layers" },
  { href: "/findings", label: "Findings" },
  { href: "/policies", label: "Policies" },
  { href: "/notifications", label: "Notifications" },
  { href: "/settings/tokens", label: "Tokens" },
  { href: "/settings/sso", label: "SSO" },
];

export function Nav({ orgName, userEmail }: { orgName: string; userEmail: string }) {
  const pathname = usePathname();
  return (
    <header className="border-b border-border bg-card/40">
      <div className="mx-auto flex h-14 max-w-7xl items-center gap-6 px-4">
        <Link href="/" className="flex items-center gap-2 font-semibold tracking-tight">
          <span className="inline-block h-2 w-2 rounded-full bg-eucalypt-400" aria-hidden />
          <span>Mallee</span>
          <span className="text-xs font-normal text-muted-foreground">/ {orgName}</span>
        </Link>
        <nav className="flex items-center gap-1 text-sm">
          {items.map((item) => {
            const active =
              item.href === "/" ? pathname === "/" : pathname?.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={cn(
                  "rounded-md px-3 py-1.5 text-muted-foreground hover:text-foreground",
                  active && "bg-muted text-foreground"
                )}
              >
                {item.label}
              </Link>
            );
          })}
        </nav>
        <div className="ml-auto text-xs text-muted-foreground">{userEmail}</div>
      </div>
    </header>
  );
}
