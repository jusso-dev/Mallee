import { requireSession } from "@/lib/auth-helpers";
import { Nav } from "@/components/nav";

export default async function AppLayout({ children }: { children: React.ReactNode }) {
  const ctx = await requireSession();
  return (
    <>
      <Nav orgName={ctx.organisation.name} userEmail={ctx.user.email} />
      <main className="mx-auto max-w-7xl px-4 py-6">{children}</main>
    </>
  );
}
