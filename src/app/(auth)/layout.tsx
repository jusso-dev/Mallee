export default function AuthLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="min-h-screen grid place-items-center bg-background px-4">
      <div className="w-full max-w-sm space-y-6 rounded-xl border border-border bg-card p-6 shadow">
        <div className="space-y-1 text-center">
          <div className="text-lg font-semibold tracking-tight">Mallee</div>
          <div className="text-xs text-muted-foreground">
            Know what you ship, and what just broke.
          </div>
        </div>
        {children}
      </div>
    </div>
  );
}
