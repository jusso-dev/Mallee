import Link from "next/link";

export default function NotFound() {
  return (
    <div className="min-h-screen grid place-items-center px-4 text-center">
      <div>
        <p className="text-sm uppercase tracking-wider text-muted-foreground">404</p>
        <h1 className="mt-1 text-2xl font-semibold">Not found</h1>
        <p className="mt-2 text-sm text-muted-foreground">
          The page you are looking for does not exist.
        </p>
        <Link href="/" className="mt-4 inline-block text-eucalypt-300 underline">
          Back to dashboard
        </Link>
      </div>
    </div>
  );
}
