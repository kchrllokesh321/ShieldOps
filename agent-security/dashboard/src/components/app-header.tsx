import Link from "next/link";

const links = [
  ["/", "Events"],
  ["/devices", "Devices"],
  ["/agents", "Agents"],
  ["/policies", "Policies"],
  ["/audit", "Audit"],
  ["/review", "Enforcement review"],
] as const;

export function AppHeader() {
  return (
    <header className="border-b">
      <div className="mx-auto flex max-w-6xl flex-col gap-3 px-4 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <p className="text-sm text-muted-foreground">ShieldOps</p>
          <h1 className="text-xl font-semibold">Agent Security</h1>
        </div>
        <nav className="flex flex-wrap gap-2 text-sm">
          {links.map(([href, label]) => (
            <Link key={href} className="rounded-md px-3 py-2 hover:bg-muted" href={href}>
              {label}
            </Link>
          ))}
        </nav>
      </div>
    </header>
  );
}
