"use client";

import { ObservePage } from "@/components/observe-page";

export default function AuditPage() {
  return (
    <ObservePage title="Audit history" path="/api/audit">
      {(body) => {
        const devices = (body.devices as Array<Record<string, unknown>>) ?? [];
        const actions = (body.actions as Array<Record<string, unknown>>) ?? [];
        const decisions = (body.decisions as Array<Record<string, unknown>>) ?? [];
        return (
          <div className="grid gap-6 text-sm">
            <a className="text-sm underline" href="/api/audit/export">
              Export audit
            </a>
            <section>
              <h2 className="font-medium">Chain integrity</h2>
              {devices.length === 0 ? (
                <p className="mt-2 text-muted-foreground">No enrolled device has a chain head.</p>
              ) : (
                <ul className="mt-2 grid gap-1">
                  {devices.map((device) => (
                    <li key={String(device.device_id)}>
                      {String(device.device_id)} · {String(device.chain_status)}
                      {device.chain_records != null
                        ? ` · ${String(device.chain_records)} records`
                        : ""}
                    </li>
                  ))}
                </ul>
              )}
            </section>
            <section>
              <h2 className="font-medium">Recorded decisions</h2>
              <p className="mt-1 text-muted-foreground">
                These are stored decisions. Live monitoring does not block.
              </p>
              <ul className="mt-2 grid gap-1">
                {decisions.slice(0, 20).map((decision) => (
                  <li key={String(decision.event_id)}>
                    {String(decision.outcome)} · {String(decision.rule_id ?? "no rule")} ·{" "}
                    {String(decision.device_id)}
                  </li>
                ))}
              </ul>
            </section>
            <section>
              <h2 className="font-medium">Administrator actions</h2>
              {actions.length === 0 ? (
                <p className="mt-2 text-muted-foreground">No administrator action is stored yet.</p>
              ) : (
                <ul className="mt-2 grid gap-1">
                  {actions.map((action) => (
                    <li key={String(action.id)}>
                      {String(action.action)} · {String(action.detail)}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        );
      }}
    </ObservePage>
  );
}
