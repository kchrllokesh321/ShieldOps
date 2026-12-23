"use client";

import { ObservePage } from "@/components/observe-page";

export default function AgentsPage() {
  return (
    <ObservePage title="Agents" path="/api/agents">
      {(body) => {
        const catalog = (body.catalog as Array<Record<string, string>>) ?? [];
        const instances = (body.instances as Array<Record<string, unknown>>) ?? [];
        const unknown = (body.unknown as Array<Record<string, unknown>>) ?? [];
        const confidence = (body.confidence as Record<string, number>) ?? {};
        return (
          <div className="grid gap-6 text-sm">
            <section>
              <h2 className="font-medium">Catalog</h2>
              <ul className="mt-2 grid gap-1">
                {catalog.map((agent) => (
                  <li key={agent.id}>
                    {agent.name}
                    {agent.vendor ? ` · ${agent.vendor}` : ""}
                  </li>
                ))}
              </ul>
            </section>
            <section>
              <h2 className="font-medium">Observed instances</h2>
              {instances.length === 0 ? (
                <p className="mt-2 text-muted-foreground">
                  No uploaded event names an agent yet.
                </p>
              ) : (
                <ul className="mt-2 grid gap-1">
                  {instances.map((instance) => (
                    <li key={`${instance.device_id}-${instance.agent_id}`}>
                      {String(instance.agent_id)} on {String(instance.device_id)} ·{" "}
                      {String(instance.confidence)} · {String(instance.events)} events
                    </li>
                  ))}
                </ul>
              )}
            </section>
            <section>
              <h2 className="font-medium">Attribution confidence</h2>
              <ul className="mt-2 grid gap-1">
                {Object.entries(confidence).map(([level, count]) => (
                  <li key={level}>
                    {level}: {count}
                  </li>
                ))}
              </ul>
            </section>
            <section>
              <h2 className="font-medium">Unknown attribution</h2>
              <p className="mt-1 text-muted-foreground">
                A missing parent stays unknown. These events are listed for review.
              </p>
              {unknown.length === 0 ? (
                <p className="mt-2 text-muted-foreground">
                  No uploaded event is waiting in the unknown queue.
                </p>
              ) : (
                <ul className="mt-2 grid gap-1">
                  {unknown.map((event) => (
                    <li key={String(event.event_id)} className="font-mono text-xs">
                      {String(event.ts)} · {String(event.kind)} · {String(event.device_id)}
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
