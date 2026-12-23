"use client";

import { useParams } from "next/navigation";
import { ObservePage } from "@/components/observe-page";

export function DeviceDetail() {
  const params = useParams<{ id: string }>();
  return (
    <ObservePage title="Device" path={`/api/devices/${params.id}`}>
      {(body) => {
        const device = body.device as Record<string, unknown> | undefined;
        const timeline = (body.timeline as Array<Record<string, unknown>>) ?? [];
        if (!device) {
          return <p className="text-sm text-muted-foreground">Device not found.</p>;
        }
        const capabilities = device.capabilities as Record<string, string>;
        return (
          <div className="grid gap-4 text-sm">
            <div>
              <p className="font-medium">{String(device.hostname)}</p>
              <p className="font-mono text-xs">{String(device.device_id)}</p>
              <p className="mt-2 text-muted-foreground">
                {String(device.os)} · group {String(device.group)} · mode{" "}
                {String(device.mode)} · enforcement {String(device.enforcement)}
              </p>
              <p className="text-muted-foreground">
                Chain {String(device.chain_status)}
                {device.chain_records != null
                  ? ` · ${String(device.chain_records)} records`
                  : ""}
              </p>
            </div>
            <div>
              <p className="font-medium">Capabilities</p>
              <p>Process: {capabilities?.process}</p>
              <p>File: {capabilities?.file}</p>
              <p>Network: {capabilities?.network}</p>
              <p>Enforcement: {capabilities?.enforcement}</p>
            </div>
            <div>
              <p className="font-medium">Timeline</p>
              {timeline.length === 0 ? (
                <p className="text-muted-foreground">
                  No uploaded events are stored for this device.
                </p>
              ) : (
                <ul className="mt-2 grid gap-2">
                  {timeline.map((row) => {
                    const event = row.event as Record<string, unknown>;
                    const decision = row.decision as Record<string, unknown> | null;
                    return (
                      <li key={String(event.id)} className="rounded-md border px-3 py-2">
                        <span className="font-mono text-xs">{String(event.ts)}</span>
                        <span className="ml-2">{String(event.kind)}</span>
                        <span className="ml-2 text-muted-foreground">
                          {String(decision?.outcome ?? "recorded")}
                        </span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          </div>
        );
      }}
    </ObservePage>
  );
}
