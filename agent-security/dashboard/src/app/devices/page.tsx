"use client";

import Link from "next/link";
import { ObservePage } from "@/components/observe-page";

type Device = {
  device_id: string;
  hostname: string;
  os: string;
  mode: string;
  chain_status: string;
  last_seen_at: number;
  daemon_version: string | null;
};

export default function DevicesPage() {
  return (
    <ObservePage title="Devices" path="/api/devices">
      {(body) => {
        const devices = (body.devices as Device[] | undefined) ?? [];
        if (devices.length === 0) {
          return (
            <p className="text-sm text-muted-foreground">
              No device has enrolled yet. Enforcement is unavailable.
            </p>
          );
        }
        return (
          <div className="grid gap-3">
            <p className="text-sm text-muted-foreground">
              Enrolled devices stay in observation mode. Capability reports are
              shown only when a device has sent them.
            </p>
            {devices.map((device) => (
              <Link
                key={device.device_id}
                href={`/devices/${device.device_id}`}
                className="rounded-lg border px-3 py-3"
              >
                <p className="font-medium">{device.hostname}</p>
                <p className="font-mono text-xs text-muted-foreground">
                  {device.device_id}
                </p>
                <p className="mt-1 text-sm">
                  {device.os} · {device.mode} · chain {device.chain_status} ·
                  daemon {device.daemon_version ?? "not reported"}
                </p>
              </Link>
            ))}
          </div>
        );
      }}
    </ObservePage>
  );
}
