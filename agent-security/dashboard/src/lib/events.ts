import { getEvent, listEvents, type SampleEvent } from "@/lib/store";

type BackendEvent = {
  event: {
    id: string;
    ts: string;
    kind: string;
    actor?: { exe?: string };
    object?: {
      type?: string;
      path?: string;
      ip?: string;
      port?: number;
      hostname?: string;
    };
    attribution?: { agent_id?: string };
  };
  decision?: { outcome?: string; severity?: string; agent_id?: string } | null;
};

function targetOf(event: BackendEvent["event"]): string {
  const object = event.object;
  if (!object) {
    return event.actor?.exe ?? "";
  }
  if (object.path) {
    return object.path;
  }
  if (object.ip && object.port) {
    return `${object.ip}:${object.port}`;
  }
  return object.hostname ?? event.actor?.exe ?? "";
}

function fromBackend(row: BackendEvent): SampleEvent {
  return {
    id: row.event.id,
    ts: row.event.ts,
    agent: row.decision?.agent_id ?? row.event.attribution?.agent_id ?? "unknown",
    kind: row.event.kind,
    target: targetOf(row.event),
    decision: row.decision?.outcome ?? "recorded",
    severity: row.decision?.severity ?? "LOW",
  };
}

export async function loadConsoleEvents(): Promise<{
  sample: boolean;
  events: SampleEvent[];
}> {
  const backend = process.env.SHIELDOPS_BACKEND_URL;
  const token = process.env.SHIELDOPS_ADMIN_TOKEN;
  if (!backend || !token) {
    return { sample: true, events: listEvents() };
  }
  const response = await fetch(`${backend.replace(/\/$/, "")}/v1/events`, {
    headers: { authorization: `Bearer ${token}` },
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error("The backend event list could not be loaded.");
  }
  const body = (await response.json()) as { events?: BackendEvent[] };
  return { sample: false, events: (body.events ?? []).map(fromBackend) };
}

export async function loadConsoleEvent(
  id: string,
): Promise<{ sample: boolean; event: SampleEvent } | null> {
  const loaded = await loadConsoleEvents();
  const event = loaded.events.find((item) => item.id === id) ?? getEvent(id);
  if (!event) {
    return null;
  }
  return { sample: loaded.sample, event };
}
