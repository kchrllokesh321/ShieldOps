import { getEvent, listEvents, type SampleEvent } from "@/lib/store";

type BackendEvent = {
  event: {
    id: string;
    ts: string;
    kind: string;
    object?: {
      type?: string;
      path?: string;
      exe?: string;
      ip?: string;
      port?: number;
      hostname?: string;
      argv?: string[];
    };
    actor?: { exe?: string; pid?: number; ppid?: number; argv?: string[] };
    attribution?: { agent_id?: string; confidence?: string; chain?: number[]; reason?: string };
  };
  decision?: {
    outcome?: string;
    severity?: string;
    agent_id?: string;
    rule_id?: string;
    reason?: string;
    confidence?: string;
  } | null;
  device_id?: string;
};

function targetOf(event: BackendEvent["event"]): string {
  const object = event.object;
  if (!object) {
    return event.actor?.exe ?? "";
  }
  if (object.path) {
    return object.path;
  }
  if (object.exe) {
    return object.exe;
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

export async function backendGet(path: string): Promise<Response> {
  const backend = process.env.SHIELDOPS_BACKEND_URL;
  const token = process.env.SHIELDOPS_ADMIN_TOKEN;
  if (!backend || !token) {
    throw new Error("The backend is not connected.");
  }
  return fetch(`${backend.replace(/\/$/, "")}${path}`, {
    headers: { authorization: `Bearer ${token}` },
    cache: "no-store",
  });
}

export function backendConfigured(): boolean {
  return Boolean(process.env.SHIELDOPS_BACKEND_URL && process.env.SHIELDOPS_ADMIN_TOKEN);
}

export async function loadConsoleEvents(query = ""): Promise<{
  sample: boolean;
  events: SampleEvent[];
}> {
  if (!backendConfigured()) {
    return { sample: true, events: listEvents() };
  }
  const response = await backendGet(`/v1/events${query}`);
  if (!response.ok) {
    throw new Error("The backend event list could not be loaded.");
  }
  const body = (await response.json()) as { events?: BackendEvent[] };
  return { sample: false, events: (body.events ?? []).map(fromBackend) };
}

export async function loadConsoleEvent(
  id: string,
): Promise<{
  sample: boolean;
  event: SampleEvent;
  detail: Record<string, unknown> | null;
} | null> {
  if (!backendConfigured()) {
    const event = getEvent(id);
    if (!event) {
      return null;
    }
    return { sample: true, event, detail: null };
  }
  const response = await backendGet("/v1/events");
  if (!response.ok) {
    throw new Error("The backend event list could not be loaded.");
  }
  const body = (await response.json()) as { events?: BackendEvent[] };
  const row = (body.events ?? []).find((item) => item.event.id === id);
  if (!row) {
    return null;
  }
  return {
    sample: false,
    event: fromBackend(row),
    detail: {
      device_id: row.device_id ?? null,
      actor: row.event.actor ?? null,
      object: row.event.object ?? null,
      attribution: row.event.attribution ?? null,
      decision: row.decision ?? null,
    },
  };
}
