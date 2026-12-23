import { loadConsoleEvents } from "@/lib/events";
import { commandPayload, crossSiteWrite } from "@/lib/guard";

export async function GET(request: Request) {
  try {
    const url = new URL(request.url);
    const query = url.searchParams.toString();
    const loaded = await loadConsoleEvents(query ? `?${query}` : "");
    const agent = url.searchParams.get("agent") ?? "";
    const kind = url.searchParams.get("kind") ?? "";
    const decision = url.searchParams.get("decision") ?? "";
    const events = loaded.sample
      ? loaded.events.filter(
          (event) =>
            (!agent || event.agent === agent) &&
            (!kind || event.kind === kind) &&
            (!decision || event.decision === decision),
        )
      : loaded.events;
    return Response.json({
      sample: loaded.sample,
      enforcement: "unavailable",
      events,
    });
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "The event list could not be loaded.";
    return Response.json({ error: message }, { status: 502 });
  }
}

export async function POST(request: Request) {
  if (crossSiteWrite(request)) {
    return Response.json({ error: "cross-site write refused" }, { status: 403 });
  }
  const body = await request.json().catch(() => null);
  if (commandPayload(body)) {
    return Response.json(
      { error: "command payload rejected", executed: false },
      { status: 400 },
    );
  }
  return Response.json(
    { error: "the dashboard API does not accept event writes" },
    { status: 405 },
  );
}
