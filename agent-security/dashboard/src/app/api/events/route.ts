import { loadConsoleEvents } from "@/lib/events";
import { commandPayload, crossSiteWrite } from "@/lib/guard";

export async function GET() {
  try {
    const loaded = await loadConsoleEvents();
    return Response.json({
      sample: loaded.sample,
      enforcement: "unavailable",
      events: loaded.events,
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
