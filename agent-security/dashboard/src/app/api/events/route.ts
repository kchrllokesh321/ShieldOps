import { listEvents } from "@/lib/store";
import { commandPayload, crossSiteWrite } from "@/lib/guard";

export async function GET() {
  return Response.json({
    sample: true,
    enforcement: "unavailable",
    events: listEvents(),
  });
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
