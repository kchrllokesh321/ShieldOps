import { loadConsoleEvent } from "@/lib/events";
import { saveExplanation } from "@/lib/store";
import { commandPayload, crossSiteWrite } from "@/lib/guard";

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
  if (!body || typeof body !== "object") {
    return Response.json({ error: "explanation body is required" }, { status: 400 });
  }
  const eventId = "eventId" in body ? body.eventId : null;
  const text = "text" in body ? body.text : null;
  if (typeof eventId !== "string" || typeof text !== "string") {
    return Response.json(
      { error: "eventId and text must be strings" },
      { status: 400 },
    );
  }
  const loaded = await loadConsoleEvent(eventId).catch(() => null);
  if (!loaded) {
    return Response.json({ error: "event not found" }, { status: 404 });
  }
  if (text.length === 0 || text.length > 4000) {
    return Response.json(
      { error: "explanation text must be 1 to 4000 characters" },
      { status: 400 },
    );
  }
  const explanation = saveExplanation(eventId, text);
  return Response.json({
    explanation,
    displayOnly: true,
    executed: false,
  });
}
