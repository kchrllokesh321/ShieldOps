import { loadConsoleEvent } from "@/lib/events";
import { getExplanation } from "@/lib/store";

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> },
) {
  const { id } = await context.params;
  try {
    const loaded = await loadConsoleEvent(id);
    if (!loaded) {
      return Response.json({ error: "event not found" }, { status: 404 });
    }
    return Response.json({
      sample: loaded.sample,
      event: loaded.event,
      detail: loaded.detail,
      explanation: getExplanation(id) ?? null,
      enforcement: "unavailable",
    });
  } catch (error) {
    const message =
      error instanceof Error ? error.message : "That event could not be opened.";
    return Response.json({ error: message }, { status: 502 });
  }
}
