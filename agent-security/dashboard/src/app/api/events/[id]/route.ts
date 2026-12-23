import { getEvent, getExplanation } from "@/lib/store";

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> },
) {
  const { id } = await context.params;
  const event = getEvent(id);
  if (!event) {
    return Response.json({ error: "event not found" }, { status: 404 });
  }
  return Response.json({
    sample: true,
    event,
    explanation: getExplanation(id) ?? null,
    enforcement: "unavailable",
  });
}
