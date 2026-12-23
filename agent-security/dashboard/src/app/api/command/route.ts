import { commandPayload, crossSiteWrite } from "@/lib/guard";

export async function POST(request: Request) {
  if (crossSiteWrite(request)) {
    return Response.json({ error: "cross-site write refused" }, { status: 403 });
  }
  const body = await request.json().catch(() => ({}));
  if (commandPayload(body) || body) {
    return Response.json(
      {
        error: "the dashboard cannot execute endpoint commands",
        executed: false,
      },
      { status: 400 },
    );
  }
  return Response.json(
    { error: "the dashboard cannot execute endpoint commands", executed: false },
    { status: 400 },
  );
}
