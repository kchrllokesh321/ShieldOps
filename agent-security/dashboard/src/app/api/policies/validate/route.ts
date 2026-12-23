import { proxyBackendWrite } from "@/lib/backend";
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
  return proxyBackendWrite(
    "/v1/policies/validate",
    new Request(request.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    }),
  );
}
