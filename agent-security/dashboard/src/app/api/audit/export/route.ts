import { backendConfigured } from "@/lib/events";

export async function GET() {
  const backend = process.env.SHIELDOPS_BACKEND_URL;
  const token = process.env.SHIELDOPS_ADMIN_TOKEN;
  if (!backendConfigured() || !backend || !token) {
    return Response.json({ error: "The backend is not connected." }, { status: 503 });
  }
  const response = await fetch(`${backend.replace(/\/$/, "")}/v1/audit/export`, {
    headers: { authorization: `Bearer ${token}` },
    cache: "no-store",
  });
  const body = await response.text();
  return new Response(body, {
    status: response.status,
    headers: {
      "content-type": "application/json",
      "content-disposition": "attachment; filename=shieldops-audit.json",
    },
  });
}
