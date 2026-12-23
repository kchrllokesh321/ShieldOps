import { crossSiteWrite } from "@/lib/guard";

export async function POST(request: Request) {
  if (crossSiteWrite(request)) {
    return Response.json({ error: "cross-site write refused" }, { status: 403 });
  }
  const backend = process.env.SHIELDOPS_BACKEND_URL;
  const token = process.env.SHIELDOPS_ADMIN_TOKEN;
  if (!backend || !token) {
    return Response.json({ error: "The backend is not connected." }, { status: 503 });
  }
  const policy = await request.text();
  if (!policy.trim()) {
    return Response.json({ error: "signed policy body is required" }, { status: 400 });
  }
  const response = await fetch(`${backend.replace(/\/$/, "")}/v1/policy`, {
    method: "PUT",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": "text/yaml",
    },
    body: policy,
    cache: "no-store",
  });
  const body = await response.json().catch(() => ({
    error: "The backend response could not be read.",
  }));
  return Response.json(body, { status: response.status });
}
