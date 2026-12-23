import { backendConfigured, backendGet } from "@/lib/events";

export async function proxyBackend(path: string): Promise<Response> {
  if (!backendConfigured()) {
    return Response.json(
      { error: "The backend is not connected.", connected: false },
      { status: 503 },
    );
  }
  const response = await backendGet(path);
  const body = await response.json().catch(() => ({
    error: "The backend response could not be read.",
  }));
  return Response.json(body, { status: response.status });
}

export async function proxyBackendWrite(
  path: string,
  request: Request,
): Promise<Response> {
  const backend = process.env.SHIELDOPS_BACKEND_URL;
  const token = process.env.SHIELDOPS_ADMIN_TOKEN;
  if (!backend || !token) {
    return Response.json(
      { error: "The backend is not connected.", connected: false },
      { status: 503 },
    );
  }
  const body = await request.text();
  const response = await fetch(`${backend.replace(/\/$/, "")}${path}`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-type": request.headers.get("content-type") ?? "application/json",
    },
    body,
    cache: "no-store",
  });
  const text = await response.text();
  const contentType = response.headers.get("content-type") ?? "application/json";
  return new Response(text, {
    status: response.status,
    headers: { "content-type": contentType },
  });
}
