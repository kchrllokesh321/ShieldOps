import { proxyBackend } from "@/lib/backend";

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> },
) {
  const { id } = await context.params;
  return proxyBackend(`/v1/devices/${encodeURIComponent(id)}`);
}
