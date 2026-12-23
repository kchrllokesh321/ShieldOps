export async function GET() {
  return Response.json({
    mode: "observe",
    enforcement: "unavailable",
    note: "Enforcement hooks are not installed. Status stays unavailable.",
  });
}
