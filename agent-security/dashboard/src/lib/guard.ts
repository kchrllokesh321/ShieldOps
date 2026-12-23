const COMMAND_KEYS = new Set([
  "command",
  "cmd",
  "exec",
  "shell",
  "script",
  "run",
  "argv",
  "powershell",
  "bash",
  "spawn",
]);

export function commandPayload(value: unknown): boolean {
  if (Array.isArray(value)) {
    return value.some(commandPayload);
  }
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value)) {
      if (COMMAND_KEYS.has(key.toLowerCase())) {
        return true;
      }
      if (commandPayload(child)) {
        return true;
      }
    }
  }
  return false;
}

export function crossSiteWrite(request: Request): boolean {
  const site = request.headers.get("sec-fetch-site");
  return site !== null && site !== "same-origin" && site !== "none";
}
