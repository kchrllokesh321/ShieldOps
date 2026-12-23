"use client";

import { useEffect, useState } from "react";
import { AppHeader } from "@/components/app-header";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Textarea } from "@/components/ui/textarea";

export default function PoliciesPage() {
  const [published, setPublished] = useState<string>("");
  const [draft, setDraft] = useState("");
  const [signed, setSigned] = useState("");
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/policies")
      .then(async (response) => {
        const body = await response.json();
        if (!response.ok) throw new Error(body.error ?? "Policies could not be loaded.");
        const current = body.policies?.[0]?.body ?? "";
        setPublished(current);
        setDraft(current);
        setStatus(
          body.policies?.[0]
            ? `${body.policies[0].policy_id} version ${body.policies[0].version}`
            : "No policy is published.",
        );
      })
      .catch((reason: unknown) => {
        setError(reason instanceof Error ? reason.message : "Load failed.");
      });
  }, []);

  async function post(path: string, body: unknown) {
    setError(null);
    setResult(null);
    const response = await fetch(path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    const payload = await response.json();
    if (!response.ok) {
      setError(payload.detail ?? payload.error ?? "The request was refused.");
      return;
    }
    setResult(JSON.stringify(payload, null, 2));
  }

  async function publish() {
    setError(null);
    setResult(null);
    const response = await fetch("/api/policies/publish", {
      method: "POST",
      headers: { "content-type": "text/yaml" },
      body: signed,
    });
    const payload = await response.json();
    if (!response.ok) {
      setError(payload.detail ?? payload.error ?? "The signed policy was refused.");
      return;
    }
    setResult(JSON.stringify(payload, null, 2));
  }

  async function keepObserve() {
    await post("/api/mode", { mode: "enforce" });
  }

  const diff =
    draft === published
      ? "The draft matches the published policy."
      : "The draft differs from the published policy. Publishing still requires a signature from the offline policy key.";

  return (
    <div className="min-h-full bg-background text-foreground">
      <AppHeader />
      <main className="mx-auto grid max-w-6xl gap-4 px-4 py-6 pb-20">
        <Card>
          <CardHeader>
            <CardTitle>Policies</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-4">
            <p className="text-sm text-muted-foreground">
              {status ?? "Loading policies…"} The backend does not hold the policy
              private key. A draft can be checked here. A device installs a policy
              only after the signed bundle passes its own trust checks. Enforcement
              stays unavailable.
            </p>
            {error ? <p className="text-sm text-destructive">{error}</p> : null}
            <Textarea
              value={draft}
              onChange={(event) => setDraft(event.target.value)}
              rows={16}
              aria-label="Policy draft"
            />
            <p className="text-sm">{diff}</p>
            <div className="flex flex-wrap gap-2">
              <Button onClick={() => post("/api/policies/validate", { policy: draft, target_os: "linux" })}>
                Validate draft
              </Button>
              <Button
                variant="outline"
                onClick={() => post("/api/policies/dry-run", { policy: draft, target_os: "linux" })}
              >
                Dry-run last 7 days
              </Button>
              <Button variant="outline" onClick={keepObserve}>
                Request enforcement
              </Button>
            </div>
            <p className="text-sm text-muted-foreground">
              Dry-run re-evaluates events already uploaded to this backend. It
              does not rebuild the original process ancestry, so a dry-run
              outcome can differ from the decision stored with the event. A
              dry-run never blocks.
            </p>
            <Textarea
              value={signed}
              onChange={(event) => setSigned(event.target.value)}
              rows={8}
              placeholder="Paste a policy signed by the offline policy key."
              aria-label="Signed policy"
            />
            <Button onClick={publish}>Publish signed policy</Button>
            {result ? (
              <pre className="max-h-80 overflow-auto rounded-md bg-muted p-3 text-xs">{result}</pre>
            ) : null}
          </CardContent>
        </Card>
      </main>
    </div>
  );
}
