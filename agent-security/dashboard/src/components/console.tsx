"use client";

import { useEffect, useRef, useState } from "react";
import { AppHeader } from "@/components/app-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

type SampleEvent = {
  id: string;
  ts: string;
  agent: string;
  kind: string;
  target: string;
  decision: string;
  severity: string;
};

export function Console() {
  const [events, setEvents] = useState<SampleEvent[] | null>(null);
  const [sample, setSample] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [explanation, setExplanation] = useState("");
  const [saved, setSaved] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [agent, setAgent] = useState("");
  const [kind, setKind] = useState("");
  const [decision, setDecision] = useState("");
  const [detail, setDetail] = useState<string | null>(null);
  const explanationBox = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    let cancelled = false;
    const params = new URLSearchParams();
    if (agent) params.set("agent", agent);
    if (kind) params.set("kind", kind);
    if (decision) params.set("decision", decision);
    const query = params.toString();
    fetch(query ? `/api/events?${query}` : "/api/events")
      .then(async (response) => {
        if (!response.ok) {
          throw new Error("The event list could not be loaded.");
        }
        return response.json();
      })
      .then((body) => {
        if (!cancelled) {
          setEvents(body.events ?? []);
          setSample(body.sample !== false);
        }
      })
      .catch((reason: unknown) => {
        if (!cancelled) {
          setError(reason instanceof Error ? reason.message : "Load failed.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [agent, kind, decision]);

  const current = events?.find((event) => event.id === selected) ?? null;

  async function openEvent(id: string) {
    setSelected(id);
    setSaveError(null);
    setSaved(null);
    const response = await fetch(`/api/events/${id}`);
    if (!response.ok) {
      setSaveError("That event could not be opened.");
      return;
    }
    const body = await response.json();
    setExplanation(body.explanation?.text ?? "");
    setSaved(body.explanation?.text ?? null);
    setDetail(body.detail ? JSON.stringify(body.detail, null, 2) : null);
    explanationBox.current?.scrollIntoView({ behavior: "smooth", block: "center" });
  }

  async function save() {
    if (!selected) {
      return;
    }
    setSaveError(null);
    const response = await fetch("/api/explanations", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ eventId: selected, text: explanation }),
    });
    const body = await response.json();
    if (!response.ok) {
      setSaveError(body.error ?? "The explanation was not saved.");
      return;
    }
    setSaved(body.explanation.text);
  }

  return (
    <div className="min-h-full bg-background text-foreground">
      <AppHeader />
      <main className="mx-auto grid max-w-6xl gap-4 px-4 py-6 pb-20 lg:grid-cols-[minmax(0,1.4fr)_minmax(18rem,0.8fr)]">
        <Card>
          <CardHeader>
            <CardTitle>Recorded agent activity</CardTitle>
            <CardDescription>
              {sample
                ? "Sample observations for this console. The backend is not connected. Enforcement is unavailable."
                : "Events uploaded by an enrolled device. Enforcement is unavailable."}
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="mb-4 grid gap-2 sm:grid-cols-3">
              <Input
                value={agent}
                onChange={(event) => setAgent(event.target.value)}
                placeholder="Filter by agent"
                aria-label="Filter by agent"
              />
              <Input
                value={kind}
                onChange={(event) => setKind(event.target.value)}
                placeholder="Filter by action"
                aria-label="Filter by action"
              />
              <Input
                value={decision}
                onChange={(event) => setDecision(event.target.value)}
                placeholder="Filter by decision"
                aria-label="Filter by decision"
              />
            </div>
            {error ? (
              <p className="text-sm text-destructive">{error}</p>
            ) : events === null ? (
              <p className="text-sm text-muted-foreground">Loading events…</p>
            ) : events.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No agent events are stored for this console.
              </p>
            ) : (
              <>
                <div className="grid gap-2 md:hidden">
                  {events.map((event) => (
                    <button
                      key={event.id}
                      type="button"
                      className="rounded-lg border px-3 py-3 text-left"
                      onClick={() => openEvent(event.id)}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs">
                          {event.ts.slice(11, 19)}
                        </span>
                        <Badge variant="outline">{event.decision}</Badge>
                      </div>
                      <p className="mt-1 text-sm">
                        {event.agent} · {event.kind}
                      </p>
                      <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
                        {event.target}
                      </p>
                    </button>
                  ))}
                </div>
                <div className="hidden md:block">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead>Time</TableHead>
                        <TableHead>Agent</TableHead>
                        <TableHead>Action</TableHead>
                        <TableHead>Target</TableHead>
                        <TableHead>Decision</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {events.map((event) => (
                        <TableRow
                          key={event.id}
                          className="cursor-pointer"
                          onClick={() => openEvent(event.id)}
                        >
                          <TableCell className="font-mono text-xs">
                            {event.ts.slice(11, 19)}
                          </TableCell>
                          <TableCell>{event.agent}</TableCell>
                          <TableCell className="font-mono text-xs">
                            {event.kind}
                          </TableCell>
                          <TableCell className="max-w-48 truncate">
                            {event.target}
                          </TableCell>
                          <TableCell>
                            <Badge variant="outline">{event.decision}</Badge>
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
              </>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Explanation</CardTitle>
            <CardDescription>
              Explanation text is stored for display. It is not evaluated as
              policy and it is not executed.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3">
            {current ? (
              <>
                <p className="text-sm">
                  {current.kind} on {current.target}
                </p>
                <Textarea
                  ref={explanationBox}
                  value={explanation}
                  onChange={(event) => setExplanation(event.target.value)}
                  placeholder="Write a display-only explanation for this event."
                  rows={6}
                />
                <Button onClick={save}>Save explanation</Button>
                {saveError ? (
                  <p className="text-sm text-destructive">{saveError}</p>
                ) : null}
                {saved ? (
                  <p className="whitespace-pre-wrap rounded-md bg-muted p-3 text-sm">
                    {saved}
                  </p>
                ) : (
                  <p className="text-sm text-muted-foreground">
                    No explanation is stored for this event.
                  </p>
                )}
                {detail ? (
                  <pre className="max-h-64 overflow-auto rounded-md bg-muted p-3 text-xs">
                    {detail}
                  </pre>
                ) : (
                  <p className="text-sm text-muted-foreground">
                    Process chain and arguments are shown when the uploaded event
                    includes them.
                  </p>
                )}
              </>
            ) : (
              <p className="text-sm text-muted-foreground">
                Select an event to read or write its explanation.
              </p>
            )}
          </CardContent>
        </Card>
      </main>
    </div>
  );
}
