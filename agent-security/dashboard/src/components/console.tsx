"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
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

  useEffect(() => {
    let cancelled = false;
    fetch("/api/events")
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
  }, []);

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
      <header className="border-b">
        <div className="mx-auto flex max-w-6xl flex-col gap-3 px-4 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <p className="text-sm text-muted-foreground">ShieldOps</p>
            <h1 className="text-xl font-semibold">Agent Security</h1>
          </div>
          <nav className="flex flex-wrap gap-2 text-sm">
            <Link className="rounded-md px-3 py-2 hover:bg-muted" href="/">
              Events
            </Link>
            <Link className="rounded-md px-3 py-2 hover:bg-muted" href="/review">
              Enforcement review
            </Link>
          </nav>
        </div>
      </header>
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
