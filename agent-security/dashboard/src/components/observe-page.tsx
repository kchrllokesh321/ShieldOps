"use client";

import { useEffect, useState } from "react";
import { AppHeader } from "@/components/app-header";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export function ObservePage({
  title,
  path,
  children,
}: {
  title: string;
  path: string;
  children: (body: Record<string, unknown>) => React.ReactNode;
}) {
  const [body, setBody] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch(path)
      .then(async (response) => {
        const payload = await response.json();
        if (!response.ok) {
          throw new Error(payload.error ?? "This page could not be loaded.");
        }
        return payload;
      })
      .then((payload) => {
        if (!cancelled) setBody(payload);
      })
      .catch((reason: unknown) => {
        if (!cancelled) {
          setError(reason instanceof Error ? reason.message : "Load failed.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [path]);

  return (
    <div className="min-h-full bg-background text-foreground">
      <AppHeader />
      <main className="mx-auto grid max-w-6xl gap-4 px-4 py-6 pb-20">
        <Card>
          <CardHeader>
            <CardTitle>{title}</CardTitle>
          </CardHeader>
          <CardContent>
            {error ? (
              <p className="text-sm text-destructive">{error}</p>
            ) : body === null ? (
              <p className="text-sm text-muted-foreground">Loading…</p>
            ) : (
              children(body)
            )}
          </CardContent>
        </Card>
      </main>
    </div>
  );
}
