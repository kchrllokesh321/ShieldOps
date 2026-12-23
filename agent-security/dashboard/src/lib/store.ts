export type SampleEvent = {
  id: string;
  ts: string;
  agent: string;
  kind: string;
  target: string;
  decision: string;
  severity: string;
};

export type Explanation = {
  eventId: string;
  text: string;
  storedAt: string;
};

const events: SampleEvent[] = [
  {
    id: "evt-ssh-read",
    ts: "2026-12-21T09:00:12Z",
    agent: "claude-code",
    kind: "file.read",
    target: "/home/alice/.ssh/id_ed25519",
    decision: "would_deny",
    severity: "CRITICAL",
  },
  {
    id: "evt-env-read",
    ts: "2026-12-21T09:00:18Z",
    agent: "claude-code",
    kind: "file.read",
    target: "/home/alice/project/.env",
    decision: "would_deny",
    severity: "CRITICAL",
  },
  {
    id: "evt-connect",
    ts: "2026-12-21T09:00:21Z",
    agent: "claude-code",
    kind: "net.connect",
    target: "1.1.1.1:443",
    decision: "alerted",
    severity: "MEDIUM",
  },
  {
    id: "evt-source-read",
    ts: "2026-12-21T09:00:09Z",
    agent: "claude-code",
    kind: "file.read",
    target: "/home/alice/project/src/main.rs",
    decision: "allowed",
    severity: "LOW",
  },
];

const explanations = new Map<string, Explanation>();

export function listEvents(): SampleEvent[] {
  return events;
}

export function getEvent(id: string): SampleEvent | undefined {
  return events.find((event) => event.id === id);
}

export function getExplanation(eventId: string): Explanation | undefined {
  return explanations.get(eventId);
}

export function saveExplanation(eventId: string, text: string): Explanation {
  const explanation = {
    eventId,
    text,
    storedAt: new Date().toISOString(),
  };
  explanations.set(eventId, explanation);
  return explanation;
}
