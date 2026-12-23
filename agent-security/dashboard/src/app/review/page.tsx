import Link from "next/link";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";

export default function ReviewPage() {
  return (
    <main className="mx-auto grid max-w-3xl gap-4 px-4 py-8 pb-20">
      <Link className="text-sm text-muted-foreground hover:underline" href="/">
        Back to events
      </Link>
      <Card>
        <CardHeader>
          <CardTitle>Enforcement review</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3 text-sm leading-6">
          <p>
            This console does not install enforcement hooks. Monitor status
            continues to report enforcement as unavailable.
          </p>
          <p>
            A later review can add a hook only where the operating system can
            fail closed without treating an unverified allow as a deny. Until
            that review, observation stays on and blocking stays off.
          </p>
          <p>
            The dashboard talks only to its own API. It has no host shell and no
            route that starts a process on the endpoint.
          </p>
        </CardContent>
      </Card>
    </main>
  );
}
