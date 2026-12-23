import { Suspense } from "react";
import { DeviceDetail } from "@/components/device-detail";

export default function DeviceDetailPage() {
  return (
    <Suspense fallback={<p className="px-4 py-6 text-sm">Loading device…</p>}>
      <DeviceDetail />
    </Suspense>
  );
}
