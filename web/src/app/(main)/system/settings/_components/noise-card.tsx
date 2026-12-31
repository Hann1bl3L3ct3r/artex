"use client";

import * as React from "react";

import { GaugeIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";

const NOISE_PROFILES = [
  { value: "off", label: "Off (unthrottled passthrough)" },
  { value: "quiet", label: "Quiet (1 req/s per host, max 2 in-flight)" },
  { value: "balanced", label: "Balanced (5 req/s per host, max 4 in-flight)" },
  { value: "aggressive", label: "Aggressive (15 req/s per host, max 10 in-flight)" },
];

export function NoiseCard() {
  const [profile, setProfile] = React.useState("off");
  const [hosts, setHosts] = React.useState<
    { host: string; requests: number; rate_limited: number; in_flight: number; backoff_until?: string }[]
  >([]);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    void api
      .noiseSettings()
      .then((snap) => {
        setProfile(snap.profile || "off");
        setHosts(snap.hosts ?? []);
      })
      .catch(() => {});
  }, []);

  async function onChange(next: string) {
    setSaving(true);
    try {
      const snap = await api.saveNoiseSettings(next);
      setProfile(snap.profile);
      setHosts(snap.hosts ?? []);
      toast.success(`Target noise governor set to ${snap.profile}`);
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <GaugeIcon className="size-4" />
          Target Noise Governor
          <Badge variant="outline" className="text-xs font-normal">
            {profile}
          </Badge>
        </CardTitle>
        <CardDescription>
          Paces outbound deterministic HTTP verifiers per host with jitter and automatic 429/503 backoff. Off is a strict
          passthrough.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <Select value={profile} disabled={saving} onValueChange={(v) => void onChange(v)}>
            <SelectTrigger className="w-80">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {NOISE_PROFILES.map((p) => (
                <SelectItem key={p.value} value={p.value}>
                  {p.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        {hosts.length > 0 ? (
          <div className="flex flex-wrap gap-1.5 text-xs">
            {hosts.map((h) => (
              <span key={h.host} className="rounded bg-muted px-2 py-0.5 font-mono">
                {h.host}: {h.requests} req{h.rate_limited > 0 ? ` (${h.rate_limited} throttled)` : ""}
              </span>
            ))}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
