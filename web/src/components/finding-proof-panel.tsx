"use client";
import * as React from "react";

import { ShieldCheckIcon } from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { FindingProof, FindingProofState, FindingProofTrial, FindingVerification } from "@/lib/types";

const PROOF_STATES: FindingProofState[] = ["asserted", "candidate", "proven", "refuted", "unverifiable"];

function proofState(value: string | undefined): FindingProofState {
  return PROOF_STATES.includes(value as FindingProofState) ? (value as FindingProofState) : "asserted";
}

const stateVariant: Record<FindingProofState, "default" | "secondary" | "destructive" | "outline"> = {
  asserted: "outline",
  candidate: "secondary",
  proven: "default",
  refuted: "destructive",
  unverifiable: "secondary",
};

const outcomeVariant: Record<FindingProofTrial["outcome"], "default" | "destructive" | "outline"> = {
  pass: "default",
  info: "outline",
  fail: "destructive",
  error: "destructive",
};

/** The proof state of a finding as a badge. An unknown or missing state reads as asserted. */
export function FindingProofBadge({ state, className }: { state?: string; className?: string }) {
  const { ui } = useUITranslation();
  const known = proofState(state);
  return (
    <Badge variant={stateVariant[known]} className={className} title={ui(`findingProof.help.${known}`)}>
      {ui(`findingProof.state.${known}`)}
    </Badge>
  );
}

// What a run decided, or where it stands while it has not decided.
function runLabel(ui: UITranslate, run: FindingVerification) {
  if (run.status === "completed" && run.verdict) return ui(`findingProof.state.${run.verdict}`);
  return ui(`findingProof.run.${run.status}`);
}

function runVariant(run: FindingVerification) {
  if (run.status === "completed" && run.verdict) return stateVariant[run.verdict];
  return "secondary" as const;
}

function TrialRow({ trial }: { trial: FindingProofTrial }) {
  const { ui } = useUITranslation();
  const values = Object.entries(trial.values ?? {})
    .map(([name, value]) => `${name}=${value}`)
    .join("  ");
  return (
    <li className="flex min-w-0 flex-col gap-1 border-b py-2 last:border-b-0">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="text-muted-foreground tabular-nums">{trial.seq}</span>
        <span className="font-medium">{trial.role}</span>
        <Badge variant={outcomeVariant[trial.outcome] ?? "destructive"} className="px-1.5 py-0 text-[10px]">
          {ui(`findingProof.outcome.${trial.outcome}`)}
        </Badge>
        {trial.status ? <span className="text-muted-foreground">HTTP {trial.status}</span> : null}
        {trial.latency_ms != null && trial.url ? (
          <span className="text-muted-foreground tabular-nums">{trial.latency_ms} ms</span>
        ) : null}
        {trial.body_bytes != null && trial.url ? (
          <span className="text-muted-foreground tabular-nums">
            {trial.body_bytes} {ui("findingProof.bytes")}
          </span>
        ) : null}
      </div>
      {trial.url ? (
        <code className="break-all text-[11px] text-muted-foreground">
          {trial.method} {trial.url}
        </code>
      ) : null}
      {values ? <code className="break-all text-[11px]">{values}</code> : null}
      {trial.note ? <p className="text-xs">{trial.note}</p> : null}
      {trial.firewall ? (
        <p className="text-xs text-amber-600 dark:text-amber-500">
          {ui("findingProof.firewall", { firewall: trial.firewall })}
        </p>
      ) : null}
    </li>
  );
}

function RunDetail({ run }: { run: FindingVerification }) {
  const { ui } = useUITranslation();
  const trials = run.trials ?? [];
  const assumptions = run.assumptions ?? [];
  return (
    <div className="flex min-w-0 flex-col gap-2 rounded-lg border p-3">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={runVariant(run)}>{runLabel(ui, run)}</Badge>
        {run.status === "completed" ? (
          <span className="text-xs">{ui(`findingProof.level.${Math.min(Math.max(run.level, 0), 3)}`)}</span>
        ) : null}
        <span className="text-muted-foreground text-xs">
          #{run.id} · {ui(`findingProof.origin.${run.origin}`)} ·{" "}
          {new Date(run.created_at).toLocaleString(ui("screen.91610255157661"))}
        </span>
      </div>
      {run.reason ? <code className="text-xs">{run.reason}</code> : null}
      {run.detail ? <p className="text-sm">{run.detail}</p> : null}
      {assumptions.length > 0 ? (
        <div className="text-xs">
          <p className="font-medium">{ui("findingProof.assumptions")}</p>
          <ul className="list-disc pl-4 text-muted-foreground">
            {assumptions.map((text) => (
              <li key={text}>{text}</li>
            ))}
          </ul>
        </div>
      ) : null}
      {trials.length > 0 ? (
        <details>
          <summary className="cursor-pointer font-medium text-xs">
            {ui("findingProof.trials", { n: trials.length })}
          </summary>
          <ul className="mt-1">
            {trials.map((trial) => (
              <TrialRow key={trial.seq} trial={trial} />
            ))}
          </ul>
        </details>
      ) : null}
    </div>
  );
}

export function FindingProofPanel({
  findingId,
  contextTask,
  readOnly = false,
  onChanged,
}: {
  findingId: string;
  contextTask?: string;
  readOnly?: boolean;
  onChanged?: () => void;
}) {
  const { ui } = useUITranslation();
  const [proof, setProof] = React.useState<FindingProof | null>(null);
  const [error, setError] = React.useState("");
  const [starting, setStarting] = React.useState(false);
  const requestSeq = React.useRef(0);
  const wasRunning = React.useRef(false);

  const load = React.useCallback(async () => {
    const seq = ++requestSeq.current;
    try {
      const next = await api.findingProof(findingId, contextTask);
      if (seq !== requestSeq.current) return;
      const finished = wasRunning.current && !next.running;
      wasRunning.current = next.running;
      setProof(next);
      setError("");
      if (finished) onChanged?.();
    } catch (e) {
      if (seq === requestSeq.current) setError((e as Error).message);
    }
  }, [findingId, contextTask, onChanged]);

  React.useEffect(() => {
    void load();
    return () => {
      requestSeq.current++;
    };
  }, [load]);

  // A run takes seconds, not minutes: poll briskly while one is open.
  React.useEffect(() => {
    if (error || !proof?.running) return;
    const timer = setTimeout(() => void load(), 2000);
    return () => clearTimeout(timer);
  }, [error, proof, load]);

  const verify = async () => {
    setStarting(true);
    try {
      await api.verifyFindingProof(findingId, contextTask);
      wasRunning.current = true;
      toast.success(ui("findingProof.started"));
      await load();
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setStarting(false);
    }
  };

  const state = proofState(proof?.state);
  const spec = proof?.claim?.spec ?? {};
  const recorded = [spec.proof_traffic_id, spec.owner_traffic_id, spec.other_traffic_id].filter(
    (id): id is string => typeof id === "string" && id !== "",
  );
  const [latest, ...earlier] = proof?.verifications ?? [];
  const canVerify = !!proof?.claim && proof.mode !== "off" && !proof.running && !readOnly;

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1.5">
          <CardTitle className="flex items-center gap-2">
            <ShieldCheckIcon className="size-4" aria-hidden="true" />
            {ui("findingProof.title")}
            {proof ? <FindingProofBadge state={state} /> : null}
          </CardTitle>
          <CardDescription>{ui("findingProof.description")}</CardDescription>
        </div>
        {proof?.running ? (
          <Button variant="outline" size="sm" disabled>
            <Spinner data-icon="inline-start" aria-hidden="true" />
            {ui("findingProof.running")}
          </Button>
        ) : null}
        {canVerify ? (
          <Button size="sm" onClick={() => void verify()} disabled={starting}>
            {ui("findingProof.verifyNow")}
          </Button>
        ) : null}
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error ? (
          <Alert variant="destructive">
            <AlertDescription>
              {ui("findingProof.loadFailed")}
              {error}
              <Button variant="outline" size="sm" onClick={() => void load()}>
                {ui("common.retry")}
              </Button>
            </AlertDescription>
          </Alert>
        ) : null}
        {!error && proof === null ? <Skeleton className="h-16 w-full" /> : null}
        {!error && proof ? (
          <>
            <p className="text-sm">{ui(`findingProof.help.${state}`)}</p>
            {proof.mode === "off" ? <p className="text-muted-foreground text-xs">{ui("findingProof.off")}</p> : null}
            {proof.enforced && proof.gate ? (
              <p className="text-xs">
                <Badge variant={proof.gate === "established" ? "default" : "outline"} className="mr-2">
                  {ui(`findingProof.gate.${proof.gate}`)}
                </Badge>
                <span className="text-muted-foreground">
                  {ui(`findingProof.gateHelp.${proof.gate}`, { level: proof.required_level ?? 2 })}
                </span>
              </p>
            ) : null}
            {proof.claim ? (
              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
                <dt className="text-muted-foreground">{ui("findingProof.claimClass")}</dt>
                <dd>
                  <code>{proof.claim.class || ui("findingProof.unparsed")}</code>
                </dd>
                <dt className="text-muted-foreground">{ui("findingProof.claimOracle")}</dt>
                <dd>
                  <code>{proof.claim.oracle || ui("findingProof.unparsed")}</code>
                </dd>
                {recorded.length > 0 ? (
                  <>
                    <dt className="text-muted-foreground">{ui("findingProof.claimRecorded")}</dt>
                    <dd>
                      <code className="break-all">{recorded.join(", ")}</code>
                    </dd>
                  </>
                ) : null}
                <dt className="text-muted-foreground">{ui("findingProof.claimsUsed")}</dt>
                <dd className="tabular-nums">
                  {proof.claims_used} / {proof.claims_max}
                </dd>
              </dl>
            ) : null}
            {latest ? <RunDetail run={latest} /> : null}
            {earlier.length > 0 ? (
              <details>
                <summary className="cursor-pointer font-medium text-xs">
                  {ui("findingProof.earlier", { n: earlier.length })}
                </summary>
                <div className="mt-2 flex flex-col gap-2">
                  {earlier.map((run) => (
                    <RunDetail key={run.id} run={run} />
                  ))}
                </div>
              </details>
            ) : null}
          </>
        ) : null}
      </CardContent>
    </Card>
  );
}
