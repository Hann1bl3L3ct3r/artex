"use client";

import * as React from "react";

import { EyeIcon, EyeOffIcon, KeyRoundIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Asset, AssetAuthEntry } from "@/lib/types";

// Mirrors db.AuthTypes / db.AuthStatuses on the server.
const AUTH_TYPES = ["password", "token", "api_key", "cookie", "ssh_key", "hash", "other"];
const AUTH_STATUSES = ["unverified", "valid", "invalid"];
const NO_STATUS = "unverified";
const SOURCE_LABEL: Record<string, string> = { agent: "found by agent", operator: "operator" };
const PLAINTEXT_NOTE =
  "Stored in plaintext and shown to the agents of every task that has recorded this target, and of any task with Share global assets on. Agents send it to the model provider.";

// Default ports of the services a credential is usually for; the port field is
// filled from this when it is still empty.
const SERVICE_PORTS: Record<string, number> = {
  ssh: 22,
  ftp: 21,
  telnet: 23,
  smb: 445,
  rdp: 3389,
  winrm: 5985,
  ldap: 389,
  mssql: 1433,
  mysql: 3306,
  postgres: 5432,
  redis: 6379,
  vnc: 5900,
  snmp: 161,
};

function text(v: unknown): string {
  return typeof v === "string" ? v : "";
}

// An entry keeps its secret under "password" or "token". Rows recorded before the
// format was fixed may pair an older type with either one, so the field that
// already holds a value wins over what the type would suggest.
function secretField(entry: AssetAuthEntry): "password" | "token" {
  if (text(entry.password) !== "") return "password";
  if (text(entry.token) !== "") return "token";
  return text(entry.type) === "password" ? "password" : "token";
}

function entryLabel(entry: AssetAuthEntry): string {
  return text(entry.username) || text(entry.type) || "credential";
}

function isIncomplete(entry: AssetAuthEntry): boolean {
  return text(entry.username).trim() === "" && text(entry[secretField(entry)]) === "";
}

// Changing the type moves the secret to the field that type uses.
function withType(entry: AssetAuthEntry, type: string): AssetAuthEntry {
  const from = secretField(entry);
  const to = type === "password" ? "password" : "token";
  if (from === to) return { ...entry, type };
  return { ...entry, type, [from]: "", [to]: text(entry[from]) };
}

/** What a service or ip asset is called in a table cell or a dialog title. */
export function assetLabel(asset: Asset): string {
  if (asset.type === "ip") return asset.ip ?? String(asset.id);
  if (asset.url) return asset.url;
  // The server omits empty fields, so an absent value is undefined, never "".
  const host = asset.domain ?? asset.ip ?? String(asset.id);
  return asset.port ? `${host}:${asset.port}` : host;
}

// The fields of one credential, shared by the per-asset editor and "Add credential".
function AuthEntryFields({
  entry,
  shown,
  onChange,
  onToggleShown,
  onRemove,
}: {
  entry: AssetAuthEntry;
  shown: boolean;
  onChange: (next: AssetAuthEntry) => void;
  onToggleShown: () => void;
  onRemove?: () => void;
}) {
  const type = text(entry.type) || "password";
  const field = secretField(entry);
  const source = text(entry.source);
  const types = AUTH_TYPES.includes(type) ? AUTH_TYPES : [type, ...AUTH_TYPES];
  return (
    <div className="flex flex-col gap-2 rounded-lg border p-2.5">
      <div className="flex items-center gap-2">
        <Select value={type} onValueChange={(v) => onChange(withType(entry, v))}>
          <SelectTrigger size="sm" className="w-32" aria-label="Type">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              {types.map((t) => (
                <SelectItem key={t} value={t}>
                  {t}
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
        <Select value={text(entry.status) || NO_STATUS} onValueChange={(v) => onChange({ ...entry, status: v })}>
          <SelectTrigger size="sm" className="w-32" aria-label="Status">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              {AUTH_STATUSES.map((s) => (
                <SelectItem key={s} value={s}>
                  {s}
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
        <Badge variant={source === "agent" ? "secondary" : "outline"}>{SOURCE_LABEL[source] ?? "new"}</Badge>
        {onRemove && (
          <Button
            variant="ghost"
            size="icon"
            className="ml-auto size-7 text-muted-foreground hover:text-destructive"
            onClick={onRemove}
            aria-label={`Remove credential ${entryLabel(entry)}`}
          >
            <Trash2Icon className="size-3.5" />
          </Button>
        )}
      </div>
      <div className="flex items-start gap-2">
        <Input
          className="w-56 font-mono text-xs"
          placeholder="Username (with domain if any)"
          aria-label="Username"
          autoComplete="off"
          value={text(entry.username)}
          onChange={(e) => onChange({ ...entry, username: e.target.value })}
        />
        {type === "ssh_key" && shown ? (
          <Textarea
            className="min-h-24 flex-1 font-mono text-xs"
            placeholder="Private key"
            aria-label="Private key"
            value={text(entry[field])}
            onChange={(e) => onChange({ ...entry, [field]: e.target.value })}
          />
        ) : (
          <Input
            className="flex-1 font-mono text-xs"
            type={shown ? "text" : "password"}
            placeholder={field === "password" ? "Password" : "Token, key, cookie or hash"}
            aria-label={field === "password" ? "Password" : "Secret"}
            autoComplete="new-password"
            value={text(entry[field])}
            onChange={(e) => onChange({ ...entry, [field]: e.target.value })}
          />
        )}
        <Button
          variant="ghost"
          size="icon"
          className="size-8 shrink-0 text-muted-foreground"
          onClick={onToggleShown}
          aria-label={shown ? "Hide the secret" : "Show the secret"}
        >
          {shown ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
        </Button>
      </div>
      <Input
        className="text-xs"
        placeholder="Note: what it gives access to, where it came from"
        aria-label="Note"
        value={text(entry.description)}
        onChange={(e) => onChange({ ...entry, description: e.target.value })}
      />
    </div>
  );
}

interface Row {
  key: number;
  entry: AssetAuthEntry;
  shown: boolean;
}

/**
 * The credentials cell of a service or ip row, and the editor behind it.
 * Saving replaces the asset's whole list, so removing a row removes the entry.
 */
export function AssetAuthDialog({ asset, onSaved }: { asset: Asset; onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [rows, setRows] = React.useState<Row[]>([]);
  const [busy, setBusy] = React.useState(false);
  const nextKey = React.useRef(0);
  const stored = asset.auth ?? [];

  React.useEffect(() => {
    if (!open) return;
    setRows((asset.auth ?? []).map((entry) => ({ key: nextKey.current++, entry: { ...entry }, shown: false })));
  }, [open, asset]);

  const update = (key: number, change: Partial<Row>) => {
    setRows((prev) => prev.map((row) => (row.key === key ? { ...row, ...change } : row)));
  };

  const add = () => {
    setRows((prev) => [...prev, { key: nextKey.current++, entry: { type: "password" }, shown: true }]);
  };

  const submit = async () => {
    setBusy(true);
    try {
      await api.setAssetAuth(
        asset.id,
        rows.map((row) => row.entry),
      );
      toast.success(rows.length === 0 ? "Credentials cleared" : `Saved ${rows.length} credentials`);
      setOpen(false);
      onSaved();
    } catch (e) {
      toast.error(`Save failed: ${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <button
          type="button"
          className="flex max-w-56 flex-wrap items-center gap-x-2 gap-y-0.5 rounded px-1 py-0.5 text-left hover:bg-muted"
          aria-label={`Edit credentials of ${assetLabel(asset)}`}
        >
          {stored.length === 0 ? (
            <span className="inline-flex items-center gap-1 text-xs text-muted-foreground">
              <PlusIcon className="size-3" />
              Add
            </span>
          ) : (
            stored.map((entry, i) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: entries have no id and the list is replaced as a whole.
              <span key={i} className="inline-flex items-center gap-1 text-[11px]">
                <KeyRoundIcon className="size-3 text-muted-foreground" />
                <span className="font-mono">{entryLabel(entry)}</span>
              </span>
            ))
          )}
        </button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>Credentials · {assetLabel(asset)}</DialogTitle>
          <DialogDescription>{PLAINTEXT_NOTE} Agents add what they find here as well.</DialogDescription>
        </DialogHeader>

        <div className="flex max-h-[55vh] flex-col gap-3 overflow-auto py-1 pr-1">
          {rows.length === 0 && <p className="py-6 text-center text-sm text-muted-foreground">No credentials.</p>}
          {rows.map((row) => (
            <AuthEntryFields
              key={row.key}
              entry={row.entry}
              shown={row.shown}
              onChange={(entry) => update(row.key, { entry })}
              onToggleShown={() => update(row.key, { shown: !row.shown })}
              onRemove={() => setRows((prev) => prev.filter((r) => r.key !== row.key))}
            />
          ))}
        </div>

        <DialogFooter className="sm:justify-between">
          <Button variant="outline" onClick={add} disabled={busy || rows.length >= 50}>
            <PlusIcon /> Add credential
          </Button>
          <div className="flex gap-2">
            <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
              Cancel
            </Button>
            <Button onClick={submit} disabled={busy || rows.some((row) => isIncomplete(row.entry))}>
              {busy ? "Saving…" : "Save"}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

type TargetKind = "web" | "service" | "host";

const TARGET_KINDS: { key: TargetKind; label: string }[] = [
  { key: "web", label: "Web application" },
  { key: "service", label: "Network service (SSH, FTP, SMB, RDP…)" },
  { key: "host", label: "Host" },
];

// An address typed as the host of a network service is stored as an IP when it
// is one and as a domain otherwise; the server rejects a hostname in the ip field.
function isIPAddress(value: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(value) || (value.includes(":") && /^[0-9a-fA-F:.]+$/.test(value));
}

/**
 * Adds one credential to a target the operator names. The target - a web
 * application, a network service or a host - is created if the asset store does
 * not have it yet, so a credential can be entered before anything was scanned.
 */
export function AddCredentialDialog({ onSaved }: { onSaved: () => void }) {
  const [open, setOpen] = React.useState(false);
  const [kind, setKind] = React.useState<TargetKind>("web");
  const [url, setURL] = React.useState("");
  const [host, setHost] = React.useState("");
  const [service, setService] = React.useState("ssh");
  const [port, setPort] = React.useState("22");
  const [entry, setEntry] = React.useState<AssetAuthEntry>({ type: "password" });
  const [shown, setShown] = React.useState(true);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (!open) return;
    setKind("web");
    setURL("");
    setHost("");
    setService("ssh");
    setPort("22");
    setEntry({ type: "password" });
    setShown(true);
  }, [open]);

  const changeService = (value: string) => {
    const known = Object.values(SERVICE_PORTS).map(String);
    const next = SERVICE_PORTS[value.trim().toLowerCase()];
    // Follow the service's default port unless the operator typed one of their own.
    if (next && (port === "" || known.includes(port))) setPort(String(next));
    setService(value);
  };

  const portNumber = Number(port);
  const address = host.trim();
  let target: Record<string, unknown> | null = null;
  if (kind === "web") {
    if (/^https?:\/\/\S+$/i.test(url.trim())) target = { type: "service", url: url.trim() };
  } else if (kind === "service") {
    if (address && service.trim() && Number.isInteger(portNumber) && portNumber >= 1 && portNumber <= 65535) {
      target = {
        type: "service",
        service_name: service.trim().toLowerCase(),
        port: portNumber,
        ...(isIPAddress(address) ? { ip: address } : { domain: address }),
      };
    }
  } else if (isIPAddress(address)) {
    target = { type: "ip", ip: address };
  }

  const submit = async () => {
    if (!target) return;
    setBusy(true);
    try {
      const res = await api.addAssetCredential({ ...target, auth: [entry] });
      const failure = res.errors?.[0]?.error;
      if (failure) {
        toast.error(`Not saved: ${failure}`);
        return;
      }
      toast.success("Credential saved");
      setOpen(false);
      onSaved();
    } catch (e) {
      toast.error(`Save failed: ${String((e as Error)?.message ?? e)}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm">
          <KeyRoundIcon className="size-4" /> Add credential
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle>Add credential</DialogTitle>
          <DialogDescription>
            Name what the credential is for. The target is created if it is not in the asset store yet and is claimed by
            the company whose scope it matches. {PLAINTEXT_NOTE}
          </DialogDescription>
        </DialogHeader>

        <FieldGroup className="py-1">
          <Field>
            <FieldLabel htmlFor="cred-kind">Used on</FieldLabel>
            <Select value={kind} onValueChange={(v) => setKind(v as TargetKind)}>
              <SelectTrigger id="cred-kind">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {TARGET_KINDS.map((k) => (
                    <SelectItem key={k.key} value={k.key}>
                      {k.label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
          </Field>

          {kind === "web" && (
            <Field>
              <FieldLabel htmlFor="cred-url">URL</FieldLabel>
              <Input
                id="cred-url"
                className="font-mono text-xs"
                placeholder="https://app.example.com"
                value={url}
                onChange={(e) => setURL(e.target.value)}
              />
            </Field>
          )}

          {kind === "service" && (
            <div className="flex items-end gap-2">
              <Field className="flex-1">
                <FieldLabel htmlFor="cred-host">Host (IP or name)</FieldLabel>
                <Input
                  id="cred-host"
                  className="font-mono text-xs"
                  placeholder="10.0.0.5 or fs01.example.com"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                />
              </Field>
              <Field className="w-36">
                <FieldLabel htmlFor="cred-service">Service</FieldLabel>
                <Input
                  id="cred-service"
                  className="font-mono text-xs"
                  list="cred-service-names"
                  value={service}
                  onChange={(e) => changeService(e.target.value)}
                />
                <datalist id="cred-service-names">
                  {Object.keys(SERVICE_PORTS).map((name) => (
                    <option key={name} value={name} />
                  ))}
                </datalist>
              </Field>
              <Field className="w-24">
                <FieldLabel htmlFor="cred-port">Port</FieldLabel>
                <Input
                  id="cred-port"
                  className="font-mono text-xs"
                  inputMode="numeric"
                  value={port}
                  onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))}
                />
              </Field>
            </div>
          )}

          {kind === "host" && (
            <Field>
              <FieldLabel htmlFor="cred-ip">IP address</FieldLabel>
              <Input
                id="cred-ip"
                className="font-mono text-xs"
                placeholder="10.0.0.5"
                value={host}
                onChange={(e) => setHost(e.target.value)}
              />
            </Field>
          )}

          <AuthEntryFields entry={entry} shown={shown} onChange={setEntry} onToggleShown={() => setShown((v) => !v)} />
        </FieldGroup>

        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
            Cancel
          </Button>
          <Button onClick={submit} disabled={busy || !target || isIncomplete(entry)}>
            {busy ? "Saving…" : "Save"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
