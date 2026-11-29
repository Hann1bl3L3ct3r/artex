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

interface Row {
  key: number;
  entry: AssetAuthEntry;
  shown: boolean;
}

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

function assetLabel(asset: Asset): string {
  if (asset.type === "ip") return asset.ip ?? String(asset.id);
  if (asset.url) return asset.url;
  // The server omits empty fields, so an absent value is undefined, never "".
  const host = asset.domain ?? asset.ip ?? String(asset.id);
  return asset.port ? `${host}:${asset.port}` : host;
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

  const patch = (key: number, change: Partial<AssetAuthEntry>) => {
    setRows((prev) => prev.map((row) => (row.key === key ? { ...row, entry: { ...row.entry, ...change } } : row)));
  };

  // Changing the type moves the secret to the field that type uses.
  const setType = (row: Row, type: string) => {
    const from = secretField(row.entry);
    const to = type === "password" ? "password" : "token";
    const value = text(row.entry[from]);
    patch(row.key, from === to ? { type } : { type, [from]: "", [to]: value });
  };

  const add = () => {
    setRows((prev) => [...prev, { key: nextKey.current++, entry: { type: "password" }, shown: true }]);
  };

  const incomplete = rows.some(
    (row) => text(row.entry.username).trim() === "" && text(row.entry[secretField(row.entry)]) === "",
  );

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
          <DialogDescription>
            Stored in plaintext and shown to the agents of every task this asset is linked to, which send them to the
            model provider. Agents add what they find here as well.
          </DialogDescription>
        </DialogHeader>

        <div className="flex max-h-[55vh] flex-col gap-3 overflow-auto py-1 pr-1">
          {rows.length === 0 && <p className="py-6 text-center text-sm text-muted-foreground">No credentials.</p>}
          {rows.map((row) => {
            const type = text(row.entry.type) || "password";
            const field = secretField(row.entry);
            const source = text(row.entry.source);
            const types = AUTH_TYPES.includes(type) ? AUTH_TYPES : [type, ...AUTH_TYPES];
            return (
              <div key={row.key} className="flex flex-col gap-2 rounded-lg border p-2.5">
                <div className="flex items-center gap-2">
                  <Select value={type} onValueChange={(v) => setType(row, v)}>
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
                  <Select
                    value={text(row.entry.status) || NO_STATUS}
                    onValueChange={(v) => patch(row.key, { status: v })}
                  >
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
                  <Button
                    variant="ghost"
                    size="icon"
                    className="ml-auto size-7 text-muted-foreground hover:text-destructive"
                    onClick={() => setRows((prev) => prev.filter((r) => r.key !== row.key))}
                    aria-label={`Remove credential ${entryLabel(row.entry)}`}
                  >
                    <Trash2Icon className="size-3.5" />
                  </Button>
                </div>
                <div className="flex items-start gap-2">
                  <Input
                    className="w-56 font-mono text-xs"
                    placeholder="Username (with domain if any)"
                    aria-label="Username"
                    autoComplete="off"
                    value={text(row.entry.username)}
                    onChange={(e) => patch(row.key, { username: e.target.value })}
                  />
                  {type === "ssh_key" && row.shown ? (
                    <Textarea
                      className="min-h-24 flex-1 font-mono text-xs"
                      placeholder="Private key"
                      aria-label="Private key"
                      value={text(row.entry[field])}
                      onChange={(e) => patch(row.key, { [field]: e.target.value })}
                    />
                  ) : (
                    <Input
                      className="flex-1 font-mono text-xs"
                      type={row.shown ? "text" : "password"}
                      placeholder={field === "password" ? "Password" : "Token, key, cookie or hash"}
                      aria-label={field === "password" ? "Password" : "Secret"}
                      autoComplete="new-password"
                      value={text(row.entry[field])}
                      onChange={(e) => patch(row.key, { [field]: e.target.value })}
                    />
                  )}
                  <Button
                    variant="ghost"
                    size="icon"
                    className="size-8 shrink-0 text-muted-foreground"
                    onClick={() =>
                      setRows((prev) => prev.map((r) => (r.key === row.key ? { ...r, shown: !r.shown } : r)))
                    }
                    aria-label={row.shown ? "Hide the secret" : "Show the secret"}
                  >
                    {row.shown ? <EyeOffIcon className="size-3.5" /> : <EyeIcon className="size-3.5" />}
                  </Button>
                </div>
                <Input
                  className="text-xs"
                  placeholder="Note: what it gives access to, where it came from"
                  aria-label="Note"
                  value={text(row.entry.description)}
                  onChange={(e) => patch(row.key, { description: e.target.value })}
                />
              </div>
            );
          })}
        </div>

        <DialogFooter className="sm:justify-between">
          <Button variant="outline" onClick={add} disabled={busy || rows.length >= 50}>
            <PlusIcon /> Add credential
          </Button>
          <div className="flex gap-2">
            <Button variant="outline" onClick={() => setOpen(false)} disabled={busy}>
              Cancel
            </Button>
            <Button onClick={submit} disabled={busy || incomplete}>
              {busy ? "Saving…" : "Save"}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
