"use client";
import * as React from "react";

import { PlusIcon, RefreshCwIcon, ServerIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { Agent, MCPCatalogEntry, MCPServer, MCPTool } from "@/lib/types";

type Transport = "stdio" | "http" | "sse";
type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
};
const emptyForm: FormState = {
  name: "",
  transport: "stdio",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
};

export default function MCPPage() {
  const { ui } = useUITranslation();

  const [servers, setServers] = React.useState<MCPServer[]>([]);
  const [agents, setAgents] = React.useState<Agent[]>([]);
  const [visibility, setVisibility] = React.useState<Record<number, string[]>>({});

  const [open, setOpen] = React.useState(false);
  const [editing, setEditing] = React.useState<MCPServer | null>(null); // null = add mode
  const [tab, setTab] = React.useState<"config" | "tools">("config");
  const [form, setForm] = React.useState<FormState>(emptyForm);
  const [saving, setSaving] = React.useState(false);
  const [tools, setTools] = React.useState<MCPTool[]>([]);
  const [toolsLoading, setToolsLoading] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [catalog, setCatalog] = React.useState<MCPCatalogEntry[]>([]);
  // The catalogue entry the form for a new server was filled from.
  const [picked, setPicked] = React.useState<MCPCatalogEntry | null>(null);

  const load = React.useCallback(() => {
    api
      .agents()
      .then(setAgents)
      .catch(() => {});
    api
      .mcpServers()
      .then((ss) => {
        setServers(ss);
        ss.forEach((s) =>
          api
            .resourceVisibility("mcp", s.id)
            .then((ids) => setVisibility((v) => ({ ...v, [s.id]: ids })))
            .catch(() => {}),
        );
      })
      .catch(() => {});
    api
      .mcpCatalog()
      .then(setCatalog)
      .catch(() => {
        // The catalogue is a convenience; a server is added by hand without it.
        setCatalog([]);
      });
  }, []);
  React.useEffect(() => {
    load();
  }, [load]);

  function setF(patch: Partial<FormState>) {
    setForm((f) => ({ ...f, ...patch }));
  }

  function parseEnv(text: string): Record<string, string> {
    const out: Record<string, string> = {};
    for (const line of text.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        const key = trimmed.slice(0, idx).trim();
        if (key) out[key] = trimmed.slice(idx + 1).trim();
      }
    }
    return out;
  }
  function envToText(env: Record<string, string> | undefined): string {
    return Object.entries(env ?? {})
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");
  }

  function openAdd() {
    setEditing(null);
    setPicked(null);
    setForm(emptyForm);
    setTools([]);
    setTab("config");
    setOpen(true);
  }

  // An entry fills in the form and nothing else: the operator can change every
  // field before saving.
  function pickEntry(entry: MCPCatalogEntry) {
    setPicked(entry);
    setForm({
      name: entry.name,
      transport: entry.transport,
      command: "",
      args: "",
      url: entry.url,
      env: envToText(entry.headers),
      insecure: false,
    });
  }

  // The catalogue entry a configured server was added from, found by its name.
  function entryOf(s: MCPServer): MCPCatalogEntry | undefined {
    return catalog.find((entry) => entry.name.toLowerCase() === s.name.toLowerCase());
  }

  function openEdit(s: MCPServer) {
    setEditing(s);
    setPicked(null);
    setForm({
      name: s.name,
      transport: s.transport,
      command: s.command ?? "",
      args: (s.args ?? []).join(" "),
      url: s.url ?? "",
      env: envToText(s.env),
      insecure: s.insecure ?? false,
    });
    setTab("config");
    setOpen(true);
    loadTools(s.id);
  }

  async function loadTools(id: number) {
    setToolsLoading(true);
    try {
      setTools(await api.mcpTools(id));
    } catch {
      setTools([]);
    } finally {
      setToolsLoading(false);
    }
  }

  async function saveForm() {
    if (!form.name.trim()) {
      toast.error(ui("screen.fbc79033bfa23d"));
      return;
    }
    if (form.transport === "stdio" && !form.command.trim()) {
      toast.error(ui("screen.6e9a1a549d159a"));
      return;
    }
    if (form.transport !== "stdio" && !form.url.trim()) {
      toast.error(ui("screen.fb19ca44a607a5"));
      return;
    }
    // A catalogue entry that asks for a token fills in the header up to the
    // token. Saved like that, the server would only fail when it is switched on.
    const tokenMissing = Object.entries(parseEnv(form.env)).some(
      ([key, value]) => key.toLowerCase() === "authorization" && value.toLowerCase() === "bearer",
    );
    if (form.transport !== "stdio" && tokenMissing) {
      toast.error(ui("mcp.tokenMissing"));
      return;
    }
    setSaving(true);
    try {
      const base =
        form.transport !== "stdio"
          ? {
              transport: form.transport,
              url: form.url.trim(),
              command: "",
              args: [] as string[],
              env: parseEnv(form.env), // In remote mode env holds request headers
              insecure: form.insecure,
            }
          : {
              transport: "stdio" as const,
              command: form.command.trim(),
              args: form.args.trim() ? form.args.trim().split(/\s+/) : [],
              env: parseEnv(form.env),
              insecure: false,
            };
      await api.saveMcpServer({
        ...(editing ? { id: editing.id } : {}),
        name: form.name.trim(),
        // A server from the catalogue is not running until the operator starts
        // it where its program is, so it is added switched off.
        enabled: editing ? editing.enabled : !picked,
        ...base,
      });
      let done = ui("screen.53b36687882f85");
      if (editing) done = ui("screen.1bd91a7d0c53c9");
      else if (picked) done = ui("mcp.catalog.savedOff", { name: form.name.trim() });
      toast.success(done);
      if (!editing) setOpen(false);
      load();
    } catch (e) {
      toast.error(ui("screen.6ade7baf8737c0") + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function refreshTools() {
    if (!editing) return;
    setRefreshing(true);
    try {
      const t = await api.refreshMcpServer(editing.id);
      setTools(t);
      toast.success(ui("screen.536acc520167f3", { v0: t.length }));
      load();
    } catch (e) {
      toast.error(ui("screen.0c57a1d38e6afa") + (e as Error).message);
    } finally {
      setRefreshing(false);
    }
  }

  async function removeServer(s: MCPServer) {
    try {
      await api.deleteMcpServer(s.id);
      toast.success(ui("screen.e196bc4beeeaad", { v0: s.name }));
      setOpen(false);
      load();
    } catch (e) {
      toast.error(ui("screen.0580fcee37e020") + (e as Error).message);
    }
  }

  async function toggleEnabled(s: MCPServer) {
    const turningOn = !s.enabled;
    try {
      await api.saveMcpServer({ ...s, enabled: turningOn });
    } catch (e) {
      toast.error(ui("screen.37cdfdb143a7a8") + (e as Error).message);
      return;
    }
    // A server that was added switched off has never been asked for its tools.
    // Asking now also says at once whether it can be reached.
    if (turningOn && !(s.tools && s.tools.length > 0)) {
      try {
        const found = await api.refreshMcpServer(s.id);
        toast.success(ui("screen.536acc520167f3", { v0: found.length }));
      } catch (e) {
        toast.error(ui("screen.0c57a1d38e6afa") + (e as Error).message);
      }
    }
    load();
  }

  async function toggleVisibility(serverId: number, agentId: string, agentName: string) {
    const on = (visibility[serverId] ?? []).includes(agentId);
    try {
      await api.toggleVisibility(agentId, "mcp", serverId, !on);
      toast.success(
        ui("screen.3c3fed693f6db5", {
          v0: on ? ui("screen.2cd0f3be8738a8") : ui("screen.2e87bd556c124f"),
          v1: agentName,
        }),
      );
      load();
    } catch (e) {
      toast.error(ui("screen.37cdfdb143a7a8") + (e as Error).message);
    }
  }

  function renderCatalog() {
    if (catalog.length === 0) return null;
    return (
      <div className="mt-4 grid gap-2 rounded-lg border border-dashed p-3">
        <div className="grid gap-0.5">
          <Label className="text-sm">{ui("mcp.catalog.title")}</Label>
          <p className="text-muted-foreground text-xs">{ui("mcp.catalog.hint")}</p>
        </div>
        <div className="flex flex-wrap gap-1.5">
          {catalog.map((entry) => {
            let title = ui("mcp.catalog.notListening", { url: entry.url });
            if (entry.added) title = ui("mcp.catalog.added", { name: entry.name });
            else if (entry.listening) title = ui("mcp.catalog.listening", { url: entry.url });
            return (
              <Button
                key={entry.id}
                type="button"
                size="sm"
                variant={picked?.id === entry.id ? "default" : "outline"}
                disabled={entry.added}
                title={title}
                onClick={() => pickEntry(entry)}
              >
                {entry.title}
                {entry.listening && <span className="size-1.5 rounded-full bg-emerald-400" />}
              </Button>
            );
          })}
        </div>
      </div>
    );
  }

  // What the catalogue says about a server: where it runs, how it is started,
  // what its tools can do. The text comes from the server as it is.
  function renderEntry(entry: MCPCatalogEntry) {
    return (
      <div className="mt-4 grid gap-3 rounded-lg border bg-muted/40 p-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-medium">{entry.title}</span>
          <Badge variant={entry.risk === "acts" ? "destructive" : "outline"}>
            {entry.risk === "acts" ? ui("mcp.catalog.risk.acts") : ui("mcp.catalog.risk.changes")}
          </Badge>
          {entry.gateway && <Badge variant="outline">{ui("mcp.catalog.gateway")}</Badge>}
        </div>
        <p>{entry.summary}</p>
        <p className="text-muted-foreground text-xs">{entry.risk_note}</p>
        <div className="grid gap-1">
          <span className="text-muted-foreground text-xs">{ui("mcp.catalog.runs")}</span>
          <p>{entry.runs}</p>
        </div>
        <div className="grid gap-1">
          <span className="text-muted-foreground text-xs">{ui("mcp.catalog.start")}</span>
          <code className="break-all rounded border bg-background px-2 py-1.5 font-mono text-xs">{entry.start}</code>
          {entry.start.includes("ADDRESS") && (
            <span className="text-muted-foreground text-xs">{ui("mcp.catalog.address")}</span>
          )}
        </div>
        <div className="grid gap-1">
          <span className="text-muted-foreground text-xs">{ui("mcp.catalog.notes")}</span>
          <ul className="list-disc space-y-1 pl-4 text-xs leading-relaxed">
            {entry.notes.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </div>
        {entry.act_tools.length > 0 && (
          <div className="grid gap-1">
            <span className="text-muted-foreground text-xs">{ui("mcp.catalog.actTools")}</span>
            <div className="flex flex-wrap gap-1">
              {entry.act_tools.map((tool) => (
                <code key={tool} className="rounded border bg-background px-1.5 py-0.5 font-mono text-xs">
                  {tool}
                </code>
              ))}
            </div>
          </div>
        )}
        <p className="text-muted-foreground text-xs">
          {ui("mcp.catalog.source", { project: entry.project, commit: entry.reviewed, license: entry.license })}
        </p>
      </div>
    );
  }

  function renderForm() {
    return (
      <div className="grid gap-4 py-4">
        <div className="grid gap-2">
          <Label>{ui("screen.84dada05d8d523")}</Label>
          <div className="flex gap-2">
            <Button
              type="button"
              variant={form.transport === "stdio" ? "default" : "outline"}
              onClick={() => setF({ transport: "stdio" })}
            >
              {ui("screen.45b3199c421835")}
            </Button>
            <Button
              type="button"
              variant={form.transport === "http" ? "default" : "outline"}
              onClick={() => setF({ transport: "http" })}
            >
              {ui("screen.3bdf0ff38a5f12")}
            </Button>
            <Button
              type="button"
              variant={form.transport === "sse" ? "default" : "outline"}
              onClick={() => setF({ transport: "sse" })}
            >
              {ui("screen.f70349dee545aa")}
            </Button>
          </div>
        </div>
        <div className="grid gap-2">
          <Label htmlFor="m-name">{ui("screen.d44e9b3d3b31d3")}</Label>
          <Input
            id="m-name"
            placeholder="filesystem"
            value={form.name}
            onChange={(e) => setF({ name: e.target.value })}
          />
        </div>
        {form.transport === "stdio" ? (
          <>
            <div className="grid gap-2">
              <Label htmlFor="m-cmd">{ui("screen.928f87d4507bf9")}</Label>
              <Input
                id="m-cmd"
                className="font-mono"
                placeholder="npx"
                value={form.command}
                onChange={(e) => setF({ command: e.target.value })}
              />
            </div>
            <div className="grid gap-2">
              <Label htmlFor="m-args">{ui("screen.f99517115abfc7")}</Label>
              <Input
                id="m-args"
                className="font-mono"
                placeholder="-y @modelcontextprotocol/server-filesystem /data"
                value={form.args}
                onChange={(e) => setF({ args: e.target.value })}
              />
            </div>
          </>
        ) : (
          <div className="grid gap-2">
            <Label htmlFor="m-url">{ui("screen.63340f3743eeeb")}</Label>
            <Input
              id="m-url"
              className="font-mono"
              placeholder="https://mcp.example.com/mcp"
              value={form.url}
              onChange={(e) => setF({ url: e.target.value })}
            />
            <label className="flex items-center gap-2 text-sm">
              <Checkbox checked={form.insecure} onCheckedChange={(v) => setF({ insecure: v === true })} />
              {ui("screen.5938afb19912b5")}
            </label>
          </div>
        )}
        <div className="grid gap-2">
          <Label htmlFor="m-env">
            {form.transport !== "stdio" ? ui("screen.1b79247a56f3a5") : ui("screen.4c47bd79cb47ae")}
          </Label>
          <Textarea
            id="m-env"
            className="font-mono"
            placeholder={form.transport !== "stdio" ? "Authorization=Bearer xxxx" : "API_KEY=xxxx\nFOO=bar"}
            value={form.env}
            onChange={(e) => setF({ env: e.target.value })}
          />
        </div>
      </div>
    );
  }

  function renderTools() {
    return (
      <div className="flex flex-col gap-3 py-4">
        <div className="flex items-center justify-between">
          <span className="text-muted-foreground text-sm">
            {tools.length} {ui("screen.e43b2a10830f3e")}
          </span>
          <Button size="sm" variant="outline" disabled={refreshing} onClick={refreshTools}>
            <RefreshCwIcon className={refreshing ? "animate-spin" : ""} /> {ui("screen.aee88743413144")}
          </Button>
        </div>
        {toolsLoading ? (
          <p className="text-muted-foreground text-sm">{ui("screen.4927a53bcc886a")}</p>
        ) : tools.length === 0 ? (
          <p className="text-muted-foreground text-sm">{ui("screen.f8ed21a54f39ec")}</p>
        ) : (
          <div className="flex flex-col divide-y">
            {tools.map((t) => (
              <div key={t.name} className="py-2.5">
                <code className="font-mono text-sm">{t.name}</code>
                {t.description && (
                  <p className="text-muted-foreground mt-0.5 text-xs leading-relaxed">{t.description}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  const editingEntry = editing ? entryOf(editing) : undefined;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">MCP</h1>
        <p className="text-muted-foreground text-sm">{ui("screen.87d38b3a8308a7")}</p>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <button
          type="button"
          onClick={openAdd}
          className="text-foreground/70 border-foreground/70 hover:bg-muted/60 hover:shadow-sm flex min-h-[116px] flex-col items-center justify-center gap-2 rounded-xl border border-dashed transition"
        >
          <PlusIcon className="size-6" />
          <span className="text-sm">{ui("screen.c7121fa89693b0")}</span>
        </button>

        {servers.map((s) => (
          <Card
            key={s.id}
            onClick={() => openEdit(s)}
            className="hover:border-primary/60 cursor-pointer gap-3 transition hover:shadow-sm"
          >
            <CardHeader>
              <div className="flex items-center gap-2">
                <ServerIcon className="text-muted-foreground size-4 shrink-0" />
                <CardTitle className="truncate text-base">{s.name}</CardTitle>
                <Badge variant="outline" className="uppercase">
                  {s.transport}
                </Badge>
                <div className="ml-auto flex items-center gap-2" onClick={(e) => e.stopPropagation()}>
                  <Switch
                    checked={s.enabled}
                    onCheckedChange={() => toggleEnabled(s)}
                    aria-label={ui("screen.f4f0ead1116b5b")}
                  />
                  <Button
                    size="icon"
                    variant="outline"
                    aria-label={ui("screen.2f9daa828907b9")}
                    onClick={() => removeServer(s)}
                  >
                    <Trash2Icon className="text-destructive" />
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className="grid gap-3">
              <p className="text-muted-foreground text-sm">
                {s.tools && s.tools.length > 0
                  ? ui("screen.0092721f98c2ec", { v0: s.tools.length })
                  : ui("screen.46c990b44f62f8")}
              </p>
              <div className="grid gap-2" onClick={(e) => e.stopPropagation()}>
                <span className="text-muted-foreground text-xs">{ui("screen.6d6c9bd4c4498a")}</span>
                <div className="flex flex-wrap gap-x-4 gap-y-2">
                  {agents.map((a) => (
                    <label key={a.key} className="flex items-center gap-2 text-sm">
                      <Checkbox
                        checked={(visibility[s.id] ?? []).includes(a.id)}
                        onCheckedChange={() => toggleVisibility(s.id, a.id, a.name)}
                      />
                      {a.name}
                    </label>
                  ))}
                </div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="right" className="w-full data-[side=right]:sm:max-w-lg">
          <SheetHeader>
            <SheetTitle>{editing ? editing.name : ui("screen.c52661984f930a")}</SheetTitle>
            <SheetDescription>{ui("screen.797024aa7a9b52")}</SheetDescription>
          </SheetHeader>

          {editing ? (
            <Tabs
              value={tab}
              onValueChange={(v) => setTab(v as "config" | "tools")}
              className="flex min-h-0 flex-1 flex-col px-4"
            >
              <TabsList>
                <TabsTrigger value="config">{ui("screen.148d195e21b05d")}</TabsTrigger>
                <TabsTrigger value="tools">
                  {ui("screen.415dd9f106a567")}
                  {tools.length ? ` (${tools.length})` : ""}
                </TabsTrigger>
              </TabsList>
              <TabsContent value="config" className="min-h-0 flex-1 overflow-y-auto">
                {editingEntry && renderEntry(editingEntry)}
                {renderForm()}
                <div className="flex gap-2 pt-2 pb-6">
                  <Button onClick={saveForm} disabled={saving}>
                    {ui("screen.a3030bf8f16dc6")}
                  </Button>
                </div>
              </TabsContent>
              <TabsContent value="tools" className="min-h-0 flex-1 overflow-y-auto">
                {renderTools()}
              </TabsContent>
            </Tabs>
          ) : (
            <div className="flex min-h-0 flex-1 flex-col overflow-y-auto px-4">
              {renderCatalog()}
              {picked && renderEntry(picked)}
              {renderForm()}
              <div className="pt-2 pb-6">
                <Button onClick={saveForm} disabled={saving}>
                  <PlusIcon /> {ui("screen.7a8a11ead50742")}
                </Button>
              </div>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </div>
  );
}
