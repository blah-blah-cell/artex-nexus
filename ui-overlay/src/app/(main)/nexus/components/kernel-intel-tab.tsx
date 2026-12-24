"use client";

import * as React from "react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { safeHttpUrl, type KernelStatus, type SashikoItem, type SyzbotBugSummary } from "../types";
import { PatchHygieneCard } from "./patch-hygiene-card";

interface KernelIntelTabProps {
  nexusUrl: string;
}

export function KernelIntelTab({ nexusUrl }: KernelIntelTabProps) {
  const cleanUrl = React.useMemo(() => nexusUrl.replace(/\/+$/, ""), [nexusUrl]);

  const [status, setStatus] = React.useState<KernelStatus | null>(null);
  const [syzNs, setSyzNs] = React.useState("upstream");
  const [syzView, setSyzView] = React.useState("open");
  const [syzSub, setSyzSub] = React.useState("");
  const [syzQuery, setSyzQuery] = React.useState("");
  const [syzBugs, setSyzBugs] = React.useState<SyzbotBugSummary[]>([]);
  const [syzMeta, setSyzMeta] = React.useState("Query syzkaller.appspot.com live.");

  const [sashikoTarget, setSashikoTarget] = React.useState("sashiko.dev");
  const [sashikoFeed, setSashikoFeed] = React.useState<"patchsets" | "bugs">("patchsets");
  const [sashikoQuery, setSashikoQuery] = React.useState("");
  const [sashikoItems, setSashikoItems] = React.useState<SashikoItem[]>([]);
  const [sashikoMeta, setSashikoMeta] = React.useState("Query sashiko.dev or local Sashiko live.");

  const [syzAuthKind, setSyzAuthKind] = React.useState<"bearer" | "cookie">("bearer");
  const [syzToken, setSyzToken] = React.useState("");
  const [sashikoEmail, setSashikoEmail] = React.useState("");
  const [sashikoToken, setSashikoToken] = React.useState("");

  const [llmProvider, setLlmProvider] = React.useState("agy-cli");
  const [llmModel, setLlmModel] = React.useState("gemini-4-argon");
  const [llmBaseUrl, setLlmBaseUrl] = React.useState("");
  const [consoleToken, setConsoleToken] = React.useState(() => {
    if (typeof window === "undefined") return "";
    return window.sessionStorage.getItem("nexus_console_token") || "";
  });

  const authHeaders = React.useCallback((): Record<string, string> => {
    const tok = consoleToken.trim();
    return tok ? { Authorization: `Bearer ${tok}` } : {};
  }, [consoleToken]);

  const loadStatus = React.useCallback(async () => {
    try {
      const res = await fetch(`${cleanUrl}/api/kernel/status`, { headers: authHeaders() });
      if (!res.ok) return;
      const data = (await res.json()) as KernelStatus;
      setStatus(data);
      if (data.sashiko_local?.active_provider) setLlmProvider(data.sashiko_local.active_provider);
      if (data.sashiko_local?.active_model) setLlmModel(data.sashiko_local.active_model);
    } catch {
      // console offline
    }
  }, [cleanUrl, authHeaders]);

  React.useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  async function postJson(path: string, body: Record<string, unknown>) {
    const res = await fetch(`${cleanUrl}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...authHeaders() },
      body: JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(String((data as { error?: string }).error || `HTTP ${res.status}`));
    }
    return data as Record<string, unknown>;
  }

  async function fetchSyzbot(e: React.FormEvent) {
    e.preventDefault();
    setSyzMeta("Fetching syzbot live...");
    try {
      const qs = new URLSearchParams({
        ns: syzNs,
        view: syzView,
        subsystem: syzSub.trim(),
        q: syzQuery.trim(),
        limit: "25",
      });
      const res = await fetch(`${cleanUrl}/api/kernel/syzbot/bugs?${qs.toString()}`, { headers: authHeaders() });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      const list = Array.isArray(data.bugs) ? (data.bugs as SyzbotBugSummary[]) : [];
      setSyzBugs(list);
      setSyzMeta(
        `Returned ${list.length} / ${data.total_fetched ?? list.length} bugs (${data.authenticated ? "authorized" : "public"})`,
      );
    } catch (err) {
      setSyzMeta(`Fetch failed: ${(err as Error).message}`);
      setSyzBugs([]);
    }
  }

  async function fetchSashiko(e: React.FormEvent) {
    e.preventDefault();
    setSashikoMeta(`Fetching ${sashikoTarget} ${sashikoFeed}...`);
    try {
      const qs = new URLSearchParams({
        target: sashikoTarget,
        q: sashikoQuery.trim(),
        per_page: "25",
      });
      const ep = sashikoFeed === "bugs" ? "/api/kernel/sashiko/bugs" : "/api/kernel/sashiko/patchsets";
      const res = await fetch(`${cleanUrl}${ep}?${qs.toString()}`, { headers: authHeaders() });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      const items = Array.isArray(data.data?.items) ? (data.data.items as SashikoItem[]) : [];
      setSashikoItems(items);
      setSashikoMeta(
        `Returned ${items.length} ${sashikoFeed} from ${data.host ?? sashikoTarget} (${data.authenticated ? "authorized" : "public"})`,
      );
    } catch (err) {
      setSashikoMeta(`Fetch failed: ${(err as Error).message}`);
      setSashikoItems([]);
    }
  }

  async function saveSashikoLlm(e: React.FormEvent) {
    e.preventDefault();
    try {
      const res = await postJson("/api/kernel/sashiko/config", {
        provider: llmProvider,
        model: llmModel.trim(),
        base_url: llmBaseUrl.trim(),
      });
      toast.success(`Saved config/sashiko.toml (${String(res.provider)} / ${String(res.model)})`);
      await loadStatus();
    } catch (err) {
      toast.error(`Sashiko config failed: ${(err as Error).message}`);
    }
  }

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant="outline">
          Syzbot:{" "}
          {status?.syzbot?.signed_in
            ? `Signed in (${status.syzbot.account_email || status.syzbot.method})`
            : "Public"}
        </Badge>
        <Badge variant="outline">
          Sashiko.dev:{" "}
          {status?.sashiko_remote?.signed_in
            ? `Signed in (${status.sashiko_remote.account_email || status.sashiko_remote.method})`
            : "Public"}
        </Badge>
        <Badge variant="outline">
          Local Sashiko:{" "}
          {status?.sashiko_local?.sashiko_binary_found
            ? `${status.sashiko_local.active_provider || "configured"} (${status.sashiko_local.active_model || "default"})`
            : "Not built (run ./scripts/build-sashiko.sh)"}
        </Badge>
        <div className="ml-auto flex items-center gap-2">
          <Input
            type="password"
            value={consoleToken}
            onChange={(e) => {
              const v = e.target.value;
              setConsoleToken(v);
              if (typeof window !== "undefined") {
                if (v.trim()) window.sessionStorage.setItem("nexus_console_token", v);
                else window.sessionStorage.removeItem("nexus_console_token");
              }
            }}
            placeholder="Console token (if MCP_AUTH_TOKEN set)"
            className="h-8 w-60 text-xs"
          />
          <Button type="button" size="sm" variant="outline" onClick={() => void loadStatus()}>
            Refresh
          </Button>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Live Syzbot Bug Stream</CardTitle>
            <CardDescription className="text-xs">
              Live JSON fetch from syzkaller.appspot.com (automatically attaches authorized OAuth2/cookie auth when signed in).
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3">
            <form onSubmit={(e) => void fetchSyzbot(e)} className="flex flex-wrap items-center gap-2">
              <Select value={syzNs} onValueChange={setSyzNs}>
                <SelectTrigger className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="upstream">upstream</SelectItem>
                  <SelectItem value="linux-next">linux-next</SelectItem>
                  <SelectItem value="linux-6.1">linux-6.1</SelectItem>
                  <SelectItem value="netbsd">netbsd</SelectItem>
                  <SelectItem value="openbsd">openbsd</SelectItem>
                </SelectContent>
              </Select>
              <Select value={syzView} onValueChange={setSyzView}>
                <SelectTrigger className="w-28">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="open">Open</SelectItem>
                  <SelectItem value="fixed">Fixed</SelectItem>
                  <SelectItem value="subsystem">Subsystem</SelectItem>
                </SelectContent>
              </Select>
              {syzView === "subsystem" && (
                <Input
                  value={syzSub}
                  onChange={(e) => setSyzSub(e.target.value)}
                  placeholder="netfilter, mm, bpf..."
                  className="w-32 text-xs"
                />
              )}
              <Input
                value={syzQuery}
                onChange={(e) => setSyzQuery(e.target.value)}
                placeholder="Filter title (KASAN, UAF...)"
                className="min-w-36 flex-1 text-xs"
              />
              <Button size="sm" type="submit">
                Fetch
              </Button>
            </form>
            <div className="text-muted-foreground text-xs">{syzMeta}</div>
            <div className="grid max-h-72 gap-1.5 overflow-y-auto">
              {syzBugs.map((b, idx) => {
                const href = safeHttpUrl(b.url || "");
                return (
                  <div key={`${b.link ?? idx}`} className="rounded border p-2 text-xs">
                    {href ? (
                      <a href={href} target="_blank" rel="noreferrer" className="text-sky-400 hover:underline">
                        {b.title}
                      </a>
                    ) : (
                      <span>{b.title}</span>
                    )}
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Live Sashiko.dev &amp; Local Daemon</CardTitle>
            <CardDescription className="text-xs">
              Live Linux/GCC/Sashiko patchset reviews and pre-existing verified bugs (sign in for maintainer/embargoed bugs).
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3">
            <form onSubmit={(e) => void fetchSashiko(e)} className="flex flex-wrap items-center gap-2">
              <Select value={sashikoTarget} onValueChange={setSashikoTarget}>
                <SelectTrigger className="w-36">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="sashiko.dev">sashiko.dev</SelectItem>
                  <SelectItem value="gcc">gcc.sashiko.dev</SelectItem>
                  <SelectItem value="self">sashiko.sashiko.dev</SelectItem>
                  <SelectItem value="local">Local (:8080)</SelectItem>
                </SelectContent>
              </Select>
              <Select value={sashikoFeed} onValueChange={(v) => setSashikoFeed(v as "patchsets" | "bugs")}>
                <SelectTrigger className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="patchsets">Patchsets</SelectItem>
                  <SelectItem value="bugs">Bugs</SelectItem>
                </SelectContent>
              </Select>
              <Input
                value={sashikoQuery}
                onChange={(e) => setSashikoQuery(e.target.value)}
                placeholder="Search subject/subsystem..."
                className="min-w-36 flex-1 text-xs"
              />
              <Button size="sm" type="submit">
                Fetch
              </Button>
            </form>
            <div className="text-muted-foreground text-xs">{sashikoMeta}</div>
            <div className="grid max-h-72 gap-1.5 overflow-y-auto">
              {sashikoItems.map((it, idx) => (
                <div key={`${it.id ?? it.bugid ?? idx}`} className="flex items-center justify-between gap-2 rounded border p-2 text-xs">
                  <span className="truncate">{it.subject || it.title || it.bugid || `#${it.id ?? idx}`}</span>
                  {(it.status || it.severity) && (
                    <Badge variant="secondary" className="shrink-0 text-[10px]">
                      {it.severity || it.status}
                    </Badge>
                  )}
                </div>
              ))}
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Authorized Account Sign-In</CardTitle>
            <CardDescription className="text-xs">
              Credentials stay strictly host-scoped in 0600 data/auth/credentials.json and are never exposed in responses.
            </CardDescription>
          </CardHeader>
          <CardContent className="grid gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  void postJson("/api/kernel/auth/syzbot", { action: "gcloud" })
                    .then(() => {
                      toast.success("Signed in to syzbot via gcloud OAuth2");
                      return loadStatus();
                    })
                    .catch((err) => toast.error((err as Error).message));
                }}
              >
                Syzbot: gcloud OAuth2
              </Button>
              <Select value={syzAuthKind} onValueChange={(v) => setSyzAuthKind(v as "bearer" | "cookie")}>
                <SelectTrigger className="w-32">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="bearer">OAuth2 Bearer</SelectItem>
                  <SelectItem value="cookie">AppEngine Cookie</SelectItem>
                </SelectContent>
              </Select>
              <Input
                type="password"
                value={syzToken}
                onChange={(e) => setSyzToken(e.target.value)}
                placeholder="Token or SACSID cookie"
                className="min-w-36 flex-1 text-xs"
              />
              <Button
                size="sm"
                onClick={() => {
                  const body =
                    syzAuthKind === "cookie"
                      ? { action: "cookie", cookie: syzToken.trim() }
                      : { action: "bearer", bearer_token: syzToken.trim() };
                  void postJson("/api/kernel/auth/syzbot", body)
                    .then(() => {
                      setSyzToken("");
                      toast.success("Syzbot credential saved");
                      return loadStatus();
                    })
                    .catch((err) => toast.error((err as Error).message));
                }}
              >
                Save
              </Button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Input
                value={sashikoEmail}
                onChange={(e) => setSashikoEmail(e.target.value)}
                placeholder="Authorized sashiko.dev email"
                className="min-w-44 flex-1 text-xs"
              />
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  void postJson("/api/kernel/auth/sashiko", {
                    action: "request_link",
                    target: sashikoTarget,
                    email: sashikoEmail.trim(),
                  })
                    .then(() => toast.success("Magic sign-in link requested — check email"))
                    .catch((err) => toast.error((err as Error).message));
                }}
              >
                Request Link
              </Button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Input
                type="password"
                value={sashikoToken}
                onChange={(e) => setSashikoToken(e.target.value)}
                placeholder="Paste /auth/verify?token=... link or API token"
                className="min-w-44 flex-1 text-xs"
              />
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  void postJson("/api/kernel/auth/sashiko", {
                    action: "verify_link",
                    target: sashikoTarget,
                    token: sashikoToken.trim(),
                  })
                    .then(() => {
                      setSashikoToken("");
                      toast.success("Signed in to Sashiko via magic link");
                      return loadStatus();
                    })
                    .catch((err) => toast.error((err as Error).message));
                }}
              >
                Verify Link
              </Button>
              <Button
                size="sm"
                onClick={() => {
                  void postJson("/api/kernel/auth/sashiko", {
                    action: "sign_in_token",
                    target: sashikoTarget,
                    token: sashikoToken.trim(),
                  })
                    .then(() => {
                      setSashikoToken("");
                      toast.success("Sashiko API token saved");
                      return loadStatus();
                    })
                    .catch((err) => toast.error((err as Error).message));
                }}
              >
                Save Token
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="text-sm">Local Sashiko LLM Provider Configuration</CardTitle>
            <CardDescription className="text-xs">
              Writes integrated config/sashiko.toml for local Sashiko reviews &amp; scans. Recommended v1 default: agy-cli (Antigravity CLI OAuth).
            </CardDescription>
          </CardHeader>
          <CardContent>
            <form onSubmit={(e) => void saveSashikoLlm(e)} className="grid gap-2.5">
              <Select value={llmProvider} onValueChange={setLlmProvider}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="agy-cli">agy-cli (Antigravity CLI OAuth — v1 Recommended)</SelectItem>
                  <SelectItem value="gemini">gemini (LLM_API_KEY)</SelectItem>
                  <SelectItem value="claude">claude (ANTHROPIC_API_KEY)</SelectItem>
                  <SelectItem value="claude-cli">claude-cli (Claude Code CLI)</SelectItem>
                  <SelectItem value="openai">openai (OPENAI_API_KEY Responses API)</SelectItem>
                  <SelectItem value="openai-compatible">openai-compatible (Custom Gateway)</SelectItem>
                  <SelectItem value="ollama">ollama (Local Offline)</SelectItem>
                </SelectContent>
              </Select>
              <Input
                value={llmModel}
                onChange={(e) => setLlmModel(e.target.value)}
                placeholder="Model (e.g. gemini-4-argon, claude-sonnet-4-6, gpt-5.4)"
                className="text-xs"
              />
              {(llmProvider === "openai-compatible" || llmProvider === "ollama") && (
                <Input
                  value={llmBaseUrl}
                  onChange={(e) => setLlmBaseUrl(e.target.value)}
                  placeholder="Base URL (e.g. http://127.0.0.1:11434 or https://api.orcarouter.ai/v1)"
                  className="text-xs"
                />
              )}
              <Button size="sm" type="submit">
                Save config/sashiko.toml
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>

      <PatchHygieneCard />
    </div>
  );
}
