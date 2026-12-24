"use client";

import * as React from "react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

const GATE_ITEMS = [
  {
    id: "dup-check",
    label: "Live source + CVE KB + lore.kernel.org duplicate check complete (no unverified lore claims).",
  },
  {
    id: "severity",
    label: "Severity realistic (NULL derefs, 1-bit reads, and leaks are High ~7.5 DoS, not Critical 9.0+).",
  },
  {
    id: "dynamic",
    label: "Reproduced & patched dynamically (KASAN/KCSAN/KUnit/QEMU) with functional controls & zero warnings.",
  },
  {
    id: "format-patch",
    label: "Real git format-patch from actual commits (core.autocrlf=false, real full-name Signed-off-by, LF-only).",
  },
  {
    id: "git-am",
    label: "Sequential git am round-trip verified on clean detached base (zero overlapping line conflicts).",
  },
  {
    id: "self-audit",
    label: "Self-audit passed: dead code/early breaks, mixed flags (MxAc), #ifdef *_DEBUG locks, recursion, bounds.",
  },
  {
    id: "routing",
    label: "Reply All inside original In-Reply-To thread to the right subsystem maintainer (never Cc cve@kernel.org).",
  },
  {
    id: "facts",
    label: "All email facts checked vs raw logs (RAM, Before/After, wideners disclosed, AI assistance noted, attach .patch files).",
  },
] as const;

const STORAGE_KEY = "artex_nexus_patch_hygiene_v1";
const FORMAT_CMD = 'git -c core.autocrlf=false format-patch -v1 <BASE>..HEAD -o ./out-patches';

export function PatchHygieneCard() {
  const [checked, setChecked] = React.useState<Record<string, boolean>>({});

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved) setChecked(JSON.parse(saved) as Record<string, boolean>);
    } catch {
      // ignore invalid storage
    }
  }, []);

  function toggle(id: string) {
    setChecked((prev) => {
      const next = { ...prev, [id]: !prev[id] };
      try {
        window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      } catch {
        // ignore storage quota errors
      }
      return next;
    });
  }

  function resetAll() {
    setChecked({});
    try {
      window.localStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
  }

  async function copyChecklist() {
    const md = GATE_ITEMS.map((item) => `- [${checked[item.id] ? "x" : " "}] ${item.label}`).join("\n");
    try {
      await navigator.clipboard.writeText(md);
      toast.success("Copied patch hygiene checklist.");
    } catch {
      toast.error("Clipboard copy failed.");
    }
  }

  async function copyCmd() {
    try {
      await navigator.clipboard.writeText(FORMAT_CMD);
      toast.success("Copied git format-patch command.");
    } catch {
      toast.error("Clipboard copy failed.");
    }
  }

  const doneCount = GATE_ITEMS.filter((item) => checked[item.id]).length;
  const allDone = doneCount === GATE_ITEMS.length;

  return (
    <Card>
      <CardHeader className="pb-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="text-sm">Patch Hygiene &amp; Disclosure Gate</CardTitle>
            <CardDescription className="text-xs">
              Required self-audit checklist from skills/kernel-patch-hygiene/SKILL.md before emailing any maintainer.
            </CardDescription>
          </div>
          <Badge variant={allDone ? "default" : "secondary"}>
            {doneCount} / {GATE_ITEMS.length} READY
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="grid gap-2">
          {GATE_ITEMS.map((item) => (
            <label
              key={item.id}
              className="flex cursor-pointer items-start gap-2 rounded-md border p-2 text-xs hover:bg-muted/50"
            >
              <input
                type="checkbox"
                checked={Boolean(checked[item.id])}
                onChange={() => toggle(item.id)}
                className="mt-0.5 h-3.5 w-3.5 rounded border-input"
              />
              <span className={checked[item.id] ? "text-muted-foreground line-through" : ""}>{item.label}</span>
            </label>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="default" type="button" onClick={() => void copyChecklist()}>
            Copy Checklist
          </Button>
          <Button size="sm" variant="outline" type="button" onClick={() => void copyCmd()}>
            Copy git format-patch Cmd
          </Button>
          <Button size="sm" variant="ghost" type="button" onClick={resetAll}>
            Reset
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
