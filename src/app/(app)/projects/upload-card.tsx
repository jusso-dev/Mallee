"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export function UploadCard() {
  const router = useRouter();
  const [projectName, setProjectName] = useState("");
  const [projectVersion, setProjectVersion] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!file) {
      setStatus("Pick a CycloneDX file first.");
      return;
    }
    setPending(true);
    setStatus(null);
    const form = new FormData();
    form.set("projectName", projectName);
    form.set("projectVersion", projectVersion);
    form.set("bom", file);
    const res = await fetch("/upload/bom", { method: "POST", body: form });
    setPending(false);
    if (!res.ok) {
      const txt = await res.text();
      setStatus(`Upload failed: ${txt}`);
      return;
    }
    setStatus("Uploaded. Analysis is running in the background.");
    router.refresh();
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Upload SBOM</CardTitle>
      </CardHeader>
      <CardContent>
        <form onSubmit={onSubmit} className="grid grid-cols-1 gap-3 md:grid-cols-[1fr_1fr_2fr_auto] md:items-end">
          <div className="space-y-1">
            <Label htmlFor="project">Project</Label>
            <Input
              id="project"
              required
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              placeholder="api-service"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="version">Version</Label>
            <Input
              id="version"
              required
              value={projectVersion}
              onChange={(e) => setProjectVersion(e.target.value)}
              placeholder="1.4.0"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="bom">CycloneDX JSON or XML</Label>
            <Input
              id="bom"
              type="file"
              accept=".json,.xml,application/json,application/xml"
              required
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            />
          </div>
          <Button type="submit" disabled={pending}>
            {pending ? "Uploading…" : "Upload"}
          </Button>
        </form>
        {status ? <p className="mt-3 text-xs text-muted-foreground">{status}</p> : null}
      </CardContent>
    </Card>
  );
}
