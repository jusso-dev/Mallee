import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, basename } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import type { ParsedComponent, ParsedSbom } from "../cyclonedx-parser";
import type { GeneratedSbom, GeneratorInput } from "./types";

const exec = promisify(execFile);

function component(name: string, version: string, ecosystem: string): ParsedComponent {
  const purlType = ecosystem === "pypi" ? "pypi" : ecosystem;
  return {
    name,
    version,
    purl: `pkg:${purlType}/${encodeURIComponent(name)}@${encodeURIComponent(version)}`,
    cpe: null,
    ecosystem,
    licenseExpression: null,
    licenseId: null,
    hashes: {},
    description: null,
    bomRef: `pkg:${purlType}/${name}@${version}`,
  };
}

async function maybeRead(path: string): Promise<string | null> {
  try {
    return await readFile(path, "utf8");
  } catch {
    return null;
  }
}

async function npmComponents(root: string): Promise<ParsedComponent[]> {
  const lock = await maybeRead(join(root, "package-lock.json"));
  if (!lock) return [];
  const json = JSON.parse(lock) as { packages?: Record<string, { version?: string }> };
  return Object.entries(json.packages ?? {})
    .filter(([path, data]) => path.startsWith("node_modules/") && data.version)
    .map(([path, data]) => component(path.replace(/^node_modules\//, ""), data.version ?? "0.0.0", "npm"));
}

async function requirementsComponents(root: string): Promise<ParsedComponent[]> {
  const req = await maybeRead(join(root, "requirements.txt"));
  if (!req) return [];
  return req
    .split(/\r?\n/)
    .map((line) => /^([A-Za-z0-9_.-]+)==([^#\s]+)/.exec(line.trim()))
    .filter((match): match is RegExpExecArray => Boolean(match))
    .map((match) => component(match[1], match[2], "pypi"));
}

async function goComponents(root: string): Promise<ParsedComponent[]> {
  const mod = await maybeRead(join(root, "go.mod"));
  if (!mod) return [];
  return mod
    .split(/\r?\n/)
    .map((line) => /^\s*([^\s]+)\s+v?([^\s]+)$/.exec(line))
    .filter((match): match is RegExpExecArray => Boolean(match && !match[1].startsWith("module")))
    .map((match) => component(match[1], match[2], "go"));
}

export async function generateFromGit(input: GeneratorInput): Promise<GeneratedSbom> {
  const dir = await mkdtemp(join(tmpdir(), "mallee-git-"));
  try {
    await exec("git", ["clone", "--depth", "1", input.url, dir], { timeout: 120_000 });
    const components = [
      ...(await npmComponents(dir)),
      ...(await requirementsComponents(dir)),
      ...(await goComponents(dir)),
    ];
    const name = basename(input.url.replace(/\.git$/, "")) || "generated-project";
    return {
      projectName: name,
      projectVersion: new Date().toISOString(),
      sbom: {
        format: "cyclonedx",
        specVersion: "1.5",
        components,
        dependencies: [],
        rootRef: null,
      } satisfies ParsedSbom,
    };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
