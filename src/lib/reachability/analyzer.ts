import { readdir, readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { and, eq, inArray } from "drizzle-orm";
import { db } from "@/db";
import {
  componentOccurrences,
  components,
  findingReachability,
  findings,
  projectVersions,
} from "@/db/schema";

type SourceFile = { path: string; text: string };

async function walk(dir: string, out: SourceFile[] = []): Promise<SourceFile[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "dist") continue;
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      await walk(path, out);
    } else if (/\.(js|jsx|ts|tsx|py|go|java)$/.test(entry.name)) {
      out.push({ path, text: await readFile(path, "utf8") });
    }
  }
  return out;
}

function importsComponent(file: SourceFile, componentName: string): boolean {
  const escaped = componentName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const patterns = [
    new RegExp(`from\\s+["'][^"']*${escaped}[^"']*["']`),
    new RegExp(`require\\(["'][^"']*${escaped}[^"']*["']\\)`),
    new RegExp(`import\\s+[^\\n]*${escaped}`),
    new RegExp(`\\b${escaped.replace(/[-_.]/g, "[-_.]")}\\b`),
  ];
  return patterns.some((pattern) => pattern.test(file.text));
}

export async function analyseSourceReachability(
  projectVersionId: string,
  sourcePath: string
): Promise<{ findingsChecked: number; reachable: number }> {
  const root = await stat(sourcePath);
  if (!root.isDirectory()) throw new Error("sourcePath must be a directory");
  const files = await walk(sourcePath);
  const occurrenceRows = await db
    .select({
      componentId: components.id,
      componentName: components.name,
    })
    .from(componentOccurrences)
    .innerJoin(components, eq(components.id, componentOccurrences.componentId))
    .where(eq(componentOccurrences.projectVersionId, projectVersionId));
  const componentIds = occurrenceRows.map((row) => row.componentId);
  if (componentIds.length === 0) return { findingsChecked: 0, reachable: 0 };
  const findingRows = await db
    .select({
      findingId: findings.id,
      componentId: findings.componentId,
    })
    .from(findings)
    .where(inArray(findings.componentId, componentIds));
  const componentById = new Map(occurrenceRows.map((row) => [row.componentId, row.componentName]));
  let reachableCount = 0;
  for (const finding of findingRows) {
    const componentName = componentById.get(finding.componentId) ?? "";
    const hit = files.find((file) => importsComponent(file, componentName));
    if (hit) reachableCount += 1;
    await db
      .insert(findingReachability)
      .values({
        findingId: finding.findingId,
        projectVersionId,
        reachable: Boolean(hit),
        entrypoint: hit?.path ?? null,
        evidenceJson: hit ? { matchedComponent: componentName, file: hit.path } : {},
      })
      .onConflictDoUpdate({
        target: [findingReachability.findingId, findingReachability.projectVersionId],
        set: {
          reachable: Boolean(hit),
          entrypoint: hit?.path ?? null,
          evidenceJson: hit ? { matchedComponent: componentName, file: hit.path } : {},
          updatedAt: new Date(),
        },
      });
  }
  return { findingsChecked: findingRows.length, reachable: reachableCount };
}

export async function latestReachabilityForComponents(componentIds: string[], projectVersionId?: string) {
  if (componentIds.length === 0) return [];
  const rows = await db
    .select({
      findingId: findingReachability.findingId,
      reachable: findingReachability.reachable,
      projectVersionId: findingReachability.projectVersionId,
    })
    .from(findingReachability)
    .innerJoin(findings, eq(findings.id, findingReachability.findingId))
    .where(
      projectVersionId
        ? and(
            inArray(findings.componentId, componentIds),
            eq(findingReachability.projectVersionId, projectVersionId)
          )
        : inArray(findings.componentId, componentIds)
    );
  return rows;
}
