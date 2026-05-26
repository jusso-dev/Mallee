import Link from "next/link";
import { desc, eq } from "drizzle-orm";
import { db } from "@/db";
import { imageLayerBinaries, imageLayers, projectVersions, projects } from "@/db/schema";
import { requireSession } from "@/lib/auth-helpers";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TBody, TD, TH, THead, TR } from "@/components/ui/table";

export default async function LayersPage() {
  const ctx = await requireSession();
  const layers = await db
    .select({
      id: imageLayers.id,
      imageRef: imageLayers.imageRef,
      digest: imageLayers.digest,
      mediaType: imageLayers.mediaType,
      sizeBytes: imageLayers.sizeBytes,
      reusedCount: imageLayers.reusedCount,
      projectId: projects.id,
      projectName: projects.name,
      version: projectVersions.version,
    })
    .from(imageLayers)
    .leftJoin(projectVersions, eq(projectVersions.id, imageLayers.projectVersionId))
    .leftJoin(projects, eq(projects.id, projectVersions.projectId))
    .where(eq(projects.organisationId, ctx.organisation.id))
    .orderBy(desc(imageLayers.reusedCount))
    .limit(100);

  const binaries = await db
    .select({
      layerId: imageLayerBinaries.imageLayerId,
      component: imageLayerBinaries.detectedComponent,
    })
    .from(imageLayerBinaries);
  const binaryCount = binaries.reduce<Record<string, number>>((acc, row) => {
    acc[row.layerId] = (acc[row.layerId] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Image layers</h1>
        <p className="text-sm text-muted-foreground">
          OCI layer reuse and binary fingerprints discovered during watched image generation.
        </p>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Layer reuse report</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <THead>
              <TR>
                <TH>Digest</TH>
                <TH>Image</TH>
                <TH>Project</TH>
                <TH>Reused</TH>
                <TH>Binaries</TH>
              </TR>
            </THead>
            <TBody>
              {layers.map((layer) => (
                <TR key={layer.id}>
                  <TD className="font-mono text-xs">{layer.digest.slice(0, 28)}…</TD>
                  <TD className="text-muted-foreground">{layer.imageRef}</TD>
                  <TD>
                    {layer.projectId ? (
                      <Link href={`/projects/${layer.projectId}`} className="hover:underline">
                        {layer.projectName}@{layer.version}
                      </Link>
                    ) : (
                      "—"
                    )}
                  </TD>
                  <TD>{layer.reusedCount}</TD>
                  <TD>{binaryCount[layer.id] ?? 0}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
