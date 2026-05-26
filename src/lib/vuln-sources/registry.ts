import type { VulnSource } from "./interface";
import { ghsaSource } from "./ghsa";
import { nvdSource } from "./nvd";
import { osvSource } from "./osv";

// Each source is registered here. Adding a new source means dropping a
// module into this directory and registering it in the array.
export const vulnSources: VulnSource[] = [osvSource, ghsaSource, nvdSource];

export function getSource(id: VulnSource["id"]): VulnSource | undefined {
  return vulnSources.find((s) => s.id === id);
}
