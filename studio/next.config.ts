import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import type { NextConfig } from "next";

// The build's id comes from the source, not from chance: the same source builds the same
// studio/dist byte for byte, so a rebuild without changes leaves git clean, and a changed
// source gets a new id (its files under /_next/static are cached for good).
function sourceId(): string {
  const h = createHash("sha256");
  const walk = (p: string) => {
    if (statSync(p).isDirectory()) {
      for (const n of readdirSync(p).sort()) walk(join(p, n));
    } else {
      h.update(p).update(readFileSync(p));
    }
  };
  for (const p of ["app", "components", "lib", "package.json", "pnpm-lock.yaml", "next.config.ts", "tsconfig.json"]) walk(p);
  return h.digest("hex").slice(0, 20);
}

// A static export: 'pentrail studio' serves dist/ itself, so there is no Next.js server,
// no API routes and nothing fetched from the internet at run time.
const config: NextConfig = {
  output: "export",
  distDir: "dist",
  trailingSlash: true,
  images: { unoptimized: true },
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  generateBuildId: async () => sourceId(),
};

export default config;
