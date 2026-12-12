import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  /* config options here */
  experimental: {
    agentFeedback: true,
  },
  cacheComponents: true,
  partialPrefetching: true,
  /* The serverless Chromium must load from node_modules at runtime:
     its bin path resolves through import.meta.url, which breaks when
     a bundler relocates the module. */
  serverExternalPackages: ["@sparticuz/chromium"],
  /* Its brotli binaries are read through fs paths no tracer follows,
     so force them into the relay routes' file traces for the Vercel
     function bundle. playwright-core needs the same treatment: it reads
     browsers.json at module load through a path the tracer misses, and
     a missing file kills the whole route at import. */
  outputFileTracingIncludes: {
    "/api/ppsecure/post.srf": [
      "./node_modules/@sparticuz/chromium/bin/**",
      "./node_modules/playwright-core/**",
    ],
    "/api/GetCredentialType.srf": [
      "./node_modules/@sparticuz/chromium/bin/**",
      "./node_modules/playwright-core/**",
    ],
    "/api/relay-health": [
      "./node_modules/@sparticuz/chromium/bin/**",
      "./node_modules/playwright-core/**",
    ],
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
