import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  experimental: {
    // Vinext checks multipart requests as possible server actions before API
    // routing. Allow a 25 MiB ZIP plus multipart fields and headers.
    serverActions: { bodySizeLimit: "26mb" },
  },
};

export default nextConfig;
