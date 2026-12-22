import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  experimental: {
    // Vinext checks multipart requests as possible server actions before API
    // routing. Allow the largest JSON request plus headers.
    serverActions: { bodySizeLimit: "257mb" },
  },
};

export default nextConfig;
