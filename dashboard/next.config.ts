import type { NextConfig } from "next";
const target = process.env.AEGIS_API_INTERNAL_ORIGIN || "http://127.0.0.1:8766";
const config: NextConfig = {
  poweredByHeader: false,
  async rewrites() {
    return [{ source: "/api/:path*", destination: target + "/api/:path*" }];
  },
};
export default config;
