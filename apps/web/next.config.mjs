const api = (process.env.API_ORIGIN ?? "http://127.0.0.1:4000").replace(/\/+$/, "");

/** Same-origin proxy: browser only ever talks to the web origin; authentication cookies remain first-party host-scoped. */
export default {
  poweredByHeader: false,
  async rewrites() {
    return [
      { source: "/apple-touch-icon.png", destination: "/apple-icon.png" },
      { source: "/api/:path*", destination: `${api}/api/:path*` },
    ];
  },
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
          { key: "X-Frame-Options", value: "DENY" },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "same-origin" },
        ],
      },
    ];
  },
};
