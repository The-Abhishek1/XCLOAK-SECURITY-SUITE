/** @type {import('next').NextConfig} */
const nextConfig = {
  // Netlify sets NETLIFY=true in its build env and needs the default output.
  // Docker and CI expect standalone — it collapses node_modules into a self-
  // contained server.js + .next/static that the Dockerfile copies directly.
  output: process.env.NETLIFY ? undefined : 'standalone',
  // NOTE: the /api/* proxy to the backend lives in middleware.ts, not here.
  // next.config.js's rewrites() is resolved ONCE into a static manifest at
  // build time (confirmed empirically — verified this the hard way after it
  // silently baked in a stale localhost:8080 destination from build-time env),
  // so it can't support "build once, configure BACKEND_INTERNAL_URL per
  // environment at deploy time." Middleware runs per-request on the Node
  // server and reads process.env fresh every time, which is what that needs.
  images: {
    remotePatterns: [
      { protocol: 'http', hostname: 'localhost' },
    ],
  },
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
          {
            key: 'Content-Security-Policy',
            value: `default-src 'self'; script-src 'self' 'unsafe-inline'${process.env.NODE_ENV !== 'production' ? " 'unsafe-eval'" : ''}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss: https:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`,
          },
        ],
      },
    ];
  },
}

module.exports = nextConfig