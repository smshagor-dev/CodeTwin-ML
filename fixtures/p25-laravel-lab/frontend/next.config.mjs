/** @type {import('next').NextConfig} */
const nextConfig = {
  poweredByHeader: false,
  reactStrictMode: true,
  // The lab never phones home and never optimizes remote images.
  images: { unoptimized: true },
};

export default nextConfig;
