import type { ReactNode } from "react";
import { Nav } from "@/components/Nav";
import { StatusBadge } from "@/components/StatusBadge";

export const metadata = { title: "CodeTwin P2.5 lab store" };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <Nav />
        <main>{children}</main>
        <footer>
          Isolated security lab. Synthetic data only. <StatusBadge />
        </footer>
      </body>
    </html>
  );
}
