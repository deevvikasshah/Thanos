import type { ReactNode } from "react";

export const metadata = {
  title: "Thanos — authorized security scanner",
  description: "Scans only targets you can prove you own.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body
        style={{
          margin: 0,
          background: "#0b0712",
          color: "#ede9fe",
          fontFamily: "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif",
        }}
      >
        {children}
      </body>
    </html>
  );
}
