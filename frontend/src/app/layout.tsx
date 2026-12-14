import type { Metadata } from "next";
import { Inter, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import { AppShell } from "@/components/layout/AppShell";

const inter = Inter({ subsets: ["latin"], variable: "--font-inter" });
const jetbrains = JetBrains_Mono({ subsets: ["latin"], variable: "--font-jetbrains" });

export const metadata: Metadata = {
  title: "AegisMesh — Multi-Agent AI Security & Compositional Assurance",
  description: "Effect-Centric Delegation Assurance & Spatial Compositional Trust Control Plane",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`${inter.variable} ${jetbrains.variable}`} suppressHydrationWarning>
      <body className="bg-obsidian text-steelPlatinum antialiased font-sans">
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
