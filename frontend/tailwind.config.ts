import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        obsidian: "#070709",
        slatePanel: "#0E0F13",
        slateElevated: "#14161D",
        borderSubtle: "#1C1E26",
        cyanAccent: "#F59E0B",
        cobaltAccent: "#E2E8F0",
        amberGold: "#F59E0B",
        amberGoldHover: "#D97706",
        steelPlatinum: "#E2E8F0",
        steelMuted: "#94A3B8",
        emeraldVerified: "#10B981",
        amberTaint: "#F59E0B",
        crimsonBlocked: "#F43F5E",
      },
      fontFamily: {
        sans: ["var(--font-inter)", "Inter", "system-ui", "sans-serif"],
        mono: ["var(--font-jetbrains)", "JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};

export default config;
