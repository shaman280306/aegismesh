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
        obsidian: "#090D16",
        slatePanel: "#0F1623",
        slateElevated: "#141D2E",
        borderSubtle: "#1E293B",
        cyanAccent: "#06B6D4",
        cobaltAccent: "#3B82F6",
        emeraldVerified: "#10B981",
        amberTaint: "#F59E0B",
        crimsonBlocked: "#EF4444",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
    },
  },
  plugins: [],
};

export default config;
