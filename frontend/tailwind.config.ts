import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: "class",
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        obsidian: "rgb(var(--aegis-canvas) / <alpha-value>)",
        slatePanel: "rgb(var(--aegis-panel) / <alpha-value>)",
        slateElevated: "rgb(var(--aegis-elevated) / <alpha-value>)",
        borderSubtle: "rgb(var(--aegis-border) / <alpha-value>)",
        cyanAccent: "rgb(var(--aegis-cyan) / <alpha-value>)",
        cobaltAccent: "rgb(var(--aegis-indigo) / <alpha-value>)",
        amberGold: "rgb(var(--aegis-primary) / <alpha-value>)",
        amberGoldHover: "rgb(var(--aegis-primary-hover) / <alpha-value>)",
        steelPlatinum: "rgb(var(--aegis-ink) / <alpha-value>)",
        steelMuted: "rgb(var(--aegis-muted) / <alpha-value>)",
        emeraldVerified: "rgb(var(--aegis-verified) / <alpha-value>)",
        amberTaint: "rgb(var(--aegis-taint) / <alpha-value>)",
        crimsonBlocked: "rgb(var(--aegis-blocked) / <alpha-value>)",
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
