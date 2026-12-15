import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#0a0f1c",          // dark navy
        surface: "#121826",     // deep charcoal
        raised: "#1a2133",
        line: "#232c3f",
        fg: "#e8ecf3",
        muted: "#8b95a7",
        brand: { DEFAULT: "#10b981", strong: "#059669", soft: "#10b98119" },
        critical: "#ef4444",
        warn: "#f59e0b",
        info: "#3b82f6",
      },
      fontFamily: {
        sans: ["var(--font-geist-sans)", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["var(--font-geist-mono)", "ui-monospace", "monospace"],
      },
      borderRadius: { lg: "10px", md: "8px", sm: "6px" },
    },
  },
  plugins: [],
};
export default config;
