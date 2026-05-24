import type { Config } from "tailwindcss";

const config: Config = {
  darkMode: ["class"],
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    container: {
      center: true,
      padding: "1rem",
      screens: { "2xl": "1400px" },
    },
    extend: {
      colors: {
        // Eucalypt-inspired palette against a near-black background
        background: "hsl(var(--background))",
        foreground: "hsl(var(--foreground))",
        card: {
          DEFAULT: "hsl(var(--card))",
          foreground: "hsl(var(--card-foreground))",
        },
        muted: {
          DEFAULT: "hsl(var(--muted))",
          foreground: "hsl(var(--muted-foreground))",
        },
        border: "hsl(var(--border))",
        input: "hsl(var(--input))",
        ring: "hsl(var(--ring))",
        primary: {
          DEFAULT: "hsl(var(--primary))",
          foreground: "hsl(var(--primary-foreground))",
        },
        secondary: {
          DEFAULT: "hsl(var(--secondary))",
          foreground: "hsl(var(--secondary-foreground))",
        },
        accent: {
          DEFAULT: "hsl(var(--accent))",
          foreground: "hsl(var(--accent-foreground))",
        },
        destructive: {
          DEFAULT: "hsl(var(--destructive))",
          foreground: "hsl(var(--destructive-foreground))",
        },
        // Severity scale used everywhere risk is displayed
        severity: {
          critical: "hsl(0 75% 55%)",
          high: "hsl(20 90% 55%)",
          medium: "hsl(40 90% 55%)",
          low: "hsl(200 70% 55%)",
          none: "hsl(140 10% 50%)",
        },
        eucalypt: {
          50: "hsl(140 25% 95%)",
          100: "hsl(140 22% 88%)",
          200: "hsl(140 20% 78%)",
          300: "hsl(140 18% 64%)",
          400: "hsl(140 22% 50%)",
          500: "hsl(140 28% 40%)",
          600: "hsl(140 32% 32%)",
          700: "hsl(140 35% 24%)",
          800: "hsl(140 35% 16%)",
          900: "hsl(140 30% 10%)",
        },
      },
      borderRadius: {
        lg: "var(--radius)",
        md: "calc(var(--radius) - 2px)",
        sm: "calc(var(--radius) - 4px)",
      },
      fontFamily: {
        sans: ["ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
      },
    },
  },
  plugins: [require("tailwindcss-animate")],
};

export default config;
