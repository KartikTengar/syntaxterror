import type { Config } from "tailwindcss";

/**
 * The Tailwind theme is a *projection* of the semantic tokens in
 * `src/styles/tokens.css`. A component uses the semantic name
 * (`bg-surface-muted`, `text-severity-high-fg`) and never a raw colour,
 * so a palette change is a change of the token file alone.
 *
 * The font stack prefers IBM Plex Sans and IBM Plex Mono when the
 * workstation has them installed, and falls back through the usual
 * system faces. Nothing is fetched from a font CDN: the interface has to
 * work in an air-gapped deployment (ADR-007), and a page that renders
 * after a failed font request is a page that fails.
 */
const config: Config = {
  darkMode: ["class"],
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      fontFamily: {
        sans: [
          "IBM Plex Sans",
          "Inter",
          "ui-sans-serif",
          "system-ui",
          "-apple-system",
          "Segoe UI",
          "Roboto",
          "Helvetica Neue",
          "Arial",
          "sans-serif",
        ],
        mono: [
          "IBM Plex Mono",
          "ui-monospace",
          "SFMono-Regular",
          "Menlo",
          "Monaco",
          "Consolas",
          "Liberation Mono",
          "monospace",
        ],
      },
      colors: {
        border: "hsl(var(--dt-border))",
        line: {
          strong: "hsl(var(--dt-border-strong))",
          subtle: "hsl(var(--dt-border-subtle))",
        },
        input: "hsl(var(--dt-border))",
        ring: "hsl(var(--dt-focus))",
        background: "hsl(var(--dt-background))",
        foreground: "hsl(var(--dt-foreground))",
        surface: {
          DEFAULT: "hsl(var(--dt-surface))",
          raised: "hsl(var(--dt-surface-raised))",
          sunken: "hsl(var(--dt-surface-sunken))",
          muted: "hsl(var(--dt-surface-muted))",
          hover: "hsl(var(--dt-surface-hover))",
          selected: "hsl(var(--dt-surface-selected))",
        },
        nav: {
          DEFAULT: "hsl(var(--dt-nav))",
          raised: "hsl(var(--dt-nav-raised))",
          foreground: "hsl(var(--dt-nav-foreground))",
          muted: "hsl(var(--dt-nav-foreground-muted))",
          border: "hsl(var(--dt-nav-border))",
        },
        primary: {
          DEFAULT: "hsl(var(--dt-accent))",
          hover: "hsl(var(--dt-accent-hover))",
          foreground: "hsl(var(--dt-accent-foreground))",
          subtle: "hsl(var(--dt-accent-subtle))",
        },
        muted: {
          DEFAULT: "hsl(var(--dt-surface-muted))",
          foreground: "hsl(var(--dt-foreground-muted))",
        },
        subtle: {
          DEFAULT: "hsl(var(--dt-foreground-subtle))",
          foreground: "hsl(var(--dt-foreground-subtle))",
        },
        destructive: {
          DEFAULT: "hsl(var(--dt-destructive))",
          foreground: "hsl(var(--dt-destructive-foreground))",
          subtle: "hsl(var(--dt-destructive-subtle))",
        },
        severity: {
          critical: {
            fg: "hsl(var(--dt-severity-critical-fg))",
            bg: "hsl(var(--dt-severity-critical-bg))",
          },
          high: {
            fg: "hsl(var(--dt-severity-high-fg))",
            bg: "hsl(var(--dt-severity-high-bg))",
          },
          medium: {
            fg: "hsl(var(--dt-severity-medium-fg))",
            bg: "hsl(var(--dt-severity-medium-bg))",
          },
          low: {
            fg: "hsl(var(--dt-severity-low-fg))",
            bg: "hsl(var(--dt-severity-low-bg))",
          },
          info: {
            fg: "hsl(var(--dt-severity-info-fg))",
            bg: "hsl(var(--dt-severity-info-bg))",
          },
          none: {
            fg: "hsl(var(--dt-severity-none-fg))",
            bg: "hsl(var(--dt-severity-none-bg))",
          },
        },
        status: {
          succeeded: {
            fg: "hsl(var(--dt-status-succeeded-fg))",
            bg: "hsl(var(--dt-status-succeeded-bg))",
          },
          partial: {
            fg: "hsl(var(--dt-status-partial-fg))",
            bg: "hsl(var(--dt-status-partial-bg))",
          },
          failed: {
            fg: "hsl(var(--dt-status-failed-fg))",
            bg: "hsl(var(--dt-status-failed-bg))",
          },
          running: {
            fg: "hsl(var(--dt-status-running-fg))",
            bg: "hsl(var(--dt-status-running-bg))",
          },
          pending: {
            fg: "hsl(var(--dt-status-pending-fg))",
            bg: "hsl(var(--dt-status-pending-bg))",
          },
          skipped: {
            fg: "hsl(var(--dt-status-skipped-fg))",
            bg: "hsl(var(--dt-status-skipped-bg))",
          },
          unknown: {
            fg: "hsl(var(--dt-status-unknown-fg))",
            bg: "hsl(var(--dt-status-unknown-bg))",
          },
          timeout: {
            fg: "hsl(var(--dt-status-timeout-fg))",
            bg: "hsl(var(--dt-status-timeout-bg))",
          },
        },
        provenance: {
          observed: {
            fg: "hsl(var(--dt-provenance-observed-fg))",
            bg: "hsl(var(--dt-provenance-observed-bg))",
          },
          inferred: {
            fg: "hsl(var(--dt-provenance-inferred-fg))",
            bg: "hsl(var(--dt-provenance-inferred-bg))",
          },
          imported: {
            fg: "hsl(var(--dt-provenance-imported-fg))",
            bg: "hsl(var(--dt-provenance-imported-bg))",
          },
          synthetic: {
            fg: "hsl(var(--dt-provenance-synthetic-fg))",
            bg: "hsl(var(--dt-provenance-synthetic-bg))",
          },
          heuristic: {
            fg: "hsl(var(--dt-provenance-heuristic-fg))",
            bg: "hsl(var(--dt-provenance-heuristic-bg))",
          },
        },
        code: {
          DEFAULT: "hsl(var(--dt-code-fg))",
          bg: "hsl(var(--dt-code-bg))",
          border: "hsl(var(--dt-code-border))",
        },
        evidence: {
          DEFAULT: "hsl(var(--dt-evidence-fg))",
          bg: "hsl(var(--dt-evidence-bg))",
        },
      },
      borderRadius: {
        sm: "var(--dt-radius-sm)",
        DEFAULT: "var(--dt-radius)",
        md: "var(--dt-radius)",
        lg: "var(--dt-radius-lg)",
        xl: "var(--dt-radius-xl)",
      },
      fontSize: {
        "2xs": ["0.6875rem", { lineHeight: "1rem" }],
      },
      spacing: {
        row: "var(--dt-row-height)",
        "row-comfortable": "var(--dt-row-height-comfortable)",
        sidebar: "var(--dt-sidebar-width)",
        "sidebar-collapsed": "var(--dt-sidebar-collapsed)",
        header: "var(--dt-header-height)",
      },
      boxShadow: {
        overlay: "var(--dt-shadow-overlay)",
        sm: "var(--dt-shadow-sm)",
        DEFAULT: "var(--dt-shadow)",
        lg: "var(--dt-shadow-lg)",
      },
      transitionDuration: {
        DEFAULT: "120ms",
      },
      keyframes: {
        "accordion-down": {
          from: { height: "0" },
          to: { height: "var(--radix-accordion-content-height)" },
        },
        "accordion-up": {
          from: { height: "var(--radix-accordion-content-height)" },
          to: { height: "0" },
        },
      },
      animation: {
        "accordion-down": "accordion-down 0.2s ease-out",
        "accordion-up": "accordion-up 0.2s ease-out",
      },
    },
  },
  plugins: [],
};

export default config;
