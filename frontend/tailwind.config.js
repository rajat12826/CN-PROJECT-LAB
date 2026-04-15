/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        background: "#0A0A0A", // Near-black
        foreground: "#FAFAFA", // Warm white
        muted: "#1A1A1A",      // Subtle surface elevation
        mutedForeground: "#737373", // Secondary text
        accent: "#FF3D00",     // Vermillion
        accentForeground: "#0A0A0A", // Dark text on accent
        border: "#262626",     // Barely-there dividers
        input: "#1A1A1A",      // Input backgrounds
        card: "#0F0F0F",       // Slight elevation
        ring: "#FF3D00",       // Focus state
      },
      fontFamily: {
        sans: ['"Inter Tight"', 'Inter', 'system-ui', 'sans-serif'],
        serif: ['"Playfair Display"', 'Georgia', 'serif'],
        mono: ['"JetBrains Mono"', 'monospace'],
      },
      fontSize: {
        '8xl': '8rem',
        '9xl': '10rem',
      },
      letterSpacing: {
        tighter: '-0.06em',
        tight: '-0.04em',
        wide: '0.05em',
        wider: '0.1em',
        widest: '0.2em',
      },
      borderRadius: {
        none: '0px',
      },
      borderWidth: {
        '3': '3px',
      }
    },
  },
  plugins: [],
}
