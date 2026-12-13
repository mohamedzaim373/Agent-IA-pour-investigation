import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        forest: { DEFAULT: "#123F36", 700: "#0D2F28", 50: "#E7EFEC" },
        cream: "#FAF6EE",
        ember: { DEFAULT: "#EE7A3A", dark: "#B5491B" },
        saffron: "#F6C46A",
        alert: "#C8442A",
        ink: "#1F2A27",
      },
      fontFamily: {
        serif: ["Gelasio", "Georgia", "serif"],
        sans: ['"Open Sans"', "system-ui", "sans-serif"],
      },
    },
  },
  plugins: [],
} satisfies Config;
