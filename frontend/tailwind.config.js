/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: { navy: { 900: "#0b1f3a", 800: "#12294a", 700: "#1b3a64" }, ink: "#1f2937" },
      fontFamily: { sans: ["Inter", "Noto Sans Tamil", "system-ui", "sans-serif"] },
    },
  },
  plugins: [],
};
