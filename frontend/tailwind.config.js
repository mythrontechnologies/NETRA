/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      // "navy" and "slate" keep their names so existing pages pick up the warm palette.
      colors: {
        navy: { 900: "#4E4639", 800: "#5E5444", 700: "#665A49" },
        slate: { 50: "#EFE7D8", 100: "#E9E0D1", 200: "#DDD0BA", 300: "#D6C9B2", 400: "#8D7F69", 500: "#6B5E4B", 600: "#5F5342", 700: "#4E4639", 800: "#342B20" },
        ink: "#342B20", page: "#E9E0D1", card: "#F5F0E7", khaki: "#CBB694", gold: "#CF9E4F", bronze: "#A57542", lavender: "#C6B1F2",
      },
      fontFamily: { sans: ["Inter", "Noto Sans Tamil", "system-ui", "sans-serif"] },
    },
  },
  plugins: [],
};
