/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        brand: {
          50: "#eff6ff",
          100: "#dbeafe",
          600: "#0f4c81",
          700: "#0b3a63",
          800: "#082b4a",
        },
      },
    },
  },
  plugins: [],
};
