import colors from 'tailwindcss/colors';

const themedForegrounds = Object.fromEntries([
  'teal', 'cyan', 'sky', 'blue', 'emerald', 'green', 'amber', 'yellow', 'rose', 'red', 'orange', 'indigo', 'violet', 'purple',
].map((name) => [name, Object.fromEntries(Object.entries(colors[name]).map(([shade, hex]) => [
  shade,
  `rgb(var(--foreground-${name}, ${[1, 3, 5].map((offset) => parseInt(hex.slice(offset, offset + 2), 16)).join(' ')}) / <alpha-value>)`,
]))]));

/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        // Existing surface and copy utilities share the application theme.
        slate: Object.fromEntries([50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950].map((shade) => [
          shade, `rgb(var(--slate-${shade}) / <alpha-value>)`,
        ])),
      },
      textColor: {
        ...themedForegrounds,
        // Unread badges use dark ink over a bright green fill in both themes.
        slate: { 950: colors.slate[950] },
      },
    },
  },
  plugins: [],
};
