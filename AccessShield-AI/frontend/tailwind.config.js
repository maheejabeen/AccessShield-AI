/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#060d1c',
          900: '#0a1428',
          850: '#0d1a33',
          800: '#10203d',
          700: '#172b50',
          600: '#1f3966',
          500: '#2a4a80',
        },
        brand: { 400: '#5aa2ff', 500: '#2f80ed', 600: '#1f6fe0' },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'Segoe UI', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'Consolas', 'monospace'],
      },
    },
  },
  plugins: [],
};
