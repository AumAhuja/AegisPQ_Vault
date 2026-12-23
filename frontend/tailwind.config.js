/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        midnight: {
          950: '#06050B',
          900: '#0B0914',
          850: '#110E1E',
          800: '#181429',
          700: '#241E3C',
        },
        peachaccent: {
          300: '#F8C6A8',
          400: '#F2AD88',
          500: '#E5946B',
        },
        violetaccent: {
          300: '#C49BFF',
          400: '#A864F7',
          500: '#8B46F2',
          600: '#722EDB',
        },
      },
      fontFamily: {
        sans: ['Plus Jakarta Sans', 'Inter', 'system-ui', '-apple-system', 'sans-serif'],
        mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'monospace'],
      },
    },
  },
  plugins: [],
};
