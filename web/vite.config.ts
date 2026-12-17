import path from 'node:path';
import { fileURLToPath } from 'node:url';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  base: './',
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  build: {
    outDir: 'dist',
    rolldownOptions: {
      output: {
        // Cache the React runtime independently of page revisions, and avoid a
        // separate network request for every icon shared by two or more routes.
        codeSplitting: {
          groups: [
            { name: 'react', test: /\/node_modules\/(react|react-dom|react-router|scheduler)\// },
            { name: 'icons', test: /\/node_modules\/lucide-react\//, minShareCount: 2 },
          ],
        },
      },
    },
    // Use Vite’s default cleanup inside the project. public/.gitkeep restores
    // the tracked Rust embed marker with every production build.
  },
});
