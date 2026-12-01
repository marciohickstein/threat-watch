import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// The API uses a self-signed dev cert, hence secure: false (dev only).
const api = { target: 'https://localhost:8443', secure: false };
export default defineConfig({
  plugins: [react()],
  server: { host: '127.0.0.1', proxy: { '/api': api, '/socket.io': { ...api, ws: true } } },
});
