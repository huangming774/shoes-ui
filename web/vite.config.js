import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';
import Components from 'unplugin-vue-components/vite';
import { AntDesignVueResolver } from 'unplugin-vue-components/resolvers';

export default defineConfig({
  base: './',
  plugins: [
    vue(),
    Components({
      resolvers: [AntDesignVueResolver({ importStyle: false })],
      dts: false,
    }),
  ],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    chunkSizeWarningLimit: 1000,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules')) {
            if (id.includes('ant-design-vue/es/locale')) return undefined;
            if (id.includes('chart.js')) return 'vendor-charts';
            if (id.includes('qrcode')) return 'vendor-qrcode';
            if (id.includes('ant-design-vue') || id.includes('@ant-design')) {
              return 'vendor-antd';
            }
            if (id.includes('vue-i18n') || id.includes('@intlify')) return 'vendor-i18n';
            if (id.includes('vue') || id.includes('dayjs')) return 'vendor-vue';
          }
        },
      },
    },
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:54321',
      '/sub': 'http://127.0.0.1:54321',
      '/health': 'http://127.0.0.1:54321',
    },
  },
});
