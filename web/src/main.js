import { createApp } from 'vue';
import 'ant-design-vue/dist/reset.css';
import './panel.css';
import App from './App.vue';
import { i18n, initI18n } from './i18n';

async function bootstrap() {
  await initI18n();
  const app = createApp(App);
  app.use(i18n);
  app.mount('#app');
}

bootstrap();
