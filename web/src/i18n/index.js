import { ref } from 'vue';
import { createI18n } from 'vue-i18n';
import enUS from 'ant-design-vue/es/locale/en_US';
import en from './en';

export const SUPPORTED_LOCALES = [
  { code: 'zh', htmlLang: 'zh-CN', label: '简体中文', short: '简中', dir: 'ltr' },
  { code: 'zh-TW', htmlLang: 'zh-TW', label: '繁體中文', short: '繁中', dir: 'ltr' },
  { code: 'en', htmlLang: 'en', label: 'English', short: 'EN', dir: 'ltr' },
  { code: 'ru', htmlLang: 'ru', label: 'Русский', short: 'RU', dir: 'ltr' },
  { code: 'fa', htmlLang: 'fa', label: 'فارسی', short: 'FA', dir: 'rtl' },
  { code: 'ja', htmlLang: 'ja', label: '日本語', short: 'JA', dir: 'ltr' },
  { code: 'ko', htmlLang: 'ko', label: '한국어', short: 'KO', dir: 'ltr' },
  { code: 'vi', htmlLang: 'vi', label: 'Tiếng Việt', short: 'VI', dir: 'ltr' },
  { code: 'tr', htmlLang: 'tr', label: 'Türkçe', short: 'TR', dir: 'ltr' },
  { code: 'es', htmlLang: 'es', label: 'Español', short: 'ES', dir: 'ltr' },
];

const LOCALE_MAP = Object.fromEntries(SUPPORTED_LOCALES.map((item) => [item.code, item]));

const MESSAGE_LOADERS = {
  zh: () => import('./zh'),
  'zh-TW': () => import('./zh-TW'),
  en: async () => ({ default: en }),
  ru: () => import('./ru'),
  fa: () => import('./fa'),
  ja: () => import('./ja'),
  ko: () => import('./ko'),
  vi: () => import('./vi'),
  tr: () => import('./tr'),
  es: () => import('./es'),
};

const ANTD_LOCALE_LOADERS = {
  zh: () => import('ant-design-vue/es/locale/zh_CN'),
  'zh-TW': () => import('ant-design-vue/es/locale/zh_TW'),
  en: async () => ({ default: enUS }),
  ru: () => import('ant-design-vue/es/locale/ru_RU'),
  fa: () => import('ant-design-vue/es/locale/fa_IR'),
  ja: () => import('ant-design-vue/es/locale/ja_JP'),
  ko: () => import('ant-design-vue/es/locale/ko_KR'),
  vi: () => import('ant-design-vue/es/locale/vi_VN'),
  tr: () => import('ant-design-vue/es/locale/tr_TR'),
  es: () => import('ant-design-vue/es/locale/es_ES'),
};

const loadedAntdLocales = { en: enUS };
export const currentAntdLocale = ref(enUS);

function detectInitialLocale() {
  const saved = typeof localStorage !== 'undefined' ? localStorage.getItem('shoes_panel_lang') : null;
  if (saved && LOCALE_MAP[saved]) return saved;

  const nav = typeof navigator !== 'undefined' ? (navigator.language || '').toLowerCase() : '';
  if (nav.startsWith('zh-tw') || nav.startsWith('zh-hk') || nav.startsWith('zh-mo') || nav.includes('hant')) {
    return 'zh-TW';
  }
  if (nav.startsWith('zh')) return 'zh';
  if (nav.startsWith('ru')) return 'ru';
  if (nav.startsWith('fa')) return 'fa';
  if (nav.startsWith('ja')) return 'ja';
  if (nav.startsWith('ko')) return 'ko';
  if (nav.startsWith('vi')) return 'vi';
  if (nav.startsWith('tr')) return 'tr';
  if (nav.startsWith('es')) return 'es';
  if (nav.startsWith('en')) return 'en';
  return 'zh';
}

export function applyDocumentLocale(code) {
  if (typeof document === 'undefined') return;
  const meta = LOCALE_MAP[code] || LOCALE_MAP.en;
  document.documentElement.lang = meta.htmlLang;
  document.documentElement.dir = meta.dir;
}

const initialLocale = detectInitialLocale();
applyDocumentLocale(initialLocale);

export const i18n = createI18n({
  legacy: false,
  locale: 'en',
  fallbackLocale: 'en',
  messages: { en },
});

async function ensureLocaleLoaded(code) {
  const meta = LOCALE_MAP[code] || LOCALE_MAP.en;
  const c = meta.code;
  if (!i18n.global.availableLocales.includes(c) && MESSAGE_LOADERS[c]) {
    const mod = await MESSAGE_LOADERS[c]();
    i18n.global.setLocaleMessage(c, mod.default || mod);
  }
  if (!loadedAntdLocales[c] && ANTD_LOCALE_LOADERS[c]) {
    const mod = await ANTD_LOCALE_LOADERS[c]();
    loadedAntdLocales[c] = mod.default || mod;
  }
  return meta;
}

export async function initI18n() {
  await setLocale(initialLocale, false);
}

export function getLocaleMeta(code) {
  return LOCALE_MAP[code] || LOCALE_MAP.en;
}

export async function setLocale(lang, persist = true) {
  const meta = await ensureLocaleLoaded(lang);
  i18n.global.locale.value = meta.code;
  currentAntdLocale.value = loadedAntdLocales[meta.code] || enUS;
  if (persist && typeof localStorage !== 'undefined') {
    localStorage.setItem('shoes_panel_lang', meta.code);
  }
  applyDocumentLocale(meta.code);
}
