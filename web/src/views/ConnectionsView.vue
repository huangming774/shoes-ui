<template>
  <a-card size="small">
    <a-tabs v-model:activeKey="activeTab">
      <!-- Tab 1: Active Connections -->
      <a-tab-pane key="conns" :tab="`${t('conns.activeTab')} (${filteredConns.length})`">
        <a-alert
          v-if="connError"
          type="warning"
          show-icon
          closable
          :message="connError"
          style="margin-block-end: 10px"
          @close="connError = ''"
        />
        <div class="conns-toolbar">
          <a-space wrap>
            <a-switch v-model:checked="autoRefresh" size="small" />
            <span class="conns-toolbar-label">{{ t('conns.autoRefresh') }}</span>
            <a-button size="small" :loading="loadingConns" @click="fetchConns">{{ t('app.refresh') }}</a-button>
            <a-popconfirm :title="t('conns.closeAllConfirm')" @confirm="closeAll">
              <a-button size="small" danger>{{ t('conns.closeAll') }}</a-button>
            </a-popconfirm>
          </a-space>

          <a-input-search
            v-model:value="connSearch"
            :placeholder="t('conns.searchPlaceholder')"
            style="width: min(260px, 100%)"
            size="small"
            allow-clear
          />
        </div>

        <a-table
          :data-source="filteredConns"
          :columns="connCols"
          row-key="id"
          size="small"
          :loading="loadingConns && conns.length === 0"
          :pagination="{ pageSize: 20 }"
          :scroll="{ x: 860 }"
        >
          <template #bodyCell="{ column, record }">
            <template v-if="column.key === 'inbound'">
              <a-tag color="geekblue">{{ record.metadata?.inboundName || '-' }}</a-tag>
              <a-tag>{{ record.metadata?.network }}</a-tag>
            </template>
            <template v-else-if="column.key === 'source'">
              <code>{{ record.metadata?.sourceIP }}:{{ record.metadata?.sourcePort }}</code>
            </template>
            <template v-else-if="column.key === 'dest'">
              <b>{{ record.metadata?.host || record.metadata?.destinationIP }}</b>:{{ record.metadata?.destinationPort }}
            </template>
            <template v-else-if="column.key === 'chain'">
              <a-tag color="purple">{{ (record.chains || []).join(' → ') || 'DIRECT' }}</a-tag>
            </template>
            <template v-else-if="column.key === 'traffic'">
              <span class="panel-tabular">↑ {{ formatBytes(record.upload) }} / ↓ {{ formatBytes(record.download) }}</span>
            </template>
            <template v-else-if="column.key === 'actions'">
              <a-button
                size="small"
                danger
                type="link"
                :aria-label="t('conns.closeOne')"
                @click="closeOne(record.id)"
              >
                ✕
              </a-button>
            </template>
          </template>
        </a-table>
      </a-tab-pane>

      <!-- Tab 2: Live Shoes Logs -->
      <a-tab-pane key="logs" :tab="t('conns.logsTab')">
        <a-alert
          v-if="logError"
          type="warning"
          show-icon
          closable
          :message="logError"
          style="margin-block-end: 10px"
          @close="logError = ''"
        />
        <div class="conns-toolbar">
          <a-space wrap>
            <a-select v-model:value="streamFilter" size="small" style="width: 130px">
              <a-select-option value="">{{ t('conns.allStreams') }}</a-select-option>
              <a-select-option value="stdout">stdout</a-select-option>
              <a-select-option value="stderr">stderr</a-select-option>
              <a-select-option value="panel">panel</a-select-option>
            </a-select>
            <a-input
              v-model:value="logSearch"
              :placeholder="t('conns.filterLogsPlaceholder')"
              size="small"
              style="width: min(220px, 100%)"
              allow-clear
            />
            <a-checkbox v-model:checked="autoScroll">{{ t('conns.autoScroll') }}</a-checkbox>
          </a-space>

          <a-space wrap>
            <a-button size="small" @click="fetchLogs(true)">{{ t('app.refresh') }}</a-button>
            <a-button size="small" :disabled="filteredLogs.length === 0" @click="downloadLogs">
              {{ t('conns.downloadLogs') }}
            </a-button>
            <a-button size="small" danger @click="clearLogs">{{ t('conns.clearLogs') }}</a-button>
          </a-space>
        </div>

        <div ref="logBoxRef" class="log-terminal">
          <div v-if="filteredLogs.length === 0" class="log-empty">{{ t('conns.noLogs') }}</div>
          <div v-for="l in filteredLogs" :key="l.seq" class="log-line">
            <span class="log-time">[{{ l.time }}]</span>
            <span :class="'log-tag log-' + l.stream">[{{ l.stream }}]</span>
            <span>{{ l.line }}</span>
          </div>
        </div>
      </a-tab-pane>
    </a-tabs>
  </a-card>
</template>

<script setup>
import { computed, nextTick, onMounted, onUnmounted, ref } from 'vue';
import { message } from 'ant-design-vue';
import { useI18n } from 'vue-i18n';
import { api } from '../api';
import { downloadTextFile, formatBytes } from '../utils';

const { t } = useI18n();
const activeTab = ref('conns');
const autoRefresh = ref(true);
const autoScroll = ref(true);

const conns = ref([]);
const loadingConns = ref(false);
const connError = ref('');
const connSearch = ref('');

const logs = ref([]);
const logError = ref('');
const streamFilter = ref('');
const logSearch = ref('');
const logBoxRef = ref(null);
let lastLogSeq = 0;

const connCols = computed(() => [
  { title: t('conns.inboundTag'), key: 'inbound', width: 170 },
  { title: t('conns.source'), key: 'source', width: 170 },
  { title: t('conns.destination'), key: 'dest', ellipsis: true },
  { title: t('conns.chain'), key: 'chain', width: 160 },
  {
    title: t('inbounds.traffic'),
    key: 'traffic',
    width: 190,
    sorter: (a, b) => (a.upload + a.download) - (b.upload + b.download),
  },
  { title: '', key: 'actions', width: 55 },
]);

const filteredConns = computed(() => {
  const q = connSearch.value.trim().toLowerCase();
  if (!q) return conns.value;
  return conns.value.filter((c) => JSON.stringify(c.metadata || {}).toLowerCase().includes(q));
});

const filteredLogs = computed(() => {
  const q = logSearch.value.trim().toLowerCase();
  return logs.value.filter((l) => {
    if (streamFilter.value && l.stream !== streamFilter.value) return false;
    if (q && !l.line.toLowerCase().includes(q)) return false;
    return true;
  });
});

async function fetchConns() {
  loadingConns.value = true;
  try {
    const res = await api.clashConnections();
    conns.value = res?.connections || [];
    connError.value = '';
  } catch (e) {
    connError.value = e.message;
  } finally {
    loadingConns.value = false;
  }
}

async function fetchLogs(reset = false) {
  try {
    const since = reset ? 0 : lastLogSeq;
    const chunk = await api.shoesLogs(since, 400);
    if (reset || since === 0) {
      logs.value = Array.isArray(chunk) ? chunk : [];
    } else if (Array.isArray(chunk) && chunk.length > 0) {
      logs.value = [...logs.value, ...chunk].slice(-1000);
    }
    if (logs.value.length > 0) {
      lastLogSeq = logs.value[logs.value.length - 1].seq || lastLogSeq;
    }
    logError.value = '';
    if (autoScroll.value && logBoxRef.value) {
      await nextTick();
      logBoxRef.value.scrollTop = logBoxRef.value.scrollHeight;
    }
  } catch (e) {
    logError.value = e.message;
  }
}

function downloadLogs() {
  const txt = filteredLogs.value
    .map((l) => `[${l.time}] [${l.stream}] ${l.line}`)
    .join('\n');
  downloadTextFile(`shoes-logs-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.log`, txt);
}

async function closeOne(id) {
  try {
    await api.clashCloseOne(id);
    await fetchConns();
  } catch (e) {
    message.error(e.message);
  }
}

async function closeAll() {
  try {
    await api.clashCloseAll();
    message.success(t('conns.closedAll'));
    await fetchConns();
  } catch (e) {
    message.error(e.message);
  }
}

async function clearLogs() {
  try {
    await api.shoesClearLogs();
    logs.value = [];
    lastLogSeq = 0;
  } catch (e) {
    message.error(e.message);
  }
}

function onVisibilityChange() {
  if (!document.hidden && autoRefresh.value) {
    if (activeTab.value === 'conns') fetchConns();
    else fetchLogs(false);
  }
}

let timer = null;
onMounted(() => {
  fetchConns();
  fetchLogs(true);
  document.addEventListener('visibilitychange', onVisibilityChange);
  timer = setInterval(() => {
    if (!autoRefresh.value || document.hidden) return;
    if (activeTab.value === 'conns') fetchConns();
    else fetchLogs(false);
  }, 2000);
});

onUnmounted(() => {
  if (timer) clearInterval(timer);
  document.removeEventListener('visibilitychange', onVisibilityChange);
});
</script>

<style scoped>
.conns-toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-block-end: 12px;
  gap: 10px;
  flex-wrap: wrap;
}
.conns-toolbar-label {
  font-size: 0.8125rem;
  color: var(--panel-muted);
}
.log-terminal {
  height: 62vh;
  overflow-y: auto;
  background: var(--panel-inset);
  color: var(--panel-text);
  border: 1px solid var(--panel-line);
  padding: 12px;
  border-radius: var(--panel-control-radius);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 0.78rem;
  line-height: 1.55;
}
.log-empty {
  color: var(--panel-muted);
}
.log-line {
  word-break: break-all;
}
.log-time {
  color: var(--panel-muted);
  margin-inline-end: 6px;
}
.log-tag {
  margin-inline-end: 8px;
  font-weight: 600;
}
.log-stdout {
  color: var(--panel-success);
}
.log-stderr {
  color: var(--panel-warning);
}
.log-panel {
  color: var(--panel-accent);
}
</style>
