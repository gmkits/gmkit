<script setup lang="ts">
import { onMounted, ref } from 'vue';

interface ApiVersion {
  version: string;
  url: string;
}

interface ApiPackage {
  id: string;
  name: string;
  latest: string;
  versions: ApiVersion[];
}

const packages = ref<ApiPackage[]>([]);
const preview = ref(false);
const loading = ref(true);
const error = ref('');

onMounted(async () => {
  try {
    const response = await fetch('/api/versions.json', { cache: 'no-store' });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const manifest = (await response.json()) as { packages?: ApiPackage[] };
    // 发布流水线单独部署历史快照，本地仅构建工作区的 TypeDoc 和 Javadoc。
    preview.value = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
    packages.value = manifest.packages ?? [];
    if (preview.value) {
      for (const entry of packages.value) {
        for (const item of entry.versions) item.url = new URL(item.url, 'https://gmkit.cn').href;
      }
    }
  } catch (cause) {
    error.value = `暂时无法读取版本清单：${cause instanceof Error ? cause.message : String(cause)}`;
  } finally {
    loading.value = false;
  }
});

function open(url: string) {
  if (url) window.location.assign(url);
}
</script>

<template>
  <div class="api-version-catalog" aria-live="polite">
    <div v-if="packages.length" class="api-version-grid">
      <article v-for="entry in packages" :key="entry.id" class="api-version-card">
        <div class="api-version-head">
          <div>
            <span class="api-version-ecosystem">
              {{ entry.id === 'typescript' ? 'npm / TypeDoc' : 'Maven / Javadoc' }}
            </span>
            <strong class="api-version-name">{{ entry.name }}</strong>
          </div>
          <select
            class="api-version-select"
            :aria-label="`${entry.name} API 版本`"
            @change="open(($event.target as HTMLSelectElement).value)"
          >
            <option value="">跳转指定版本</option>
            <option v-for="version in entry.versions" :key="version.version" :value="version.url">
              v{{ version.version }}
            </option>
          </select>
        </div>

        <a v-if="preview" :href="entry.latest">查看本地构建的签名 →</a>
        <div v-if="entry.versions.length" class="api-version-pills">
          <a
            v-for="(version, index) in entry.versions"
            :key="version.version"
            :href="version.url"
            class="api-version-pill"
            :class="{ 'is-latest': index === 0 }"
          >
            <span>v{{ version.version }}</span>
            <em v-if="index === 0">最新已发布</em>
          </a>
        </div>
        <p v-else class="api-version-empty">当前尚无归档的历史版本快照。</p>
      </article>
    </div>

    <p v-else-if="loading" class="api-version-loading">正在加载已发布版本签名快照清单...</p>
    <p v-if="error" class="api-version-error">{{ error }}</p>
  </div>
</template>

<style scoped>
.api-version-catalog {
  margin: 1.15rem 0 1.65rem;
}

.api-version-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 1rem;
}

.api-version-card {
  display: flex;
  min-width: 0;
  box-sizing: border-box;
  flex-direction: column;
  gap: 0.85rem;
  padding: 1.1rem 1.2rem;
  border: 1px solid var(--gmkit-border, rgba(15, 23, 42, 0.12));
  border-radius: 12px;
  background: var(--gmkit-surface, var(--vp-c-bg));
  box-shadow: var(--gmkit-shadow-xs, 0 1px 2px rgba(15, 23, 42, 0.04));
}

.api-version-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 0.65rem;
}

.api-version-ecosystem {
  display: block;
  font-family: var(--gmkit-font-mono, monospace);
  font-size: 0.72rem;
  font-weight: 600;
  color: var(--gmkit-accent, #0f6b61);
}

.api-version-name {
  display: block;
  font-size: 1rem;
  font-weight: 700;
  color: var(--gmkit-ink, var(--vp-c-text));
}

.api-version-select {
  min-height: 2.05rem;
  max-width: 100%;
  padding: 0.28rem 0.6rem;
  font-size: 0.82rem;
  color: var(--gmkit-ink, var(--vp-c-text));
  background: var(--gmkit-surface-alt, var(--vp-c-bg-alt));
  border: 1px solid var(--gmkit-border, var(--vp-c-border));
  border-radius: 7px;
  cursor: pointer;
}

.api-version-select:focus-visible {
  outline: 2px solid var(--gmkit-accent, #0f6b61);
  outline-offset: 2px;
}

.api-version-pills {
  display: flex;
  flex-wrap: wrap;
  gap: 0.45rem;
}

.api-version-pill {
  display: inline-flex;
  align-items: center;
  gap: 0.38rem;
  padding: 0.26rem 0.62rem;
  border-radius: 999px;
  border: 1px solid var(--gmkit-border, var(--vp-c-border));
  background: var(--gmkit-surface-alt, transparent);
  color: var(--gmkit-ink-secondary, var(--vp-c-text));
  font-family: var(--gmkit-font-mono, monospace);
  font-size: 0.78rem;
  font-weight: 560;
  font-variant-numeric: tabular-nums;
  text-decoration: none;
  transition: border-color 0.15s ease, color 0.15s ease, background-color 0.15s ease;
}

.api-version-pill:hover {
  border-color: var(--gmkit-accent, #0f6b61);
  color: var(--gmkit-accent, #0f6b61);
  background: var(--gmkit-accent-soft, rgba(15, 107, 97, 0.08));
  text-decoration: none;
}

.api-version-pill.is-latest {
  border-color: var(--gmkit-accent-border, rgba(15, 107, 97, 0.28));
  background: var(--gmkit-accent-soft, rgba(15, 107, 97, 0.08));
  color: var(--gmkit-accent, #0f6b61);
  font-weight: 650;
}

.api-version-pill em {
  font-family: var(--gmkit-font-sans, sans-serif);
  font-style: normal;
  font-size: 0.68rem;
  opacity: 0.9;
}

.api-version-loading,
.api-version-empty {
  margin: 0;
  font-size: 0.84rem;
  color: var(--gmkit-ink-muted, var(--vp-c-text-mute));
}

.api-version-error {
  margin: 0.5rem 0 0;
  font-size: 0.84rem;
  color: var(--vp-c-danger, #dc2626);
}

@media (max-width: 719px) {
  .api-version-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
