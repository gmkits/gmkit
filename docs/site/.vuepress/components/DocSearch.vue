<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, ref, shallowRef, useId, watch } from 'vue';
import { RouteLink, useRouter } from 'vuepress/client';
import type { SearchPage } from '../search';

const router = useRouter();
const id = useId();
const mounted = ref(false);
const modifier = ref('⌘');
const dialog = ref<HTMLDialogElement>();
const input = ref<HTMLInputElement>();
const list = ref<HTMLElement>();
const index = shallowRef<SearchPage[]>();
const failed = ref(false);
const query = ref('');
const selected = ref(0);

const shortcuts = ['/guide/typescript.html', '/guide/java.html', '/algorithms/', '/manual/interoperability.html', '/api/'];
const normalize = (text: string) => text.normalize('NFKC').toLowerCase().replace(/[\s._/()-]/g, '');
const terms = computed(() => query.value.normalize('NFKC').split(/[\s./]+/).map(normalize)
  .filter(Boolean).map((word) => word === 'ts' ? 'typescript' : word));

interface Result {
  href: string;
  title: string;
  context?: string;
  score: number;
}

const results = computed<Result[]>(() => {
  const pages = index.value;
  if (!pages) return [];
  const words = terms.value;
  if (!words.length) {
    return shortcuts.flatMap((href) => {
      const page = pages.find((entry) => entry.path === href);
      return page ? [{ href, title: page.title, score: 0 }] : [];
    });
  }

  const phrase = words.join('');
  const matches: Result[] = [];
  for (const page of pages) {
    const title = normalize(page.title);
    const aliases = page.aliases.split(' ').map(normalize);
    const inPage = (word: string) => title.includes(word) || aliases.some((alias) => alias.includes(word));
    if (words.every(inPage)) {
      const score = title === phrase ? 120 : title.startsWith(phrase) ? 110
        : words.every((word) => title.includes(word)) ? 80 : aliases.includes(phrase) ? 65 : 40;
      matches.push({ title: page.title, href: page.path, score });
    }

    for (const [section, slug, methodNames] of page.sections) {
      const heading = normalize(section);
      const inHeading = (word: string) => heading.includes(word);
      const methods = methodNames?.split(' ') ?? [];
      const exact = methods.find((name) => normalize(name) === phrase);
      const method = exact ?? methods.find((name) => {
        const key = normalize(name);
        return words.some((word) => key.includes(word))
          && words.every((word) => key.includes(word) || inHeading(word) || inPage(word));
      });
      if (!method && !(words.some(inHeading) && words.every((word) => inHeading(word) || inPage(word)))) continue;
      // 通用类型页也会提及具体函数，同名时优先其所属模块的签名。
      const module = page.path.split('/').pop()?.replace('.html', '');
      const inModule = module && phrase.startsWith(module);
      const score = exact ? (inModule ? 105 : 92)
        : heading === phrase ? 85 : heading.includes(phrase) ? 60 : method ? 50 : 45;
      matches.push({
        href: page.path + '#' + slug,
        title: method && !heading.includes(phrase) ? method + '() · ' + section : section,
        context: page.title,
        score,
      });
    }
  }
  return matches.sort((a, b) => b.score - a.score).slice(0, 24);
});

async function openSearch() {
  if (!dialog.value) return;
  if (!dialog.value.open) {
    query.value = '';
    selected.value = 0;
    if (list.value) list.value.scrollTop = 0;
    dialog.value.showModal();
  }
  input.value?.focus();
  input.value?.select();
  if (index.value) return;
  failed.value = false;
  try {
    index.value = (await import('@temp/gmkit-search.js')).default;
  } catch {
    failed.value = true;
  }
}

function shortcut(event: KeyboardEvent) {
  if (!event.isComposing && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
    event.preventDefault();
    void openSearch();
  }
}

function navigate(event: KeyboardEvent) {
  if (event.isComposing || !results.value.length) return;
  if (event.key === 'Enter') {
    event.preventDefault();
    dialog.value?.close();
    void router.push(results.value[selected.value].href);
  } else if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
    event.preventDefault();
    const count = results.value.length;
    selected.value = (selected.value + (event.key === 'ArrowUp' ? -1 : 1) + count) % count;
    nextTick(() => list.value?.children[selected.value]?.scrollIntoView({ block: 'nearest' }));
  }
}

watch(results, () => {
  selected.value = 0;
  if (list.value) list.value.scrollTop = 0;
});
onMounted(() => {
  modifier.value = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘' : 'Ctrl';
  mounted.value = true;
  window.addEventListener('keydown', shortcut);
});
onBeforeUnmount(() => window.removeEventListener('keydown', shortcut));
</script>

<template>
  <button
    type="button" class="gm-doc-search" aria-label="搜索文档" aria-haspopup="dialog"
    aria-keyshortcuts="Control+k Meta+k" @click="openSearch"
  >
    <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
      <circle cx="10.5" cy="10.5" r="7.5" /><path d="m16 16 5 5" stroke-linecap="round" />
    </svg>
    <span>搜索文档</span>
    <kbd>{{ modifier }} K</kbd>
  </button>
  <Teleport v-if="mounted" to="body">
    <dialog ref="dialog" class="gm-search-dialog" aria-label="搜索文档" @click.self="dialog?.close()">
      <div class="gm-search-panel">
        <div class="gm-search-field">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
            <circle cx="10.5" cy="10.5" r="7.5" /><path d="m16 16 5 5" stroke-linecap="round" />
          </svg>
          <input
            ref="input" v-model="query" type="text" role="combobox" aria-label="搜索文档"
            aria-autocomplete="list" :aria-expanded="results.length > 0" :aria-controls="id"
            :aria-activedescendant="results.length ? id + '-' + selected : undefined"
            placeholder="搜索文档、算法或 API 方法" autofocus autocomplete="off" spellcheck="false"
            @keydown="navigate"
          />
          <button type="button" aria-label="关闭搜索" @click="dialog?.close()">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
              <path d="m6 6 12 12M6 18 18 6" stroke-linecap="round" />
            </svg>
          </button>
        </div>
        <div class="gm-search-status" role="status">
          <template v-if="failed">文档索引加载失败。<button type="button" @click="openSearch">重新加载</button></template>
          <template v-else-if="!index">正在加载文档索引…</template>
          <template v-else-if="!terms.length">常用文档</template>
          <template v-else-if="!results.length">没有找到相关文档，试试 SM4、密钥交换或 sm2Sign。</template>
          <template v-else>搜索结果 · {{ results.length }}</template>
        </div>
        <div :id="id" ref="list" class="gm-search-list" role="listbox" aria-label="文档列表">
          <RouteLink
            v-for="(item, i) in results" :id="id + '-' + i" :key="item.href"
            :to="item.href" role="option" :aria-selected="selected === i" tabindex="-1"
            @pointermove="selected = i" @mousedown.prevent @click="dialog?.close()"
          >
            <span aria-hidden="true">{{ item.context ? '#' : '›' }}</span>
            <div>{{ item.title }}<small v-if="item.context">{{ item.context }}</small></div>
          </RouteLink>
        </div>
        <div class="gm-search-help" aria-hidden="true">↑ ↓ 选择　↵ 打开　Esc 关闭</div>
      </div>
    </dialog>
  </Teleport>
</template>

<style scoped>
.gm-doc-search {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  width: 210px;
  height: 34px;
  padding: 0 9px 0 11px;
  box-sizing: border-box;
  border: 1px solid var(--gm-border);
  border-radius: 7px;
  color: var(--gm-muted);
  background: var(--gm-soft);
  font: inherit;
  font-size: 13px;
  cursor: pointer;
  white-space: nowrap;
}

.gm-doc-search kbd {
  margin-inline-start: auto;
  padding: 1px 5px;
  border: 1px solid var(--gm-border);
  border-radius: 4px;
  background: var(--gm-bg);
  font: 12px/16px system-ui, sans-serif;
}

.gm-doc-search:hover,
.gm-doc-search:focus-visible,
.gm-search-panel button:focus-visible {
  color: var(--gm-accent);
  border-color: currentColor;
  outline-color: currentColor;
}

.gm-search-dialog {
  width: min(570px, calc(100vw - 28px));
  max-width: none;
  max-height: none;
  margin: min(14vh, 110px) auto auto;
  padding: 0;
  border: 1px solid var(--gm-border);
  border-radius: 13px;
  background: var(--gm-bg);
  color: var(--gm-fg);
  box-shadow: 0 20px 80px #06153233;
}

.gm-search-dialog::backdrop { background: rgb(12 24 43 / 38%); }
:global([data-theme='dark'] .gm-search-dialog::backdrop) { background: rgb(0 5 16 / 62%); }
:global(html:has(.gm-search-dialog[open])) { overflow-y: hidden; }

.gm-search-panel {
  display: flex;
  flex-direction: column;
  max-height: 76vh;
  max-height: 76dvh;
  line-height: 1.5;
}

.gm-search-field {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 12px 14px 12px 19px;
  color: var(--gm-accent);
  border-bottom: 1px solid var(--gm-border);
}

.gm-search-field:focus-within { border-color: var(--gm-accent); }
.gm-search-field input {
  flex: 1;
  min-width: 0;
  padding: 0;
  border: 0;
  outline: 0;
  color: var(--gm-fg);
  background: none;
  font: inherit;
  font-size: 16px;
}

.gm-search-field input::placeholder { color: var(--gm-muted); }
.gm-search-panel button {
  padding: 6px;
  border: 0;
  border-radius: 5px;
  background: none;
  color: var(--gm-accent);
  cursor: pointer;
}

.gm-search-field button { display: flex; color: var(--gm-muted); }
.gm-search-panel button:hover { background: var(--gm-soft); }
.gm-search-help,
.gm-search-status { padding: 12px 19px; color: var(--gm-muted); font-size: 13px; }
.gm-search-help { border-top: 1px solid var(--gm-border); font-size: 12px; }
.gm-search-list { overflow-y: auto; overscroll-behavior: contain; padding: 0 8px 8px; }
.gm-search-list a {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 12px;
  border-radius: 7px;
  color: var(--gm-fg);
  text-decoration: none;
  overflow-wrap: anywhere;
  font-size: 15px;
}

.gm-search-list a[aria-selected='true'] { color: var(--gm-accent); background: var(--gm-tint); }
.gm-search-list span { width: 14px; flex: none; text-align: center; color: var(--gm-accent); }
.gm-search-list small { display: block; margin-top: 3px; color: var(--gm-muted); font-size: 12px; }

@media (max-width: 840px) {
  .gm-doc-search {
    width: 34px;
    justify-content: center;
    padding: 0;
    border: 0;
    background: transparent;
    color: var(--gm-fg);
  }
  .gm-doc-search span, .gm-doc-search kbd, .gm-search-help { display: none; }
  .gm-search-dialog { margin-top: 6dvh; }
  .gm-search-panel { max-height: 84dvh; }
  .gm-search-field { gap: 8px; padding-inline: 12px 8px; }
}
</style>
