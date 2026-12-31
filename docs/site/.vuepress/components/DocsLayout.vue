<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue';
import { Content, RouteLink } from 'vuepress/client';
import { PageContent, useDarkMode, useData } from 'vuepress-theme-hope/client';
import { packages } from '../../catalog/packages.json';
import DocIcon from './DocIcon.vue';
import DocSearch from './DocSearch.vue';

const tsVersion = packages.find(pkg => pkg.id === 'typescript')!.version;
const javaVersion = packages.find(pkg => pkg.id === 'java')!.version;

type Link = { text: string; link: string; glyph?: string };
type Group = { text: string; children: Link[] };

const { themeLocale, page, frontmatter } = useData();
const { isDarkMode, status } = useDarkMode();
const nav = computed(() => themeLocale.value.navbar as Link[]);
const groups = computed(() => themeLocale.value.sidebar as Group[]);
const path = computed(() => decodeURI(page.value.path));
const section = computed(() => {
  if (path.value.includes('/api/')) return '/api/';
  if (path.value.startsWith('/manual/')) return '/manual/';
  if (/^\/(integrations|extensions)\//.test(path.value)) return '/integrations/';
  return '/';
});
const activeGroup = computed(() =>
  groups.value.findIndex(group => group.children.some(item => item.link === path.value)),
);
const menuOpen = ref(false);
const toggle = ref<HTMLButtonElement>();
const rail = ref<HTMLElement>();

function revealActive() {
  const active = rail.value?.querySelector<HTMLElement>('[aria-current="page"]');
  if (!active || !rail.value) return;
  const bounds = active.getBoundingClientRect();
  if (bounds.top < rail.value.getBoundingClientRect().top || bounds.bottom > window.innerHeight) {
    rail.value.scrollTop += bounds.top - window.innerHeight / 3;
  }
}
function dismiss() {
  if (menuOpen.value) {
    menuOpen.value = false;
    toggle.value?.focus();
  }
}
function resize() {
  if (window.innerWidth > 960) menuOpen.value = false;
}
watch(path, async () => {
  menuOpen.value = false;
  await nextTick();
  revealActive();
});
watch(menuOpen, async open => {
  if (open) {
    await nextTick();
    revealActive();
    rail.value?.focus({ preventScroll: true });
  }
});
onMounted(() => {
  revealActive();
  window.addEventListener('resize', resize);
});
onUnmounted(() => window.removeEventListener('resize', resize));
</script>

<template>
  <div class="gm-docs" vp-container :class="{ 'is-open': menuOpen, 'has-toc': !frontmatter.home }"
    @keydown.esc="dismiss">
    <a class="gm-skip" href="#main-content">跳至正文</a>
    <header class="gm-header">
      <button ref="toggle" class="gm-action gm-menu vp-toggle-sidebar-button" type="button"
        aria-controls="gm-rail" :aria-expanded="menuOpen" :aria-label="menuOpen ? '关闭目录' : '打开目录'"
        @click="menuOpen = !menuOpen">
        <DocIcon :name="menuOpen ? 'close' : 'menu'" />
      </button>
      <RouteLink class="gm-brand" to="/" @click="menuOpen = false">
        <img alt="" src="/logo.svg" width="32" height="36" />
        GMKit
        <span v-if="tsVersion === javaVersion">v{{ tsVersion }}</span>
        <span v-else>TS v{{ tsVersion }}<br />Java v{{ javaVersion }}</span>
      </RouteLink>
      <nav class="gm-links" aria-label="主导航">
        <template v-for="item in nav" :key="item.link">
          <a v-if="item.link.startsWith('https:')" :href="item.link" target="_blank" rel="noopener noreferrer">
            {{ item.text }} <DocIcon name="external" />
          </a>
          <RouteLink v-else :class="{ selected: item.link === section }" :to="item.link">
            {{ item.text }}
          </RouteLink>
        </template>
      </nav>
      <div class="gm-tools">
        <DocSearch />
        <a class="gm-action gm-github" href="https://github.com/gmkits/gmkit" target="_blank"
          aria-label="GitHub 仓库" title="GitHub 仓库" rel="noopener noreferrer">
          <svg viewBox="0 0 24 24" width="21" height="21" fill="currentColor" aria-hidden="true">
            <path d="M12 .7a11.6 11.6 0 0 0-3.67 22.61c.58.1.8-.25.8-.56v-2.16c-3.25.7-3.94-1.38-3.94-1.38-.53-1.35-1.29-1.71-1.29-1.71-1.06-.73.08-.71.08-.71 1.17.08 1.79 1.2 1.79 1.2 1.04 1.78 2.73 1.27 3.4.97.1-.75.4-1.26.74-1.55-2.6-.3-5.33-1.3-5.33-5.76 0-1.27.46-2.31 1.2-3.12-.12-.3-.52-1.48.12-3.08 0 0 .98-.31 3.21 1.19a11.13 11.13 0 0 1 5.84 0c2.23-1.5 3.2-1.19 3.2-1.19.65 1.6.25 2.78.13 3.08a4.5 4.5 0 0 1 1.2 3.12c0 4.48-2.74 5.46-5.35 5.75.42.36.8 1.07.8 2.15v3.2c0 .32.2.67.8.56A11.6 11.6 0 0 0 12 .7z"/>
          </svg>
        </a>
        <button class="gm-action gm-mode" type="button" aria-label="切换深浅主题" title="切换深浅主题"
          @click="status = isDarkMode ? 'light' : 'dark'">
          <DocIcon class="gm-sun" name="sun" /><DocIcon class="gm-moon" name="moon" />
        </button>
      </div>
    </header>
    <div v-if="menuOpen" class="vp-sidebar-mask gm-mask" @click="dismiss"></div>
    <aside id="gm-rail" ref="rail" class="gm-rail" tabindex="-1" aria-label="文档目录">
      <nav class="gm-mobile-nav" aria-label="主导航">
        <template v-for="item in nav" :key="item.link">
          <a v-if="item.link.startsWith('https:')" :href="item.link" target="_blank" rel="noopener noreferrer">
            {{ item.text }} <DocIcon name="external" />
          </a>
          <RouteLink v-else :to="item.link" @click="menuOpen = false">{{ item.text }}</RouteLink>
        </template>
      </nav>
      <details v-for="(group, i) in groups" :key="group.text" :open="i === activeGroup || (activeGroup < 3 && i < 3)">
        <summary>{{ group.text }}<DocIcon name="down" /></summary>
        <RouteLink v-for="item in group.children" :key="item.link" :to="item.link"
          :aria-current="path === item.link ? 'page' : undefined"
          :class="{ current: path === item.link }" @click="menuOpen = false">
          <DocIcon v-if="item.glyph" :name="item.glyph" />
          {{ item.text }}
        </RouteLink>
      </details>
    </aside>
    <div class="gm-body" :inert="menuOpen">
      <main v-if="frontmatter.home" id="main-content" class="gm-home">
        <Content id="markdown-content" />
      </main>
      <main v-else-if="frontmatter.layout === 'NotFound'" id="main-content" class="gm-missing">
        <h1>404 · 找不到这篇文档</h1>
        <p>可以用顶部搜索查找算法、方法或章节。</p>
        <RouteLink to="/">返回文档首页</RouteLink>
      </main>
      <PageContent v-else :key="page.path" />
      <footer id="关联站点与配套生态" class="gm-footer" v-html="themeLocale.footer" />
    </div>
  </div>
</template>
