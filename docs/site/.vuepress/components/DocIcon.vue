<script lang="ts">
const shapes: Record<string, string> = {
  home: 'M3 10 12 3l9 7v10a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z',
  rocket: 'M8 13C10 7 15 3 21 3c0 6-4 11-10 13zM9.5 10H4l-2 4 6-1m6 .8V20l-4 2 1-6M6 16q-3 0-3 5 5 0 5-3M14 9a1.3 1.3 0 1 0 2.6 0A1.3 1.3 0 1 0 14 9',
  ts: 'M3 3h18v18H3zM6 10h5m-2.5 0v8M17.8 11c-1-2.3-5.4-1.4-4.3 1.2.8 1.7 5 1.5 4.5 4-.3 2.3-3.9 2.4-5 .5',
  java: 'M4 11h13v3a6 6 0 0 1-6 6h-1a6 6 0 0 1-6-6zm13 0h1.5a2.5 2.5 0 0 1 0 5h-1.7M8 8c-3-3 3-3 1-6m4 6c-2-2.5 2.5-2.5 1-5M3 22h15',
  checklist: 'M9 5H6a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-3M9 3h6v4H9zM8 14l3 3 5-6',
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  key: 'M20 4a6 6 0 0 0-10 6L2 18v4h4l1-3h3v-3l4-2a6 6 0 0 0 6-10zM16.5 7.5h.1',
  hash: 'M10 3 6 21M18 3l-4 18M4 9h17M3 15h17',
  lock: 'M6 10h12a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2zM7 10V7a5 5 0 0 1 10 0v3m-5 4v3',
  wave: 'M2 12h4l3-9 5 18 3-9h5',
  fingerprint: 'M5 7a8 8 0 0 1 15 4M4 11q0 4-1 5M7 19c2-4 0-9 3-11a4.5 4.5 0 0 1 6.5 4L16 16m-4-5c0 3-.3 7-2 10m5-2-.7 2M20 14l-.8 4',
  shield: 'M12 2 3.5 5v6C3.5 16 7 20 12 22c5-2 8.5-6 8.5-11V5zM8 12l3 3 5-6',
  binary: 'M5 4h2v6M5 10h4m5-4a2 2 0 1 1 4 0v2a2 2 0 1 1-4 0zM5 16a2 2 0 1 1 4 0v2a2 2 0 1 1-4 0zM14 14h2v6m-2 0h4',
  tree: 'M9 2h6v6H9zM2 16h6v6H2zM16 16h6v6h-6zM12 8v4m-7 4v-4h14v4',
  layers: 'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  book: 'M12 6v15C8 18 5 18 2 19V4c3-1 6-1 10 2 4-3 7-3 10-2v15c-3-1-6-1-10 2',
  swap: 'M3 7h18l-5-5M21 17H3l5 5',
  box: 'M3 7l9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5m-9 5v10M8 4l9 5',
  atom: 'M5 5C-3 13 12 26 19 19S12-2 5 5Zm14 0C12-2-3 12 5 19S26 12 19 5ZM11 12a1 1 0 1 0 2 0 1 1 0 1 0-2 0',
  code: 'm7 7-5 5 5 5m10-10 5 5-5 5M14 3l-4 18',
  right: 'M4 12h16m-6-6 6 6-6 6',
  external: 'M6 18 18 6M7 6h11v11',
  down: 'm6 9 6 6 6-6',
  menu: 'M3 6h18M3 12h18M3 18h18',
  close: 'M5 5l14 14M5 19 19 5',
  sun: 'M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1M7.5 12a4.5 4.5 0 1 0 9 0 4.5 4.5 0 1 0-9 0',
  moon: 'M21 13A9 9 0 1 1 11 3a8 8 0 0 0 10 10z',
  copy: 'M10 8h9a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2zM15 5V4a1 1 0 0 0-1-1H4a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h1',
  check: 'm4 12 5 5L20 6',
  terminal: 'M4 5l7 7-7 7M12 19h8',
};
</script>

<script setup lang="ts">
defineProps<{ name: string }>();
</script>

<template>
  <svg width="1em" height="1em" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path :d="shapes[name]" />
  </svg>
</template>
