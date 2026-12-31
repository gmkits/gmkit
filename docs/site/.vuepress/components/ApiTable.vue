<script setup lang="ts">
import { onBeforeUnmount, onMounted, ref } from 'vue';

const props = withDefaults(
  defineProps<{
    label: string;
    minWidth?: string;
  }>(),
  {
    minWidth: '44rem',
  },
);

const viewport = ref<HTMLElement>();
const overflowed = ref(false);
let observer: ResizeObserver | undefined;

function measure() {
  const element = viewport.value;
  overflowed.value = Boolean(element && element.scrollWidth > element.clientWidth + 1);
}

function onKeydown(event: KeyboardEvent) {
  const element = viewport.value;
  if (!element || !overflowed.value || event.altKey || event.metaKey || event.ctrlKey) return;
  switch (event.key) {
    case 'ArrowLeft': element.scrollLeft -= 96; break;
    case 'ArrowRight': element.scrollLeft += 96; break;
    case 'Home': element.scrollLeft = 0; break;
    case 'End': element.scrollLeft = element.scrollWidth; break;
    default: return;
  }
  event.preventDefault();
}

onMounted(() => {
  measure();
  if (typeof ResizeObserver !== 'undefined' && viewport.value) {
    observer = new ResizeObserver(measure);
    observer.observe(viewport.value);
    const table = viewport.value.querySelector('table');
    if (table) observer.observe(table);
  }
});

onBeforeUnmount(() => observer?.disconnect());
</script>

<template>
  <figure class="api-table" :style="{ '--api-table-min-width': props.minWidth }">
    <figcaption v-if="overflowed" class="api-table__hint">
      左右滑动或用方向键查看完整表格 →
    </figcaption>
    <div
      ref="viewport"
      class="api-table__viewport"
      role="region"
      :aria-label="props.label"
      :tabindex="overflowed ? 0 : undefined"
      @keydown.self="onKeydown"
    >
      <slot />
    </div>
  </figure>
</template>
