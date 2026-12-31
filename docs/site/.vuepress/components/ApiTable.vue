<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref } from 'vue';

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

function scrollHorizontal(delta: number) {
  const element = viewport.value;
  if (!element) return;
  element.scrollLeft += delta;
  measure();
}

function scrollHorizontalEdge(toEnd: boolean) {
  const element = viewport.value;
  if (!element) return;
  element.scrollLeft = toEnd ? element.scrollWidth : 0;
  measure();
}

onMounted(async () => {
  await nextTick();
  measure();
  if (typeof ResizeObserver !== 'undefined' && viewport.value) {
    observer = new ResizeObserver(measure);
    observer.observe(viewport.value);
  }
});

onBeforeUnmount(() => observer?.disconnect());
</script>

<template>
  <figure class="api-table" :style="{ '--api-table-min-width': props.minWidth }">
    <div
      ref="viewport"
      class="api-table__viewport"
      role="region"
      :aria-label="props.label"
      tabindex="0"
      @scroll="measure"
      @keydown.left.prevent="scrollHorizontal(-96)"
      @keydown.right.prevent="scrollHorizontal(96)"
      @keydown.home.prevent="scrollHorizontalEdge(false)"
      @keydown.end.prevent="scrollHorizontalEdge(true)"
    >
      <slot />
    </div>
    <figcaption v-if="overflowed" class="api-table__hint">
      ← 支持横向滑动或方向键浏览完整列 →
    </figcaption>
  </figure>
</template>
