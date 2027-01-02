<template>
  <section class="workspace-shell">
    <div class="workspace-title">
      <div class="title-left">
        <span class="tool-badge" :class="`tone-${tool.tone}`">{{ tool.short }}</span>
        <div>
          <h1>{{ tool.name }}</h1>
          <p>{{ tool.description }}</p>
        </div>
      </div>
      <RouterLink class="pill" :to="{ path: '/', query: { category: tool.category } }">返回</RouterLink>
    </div>

    <div class="workspace-body">
      <div class="tabs" role="tablist">
        <button
          v-for="tab in tool.tabs"
          :key="tab.key"
          class="tab"
          :class="{ active: tab.key === activeTab }"
          type="button"
          @click="activeTab = tab.key"
        >
          {{ tab.label }}
        </button>
      </div>

      <div class="work-layout">
        <div class="work-main">
          <div class="editor-grid">
            <label class="field" :class="{ wide: outputFields.length > 0 }">
              <span>{{ tool.inputLabel ?? '输入' }}</span>
              <textarea v-model="input" spellcheck="false" placeholder="输入内容" @input="invalidateResult" />
            </label>
            <label v-if="outputFields.length === 0" class="field">
              <span>{{ tool.outputLabel ?? '输出' }}</span>
              <textarea v-model="output" spellcheck="false" placeholder="输出结果" @input="editOutput" />
            </label>
            <div v-else class="field-output">
              <div class="field-output-head">
                <span>{{ tool.outputLabel ?? '输出字段' }}</span>
                <button class="text-button" type="button" @click="copyAllFields">复制全部</button>
              </div>
              <div class="output-field-grid">
                <article v-for="field in outputFields" :key="field.key" class="output-card" :class="{ primary: field.primary }">
                  <div class="output-card-head">
                    <div>
                      <strong>{{ field.label }}</strong>
                      <small>{{ field.kind }}</small>
                    </div>
                    <div class="output-card-actions">
                      <button
                        v-if="field.secret"
                        class="mini-btn"
                        type="button"
                        @click="toggleSecret(field.key)"
                      >
                        {{ visibleSecrets[field.key] ? '隐藏' : '显示' }}
                      </button>
                      <button v-if="field.copyable" class="mini-btn" type="button" @click="copyField(field)">复制</button>
                    </div>
                  </div>
                  <pre>{{ field.secret && !visibleSecrets[field.key] ? maskSecret(field.value) : field.value }}</pre>
                  <p v-if="field.note">{{ field.note }}</p>
                </article>
              </div>
            </div>
          </div>

          <div class="actions">
            <div class="actions-left">
              <button class="btn primary" type="button" @click="run">执行</button>
              <button class="btn" type="button" @click="fillSample">示例</button>
              <button class="btn danger" type="button" @click="clear">清空</button>
            </div>
            <div class="actions-right">
              <button class="btn" type="button" @click="copy">复制</button>
              <button class="btn" type="button" @click="swap">交换</button>
            </div>
          </div>

          <pre class="result-box" :class="resultStatus">{{ result }}</pre>
        </div>

        <aside class="option-panel">
          <h2>工具选项</h2>
          <div class="options-grid">
            <label v-for="option in visibleOptions" :key="option.key" class="field compact">
              <span>{{ option.label }}</span>
              <select
                v-if="option.kind === 'select'"
                :value="String(optionValues[option.key] ?? option.defaultValue)"
                @change="setOption(option.key, ($event.target as HTMLSelectElement).value)"
              >
                <option v-for="value in option.options" :key="value" :value="value">{{ value }}</option>
              </select>
              <input
                v-else-if="option.kind === 'boolean'"
                type="checkbox"
                :checked="Boolean(optionValues[option.key] ?? option.defaultValue)"
                @change="setOption(option.key, ($event.target as HTMLInputElement).checked)"
              />
              <input
                v-else
                :type="option.kind === 'number' ? 'number' : option.inputMode === 'password' ? 'password' : 'text'"
                :value="String(optionValues[option.key] ?? option.defaultValue)"
                :placeholder="option.placeholder"
                @input="setOption(option.key, ($event.target as HTMLInputElement).value)"
              />
              <small v-if="option.help" class="field-help">{{ option.help }}</small>
            </label>
            <p v-if="visibleOptions.length === 0" class="empty-options">当前页签无需额外选项。</p>
          </div>
        </aside>
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue';

import type { StudioTool, ToolOption } from '@/data/studio-tools';
import { runStudioTool } from '@/services/tools/runner';
import type { ToolOutputField, ToolValues } from '@/services/tools/types';

const props = defineProps<{
  tool: StudioTool;
}>();

const activeTab = ref(props.tool.tabs[0]?.key ?? '');
const input = ref('');
const output = ref('');
const result = ref('等待执行');
const resultStatus = ref<'success' | 'error' | 'info'>('info');
const optionValues = ref<ToolValues>({});
const outputFields = ref<ToolOutputField[]>([]);
const visibleSecrets = ref<Record<string, boolean>>({});
let activeRunToken = 0;

const visibleOptions = computed<ToolOption[]>(() => props.tool.options.filter((option) => !option.tabs || option.tabs.includes(activeTab.value)));
const primaryField = computed(() => outputFields.value.find((field) => field.primary) ?? outputFields.value[0]);

// 手工编辑立即使旧任务失效，执行结果自动回填的选项仍属于当前任务。
function invalidateResult(): void {
  activeRunToken += 1;
  output.value = '';
  outputFields.value = [];
  visibleSecrets.value = {};
  result.value = '等待执行';
  resultStatus.value = 'info';
}

function editOutput(): void {
  activeRunToken += 1;
  result.value = '已编辑输出';
  resultStatus.value = 'info';
}

watch(
  () => props.tool.id,
  () => {
    clear();
    activeTab.value = props.tool.tabs[0]?.key ?? '';
    optionValues.value = Object.fromEntries(props.tool.options.map((option) => [option.key, option.defaultValue]));
  },
  { immediate: true },
);

watch(activeTab, invalidateResult, { flush: 'sync' });

function setOption(key: string, value: string | boolean): void {
  invalidateResult();
  optionValues.value = { ...optionValues.value, [key]: value };
}

async function run(): Promise<void> {
  const runToken = ++activeRunToken;
  result.value = '执行中...';
  resultStatus.value = 'info';
  const next = await runStudioTool({
    tool: props.tool,
    tab: activeTab.value,
    input: input.value,
    output: output.value,
    options: optionValues.value,
  });
  if (runToken !== activeRunToken) {
    return;
  }
  output.value = next.output;
  outputFields.value = next.fields ?? [];
  visibleSecrets.value = {};
  result.value = next.detail;
  resultStatus.value = next.status;
  if (next.options) {
    optionValues.value = { ...optionValues.value, ...next.options };
  }
}

function fillSample(): void {
  invalidateResult();
  input.value = props.tool.sample;
  result.value = '已填入示例';
  resultStatus.value = 'success';
}

function clear(): void {
  invalidateResult();
  input.value = '';
}

async function writeClipboard(text: string, successMessage: string): Promise<void> {
  if (!navigator.clipboard?.writeText) {
    result.value = '当前浏览器上下文不支持剪贴板 API';
    resultStatus.value = 'error';
    return;
  }
  try {
    await navigator.clipboard.writeText(text);
    result.value = successMessage;
    resultStatus.value = 'success';
  } catch {
    result.value = '复制失败：浏览器拒绝了剪贴板权限';
    resultStatus.value = 'error';
  }
}

async function copy(): Promise<void> {
  const primary = primaryField.value;
  if (primary?.secret && !visibleSecrets.value[primary.key]) {
    result.value = '当前主输出为隐藏敏感字段，请点击该字段卡片上的“复制”或先点击“显示”';
    resultStatus.value = 'info';
    return;
  }
  const value = primary?.value ?? output.value;
  if (value) await writeClipboard(value, '已复制');
}

async function copyField(field: ToolOutputField): Promise<void> {
  await writeClipboard(field.value, `已复制：${field.label}`);
}

async function copyAllFields(): Promise<void> {
  await writeClipboard(serializeFields(), '已复制全部字段');
}

function swap(): void {
  const primary = primaryField.value;
  if (primary?.secret && !visibleSecrets.value[primary.key]) {
    result.value = '当前主输出为隐藏敏感字段，请先点击“显示”后再交换';
    resultStatus.value = 'info';
    return;
  }
  // 私钥、口令等可能只存在于输入中。即使主输出是公钥，也不能把原输入移到可直接复制的普通输出框。
  const protectInput = props.tool.sensitiveInput || outputFields.value.some((field) => field.secret);
  const previousInput = input.value;
  const nextInput = primary?.value ?? output.value;
  invalidateResult();
  if (protectInput && !nextInput) return;
  input.value = nextInput;
  if (protectInput) {
    result.value = '主输出已移入输入框，原输入已清除';
  } else {
    output.value = previousInput;
  }
}

function toggleSecret(key: string): void {
  visibleSecrets.value = { ...visibleSecrets.value, [key]: !visibleSecrets.value[key] };
}

function maskSecret(value: string): string {
  if (!value) return '';
  if (value.includes('\n')) {
    return value
      .split(/\r?\n/)
      .map((line) => (line.startsWith('-----') ? line : '•'.repeat(Math.min(Math.max(line.length, 8), 64))))
      .join('\n');
  }
  return '•'.repeat(Math.min(Math.max(value.length, 12), 48));
}

function serializeFields(): string {
  return outputFields.value
    .map((field) => {
      const rendered = field.secret && !visibleSecrets.value[field.key]
        ? maskSecret(field.value)
        : field.value;
      return `${field.label}\n${rendered}`;
    })
    .join('\n\n');
}
</script>
