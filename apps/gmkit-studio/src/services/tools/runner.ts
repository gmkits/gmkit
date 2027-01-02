import type { ToolCategoryId } from '@/data/studio-tools';

import { fail, type ToolRunRequest, type ToolRunResult, type ToolRunner } from './types';

const customRunners: Record<string, ToolRunner> = {};
const loadedCategoryRunners = new Map<string, Promise<Record<string, ToolRunner>>>();

function loadCategoryRunners(category: Exclude<ToolCategoryId, 'home'>): Promise<Record<string, ToolRunner>> {
  const groupKey = category === 'hash' ? 'crypto' : category;
  let pending = loadedCategoryRunners.get(groupKey);
  if (!pending) {
    switch (groupKey) {
      case 'crypto':
        pending = import('./crypto-runners').then((m) => m.cryptoRunners);
        break;
      case 'data':
        pending = import('./data-runners').then((m) => m.dataRunners);
        break;
      case 'encoding':
        pending = import('./encoding-runners').then((m) => m.encodingRunners);
        break;
      case 'keycert':
        pending = import('./keycert-runners').then((m) => m.keycertRunners);
        break;
      case 'network':
        pending = import('./network-runners').then((m) => m.networkRunners);
        break;
      case 'text':
        pending = import('./text-runners').then((m) => m.textRunners);
        break;
      case 'time':
        pending = import('./time-runners').then((m) => m.timeRunners);
        break;
    }
    const guarded = pending.catch((error) => {
      loadedCategoryRunners.delete(groupKey);
      throw error;
    });
    loadedCategoryRunners.set(groupKey, guarded);
    return guarded;
  }
  return pending;
}

export function registerToolRunner(toolId: string, runner: ToolRunner): void {
  customRunners[toolId] = runner;
}

export async function runStudioTool(request: ToolRunRequest): Promise<ToolRunResult> {
  // 按工具分类惰性加载对应 runner 模块，避免进入任意工具页时一次性静态拉取全部密码/证书/Mock 依赖。
  let runner = customRunners[request.tool.id];
  if (!runner) {
    try {
      const group = await loadCategoryRunners(request.tool.category);
      runner = group[request.tool.id];
    } catch (error) {
      return fail(error instanceof Error ? error.message : String(error));
    }
  }
  if (!runner) {
    return fail(`${request.tool.name} runner 尚未接入真实实现。`);
  }

  try {
    return await runner(request);
  } catch (error) {
    return fail(error instanceof Error ? error.message : String(error));
  }
}

export type { ToolRunRequest, ToolRunResult, ToolRunner, ToolValues } from './types';
