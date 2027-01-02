import { createRequire } from 'node:module';
import { registerNodeRequire } from '../core/utils';

export function initNodeEsmRuntime(): void {
  try {
    if (typeof import.meta?.url === 'string') {
      registerNodeRequire(createRequire(import.meta.url));
    }
  } catch {
    registerNodeRequire(null);
  }
}
