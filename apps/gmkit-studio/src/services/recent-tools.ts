const RECENT_KEY = 'gmkit_recent_tools_v5';
const MAX_RECENT = 8;

export function readRecentToolIds(): string[] {
  try {
    const raw = localStorage.getItem(RECENT_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.filter((value): value is string => typeof value === 'string') : [];
  } catch {
    return [];
  }
}

export function saveRecentToolId(id: string): void {
  try {
    const next = [id, ...readRecentToolIds().filter((item) => item !== id)].slice(0, MAX_RECENT);
    localStorage.setItem(RECENT_KEY, JSON.stringify(next));
  } catch {
    // 无痕模式或存储配额耗尽时静默降级，不阻断工具正常打开。
  }
}

export function clearRecentToolIds(): void {
  try {
    localStorage.removeItem(RECENT_KEY);
  } catch {
    // 无痕模式或禁用存储时静默降级。
  }
}
