/**
 * 正确性与未知警告阻断构建；Rolldown 自身的性能报告与第三方依赖产物内的无害纯度注释保留原始日志。
 * 1) PLUGIN_TIMINGS 比较插件耗时与 link 耗时，正常 Vue/CSS 编译也会触发；
 * 2) INVALID_ANNOTATION 仅对 node_modules 内已发布第三方包（如 @vueuse/core）放行，项目源码一律阻断。
 * 依据：https://rolldown.rs/reference/InputOptions.checks#bundlertimings
 */
export function handleBuildWarning(warning, defaultHandler) {
  if (warning.code === 'PLUGIN_TIMINGS' && !warning.plugin) {
    defaultHandler(warning);
    return;
  }
  if (
    warning.code === 'INVALID_ANNOTATION'
    && !warning.plugin
    && typeof warning.id === 'string'
    && /(?:^|[\\/])node_modules[\\/]/.test(warning.id)
  ) {
    defaultHandler(warning);
    return;
  }
  throw new Error(`[docs-build] ${warning.code ?? 'WARNING'}: ${warning.message}`);
}
