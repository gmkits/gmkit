// @vitest-environment jsdom
import { generateKeyPairSync } from 'node:crypto';
import { createApp, h, nextTick } from 'vue';
import { describe, expect, it, onTestFinished, vi } from 'vitest';

import ToolWorkspace from '@/components/workbench/ToolWorkspace.vue';
import { getTool } from '@/data/studio-tools';
import * as runner from '@/services/tools/runner';
import { okFields, outputField, type ToolRunResult } from '@/services/tools/types';

function mountWorkspace(id: string) {
  const tool = getTool(id);
  if (!tool) throw new Error(`missing tool ${id}`);
  const clipboard = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
  const writeText = vi.fn<(text: string) => Promise<void>>().mockResolvedValue(undefined);
  Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });

  const host = document.createElement('div');
  document.body.appendChild(host);
  const app = createApp({ render: () => h(ToolWorkspace, { tool }) });
  app.component('RouterLink', { template: '<a><slot /></a>' });
  app.mount(host);
  onTestFinished(() => {
    app.unmount();
    host.remove();
    if (clipboard) Object.defineProperty(navigator, 'clipboard', clipboard);
    else Reflect.deleteProperty(navigator, 'clipboard');
  });

  const click = async (label: string, selector = '.actions button') => {
    const button = Array.from(host.querySelectorAll<HTMLButtonElement>(selector)).find((item) => item.textContent?.trim() === label);
    if (!button) throw new Error(`Missing button ${selector} / ${label}`);
    button.click();
    await nextTick();
  };
  const edit = async (value: string, selector = 'textarea') => {
    const element = host.querySelector<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement>(selector);
    if (!element) throw new Error(`Missing field ${selector}`);
    element.value = value;
    element.dispatchEvent(new Event(element.tagName === 'SELECT' ? 'change' : 'input'));
    await nextTick();
  };
  const run = async (status = 'success') => {
    await click('执行');
    await vi.waitFor(() => expect(host.querySelector(`.result-box.${status}`)).toBeTruthy());
  };
  return { host, tool, writeText, click, edit, run, input: host.querySelector('textarea')! };
}

describe('ToolWorkspace security & state behavior', () => {
  it('ST-02: clears stale output on fillSample and masks unrevealed secrets during bulk copy & swap', async () => {
    const { host, tool, writeText, click, edit, run, input } = mountWorkspace('keygen');
    await edit('SM4', 'select');
    await run();
    expect(host.querySelectorAll('.output-card').length).toBeGreaterThan(0);

    await click('复制');
    expect(writeText).not.toHaveBeenCalled();
    await click('复制全部', '.field-output-head button');
    expect(writeText).toHaveBeenCalledTimes(1);
    const copiedMasked = writeText.mock.calls[0][0];
    expect(copiedMasked).toContain('•');
    expect(copiedMasked).not.toMatch(/Key Hex\n[0-9a-f]/i);
    expect(copiedMasked).not.toMatch(/Key Base64\n[A-Za-z0-9+/]/);

    await click('交换');
    expect(input.value).toBe('');
    await click('示例');
    expect(input.value).toBe(tool.sample);
    expect(host.querySelectorAll('.output-card')).toHaveLength(0);
  });

  it('ST-02: ordinary copy copies only the primary ciphertext even after revealing sibling keys', async () => {
    const { host, writeText, click, run } = mountWorkspace('sm4');
    await click('示例');
    await run();
    await click('显示', '.output-card button');
    await click('复制');
    expect(writeText).toHaveBeenCalledTimes(1);
    const copiedPrimary = writeText.mock.calls[0][0];
    expect(copiedPrimary).not.toContain('Key Hex');
    expect(copiedPrimary.length).toBeGreaterThan(0);
    expect(copiedPrimary).toBe(host.querySelector('.output-card.primary pre')?.textContent);
  });

  it('rejects PKCS#8 DER under default CERTIFICATE and protects private PEM across copy, copyAll, swap, single-card copy, and clear', async () => {
    const { host, writeText, click, edit, run, input } = mountWorkspace('pemder');
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const privDerBase64 = pair.privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');
    await click('DER 转 PEM', '.tabs button');
    await edit(privDerBase64);
    await run('error');
    expect(host.querySelector('.result-box.error')?.textContent).toContain('私钥');
    expect(host.querySelectorAll('.output-card')).toHaveLength(0);

    await edit('PRIVATE KEY', 'select');
    await run();
    expect(host.querySelector('.output-card pre')?.textContent).toContain('•');
    expect(host.querySelector('.output-card pre')?.textContent).not.toContain(privDerBase64.slice(0, 16));
    await click('复制');
    expect(writeText).not.toHaveBeenCalled();
    await click('复制全部', '.field-output-head button');
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText.mock.calls[0][0]).not.toContain(privDerBase64.slice(0, 16));
    await click('交换');
    expect(input.value).toBe(privDerBase64);
    await click('复制', '.output-card-actions button');
    expect(writeText).toHaveBeenCalledTimes(2);
    expect(writeText.mock.calls[1][0]).toContain('-----BEGIN PRIVATE KEY-----');
    await click('清空');
    expect(input.value).toBe('');
    expect(host.querySelectorAll('.output-card')).toHaveLength(0);
  });

  it.each(['JWK 转 PEM', 'PEM 转 JWK'])('moves only the public result of %s without exposing the private input', async (tab) => {
    const { host, writeText, click, edit, run, input } = mountWorkspace('jwk');
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const original = tab === 'JWK 转 PEM'
      ? JSON.stringify(privateKey.export({ format: 'jwk' }))
      : privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();

    await click(tab, '.tabs button');
    await edit(original);
    // The input also needs protection before the runner has tagged any outputs.
    await click('交换');
    await click('复制');
    expect(input.value).toBe(original);
    expect(writeText).not.toHaveBeenCalled();
    await run();
    expect(host.querySelector('.output-card:not(.primary) pre')?.textContent).toContain('•');
    const publicResult = host.querySelector('.output-card.primary pre')?.textContent;
    expect(publicResult).toBeTruthy();
    await click('交换');
    expect(input.value).toBe(publicResult?.replaceAll('\r\n', '\n'));
    expect(host.querySelectorAll('textarea')[1].value).toBe('');
    expect(host.querySelectorAll('.output-card')).toHaveLength(0);
    await click('复制');
    expect(writeText).not.toHaveBeenCalled();
    await click('清空');
    expect(input.value).toBe('');
  });

  it('keeps ordinary two-way swap available for non-sensitive results', async () => {
    const { host, click, edit, run, input } = mountWorkspace('sm3');
    await edit('abc');
    await run();
    await click('交换');
    expect(input.value.toLowerCase()).toContain('66c7f0f4');
    expect(host.querySelectorAll('textarea')[1].value).toBe('abc');
  });

  it.each(['input', 'salt', 'swap'])('discards a late derivation after changing %s', async (action) => {
    const { host, click, edit } = mountWorkspace('pbkdf2');
    let finish!: (result: ToolRunResult) => void;
    const pending = new Promise<ToolRunResult>((resolve) => { finish = resolve; });
    const spy = vi.spyOn(runner, 'runStudioTool').mockReturnValueOnce(pending);
    onTestFinished(() => { spy.mockRestore(); });
    await edit('first password');
    await click('执行');
    expect(host.querySelector('.result-box')?.textContent).toContain('执行中');
    if (action === 'input') await edit('second password');
    if (action === 'salt') await edit('new salt', '.option-panel input[type=text]');
    if (action === 'swap') await click('交换');

    finish(okFields([outputField('key', '派生密钥', 'stale', 'hex', { secret: true })], '旧任务完成', { salt: 'stale salt' }));
    await pending;
    await nextTick();
    expect(host.querySelectorAll('.output-card')).toHaveLength(0);
    expect(host.querySelector('.result-box')?.textContent).toBe('等待执行');
    if (action === 'salt') {
      expect(host.querySelector<HTMLInputElement>('.option-panel input[type=text]')?.value).toBe('new salt');
    }
  });
});
