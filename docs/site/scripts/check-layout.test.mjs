import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runLayoutChecks, startStaticDistServer } from './check-layout.mjs';

test('缺失或无 HTML 产物的静态服务启动必须直接失败', async () => {
  const emptyDir = await mkdtemp(path.join(os.tmpdir(), 'gmkit-layout-empty-'));
  try {
    await assert.rejects(
      () => startStaticDistServer(path.join(emptyDir, 'missing')),
      /静态构建目录不存在/,
    );
    await assert.rejects(
      () => startStaticDistServer(emptyDir),
      /缺少 HTML 产物/,
    );
  } finally {
    await rm(emptyDir, { recursive: true, force: true });
  }
});

test('注入超宽元素负例必须触发横向溢出失败并产出 PNG 截图与 JSON 诊断', async () => {
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'gmkit-layout-wide-neg-'));
  const fixtureDist = path.join(tempRoot, 'dist');
  const artifactDir = path.join(tempRoot, 'artifacts');
  try {
    await rm(fixtureDist, { recursive: true, force: true });
    await writeFile(
      path.join(tempRoot, 'index.html'),
      '<!doctype html><html><head><title>Fixture</title></head><body><main><p>' +
        '这是一段用于验证文档浏览器布局门禁的受控测试页面正文内容，确保非空校验通过。' +
        '</p></main></body></html>',
      'utf8',
    );

    await assert.rejects(
      () => runLayoutChecks({
        distDir: tempRoot,
        artifactDir,
        pages: [{ id: 'wide-negative', category: 'guide', path: '/index.html', kind: 'javadoc' }],
        widths: [390],
        injectBeforeCheck: async (page) => {
          await page.evaluate(() => {
            const wide = document.createElement('div');
            wide.id = 'injected-3000px-element';
            wide.style.width = '3000px';
            wide.style.height = '32px';
            wide.textContent = 'wide-overflow-probe';
            document.querySelector('main').appendChild(wide);
          });
        },
      }),
      (error) => {
        assert.match(error.message, /横向溢出|超出视口右边界/);
        assert.equal(Array.isArray(error.failures), true);
        assert.equal(error.failures.length, 1);
        return true;
      },
    );

    const pngPath = path.join(artifactDir, 'wide-negative-390px.png');
    const jsonPath = path.join(artifactDir, 'wide-negative-390px.json');
    const pngBytes = await readFile(pngPath);
    assert.ok(pngBytes.length > 100, 'expected non-empty PNG screenshot');
    assert.deepEqual([...pngBytes.subarray(0, 4)], [0x89, 0x50, 0x4e, 0x47], 'expected valid PNG header');
    const diagnostic = JSON.parse(await readFile(jsonPath, 'utf8'));
    assert.equal(diagnostic.width, 390);
    assert.ok(diagnostic.issues.some((msg) => /横向溢出|超出视口右边界/.test(msg)));
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});

test('页面级 overflow-x: hidden/clip 掩盖溢出、空页面与控制台错误均必须失败并关闭服务', async () => {
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'gmkit-layout-mask-neg-'));
  const artifactDir = path.join(tempRoot, 'artifacts');
  try {
    await writeFile(
      path.join(tempRoot, 'masked.html'),
      '<!doctype html><html style="overflow-x: clip"><head><title>Masked</title></head><body><main><p>' +
        '这是一段用于测试禁止使用页面级 overflow-x: clip 或 hidden 掩盖布局问题的正文。' +
        '</p><div style="width:2400px;height:20px">clipped</div></main></body></html>',
      'utf8',
    );
    await writeFile(
      path.join(tempRoot, 'empty.html'),
      '<!doctype html><html><head><title></title></head><body></body></html>',
      'utf8',
    );
    await writeFile(
      path.join(tempRoot, 'console-error.html'),
      '<!doctype html><html><head><title>ConsoleError</title></head><body><main><p>' +
        '这是一段用于验证页面控制台错误与未捕获异常必须阻断布局检查的正文文本内容。' +
        '</p></main><script>console.error("simulated-layout-console-error");</script></body></html>',
      'utf8',
    );

    await assert.rejects(
      () => runLayoutChecks({
        distDir: tempRoot,
        artifactDir,
        pages: [
          { id: 'masked', category: 'guide', path: '/masked.html', kind: 'javadoc' },
          { id: 'empty', category: 'guide', path: '/empty.html', kind: 'javadoc' },
          { id: 'console-err', category: 'guide', path: '/console-error.html', kind: 'javadoc' },
        ],
        widths: [768],
      }),
      (error) => {
        assert.equal(error.failures.length, 3);
        assert.match(error.failures[0].issues.join(' '), /禁止在页面级容器使用隐藏溢出/);
        assert.match(error.failures[1].issues.join(' '), /页面内容为空/);
        assert.match(error.failures[2].issues.join(' '), /控制台错误/);
        return true;
      },
    );

    assert.ok((await stat(path.join(artifactDir, 'masked-768px.png'))).isFile());
    assert.ok((await stat(path.join(artifactDir, 'empty-768px.png'))).isFile());
    assert.ok((await stat(path.join(artifactDir, 'console-err-768px.png'))).isFile());
  } finally {
    await rm(tempRoot, { recursive: true, force: true });
  }
});
