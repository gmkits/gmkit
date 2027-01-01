import { createServer } from 'node:http';
import { mkdir, readFile, readdir, stat, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

export const DEFAULT_WIDTHS = [1440, 1280, 768, 390];

export const DEFAULT_PAGES = [
  { id: 'home', category: 'home', path: '/', kind: 'vuepress', mobileNav: true },
  { id: 'guide', category: 'guide', path: '/guide/getting-started.html', kind: 'vuepress', mobileNav: true },
  { id: 'ts-start', category: 'guide', path: '/guide/typescript.html', kind: 'vuepress', sample: 'getEnvReport()' },
  { id: 'java-start', category: 'guide', path: '/guide/java.html', kind: 'vuepress', sample: 'class ManualJavaStartTest' },
  { id: 'api', category: 'api', path: '/api/', kind: 'vuepress' },
  { id: 'ts-manual', category: 'ts-manual', path: '/manual/typescript/api/sm4.html', kind: 'vuepress', mobileNav: true },
  { id: 'java-manual', category: 'java-manual', path: '/manual/java/api/sm2.html', kind: 'vuepress', mobileNav: true },
  { id: 'java-message', category: 'java-manual', path: '/manual/java/api/message.html', kind: 'vuepress', mobileNav: true },
  { id: 'typedoc-index', category: 'typedoc', path: '/api/typescript/latest/index.html', kind: 'typedoc' },
  { id: 'typedoc-signature', category: 'typedoc', path: '/api/typescript/latest/functions/sm4.encrypt.html', kind: 'typedoc' },
  { id: 'javadoc-index', category: 'javadoc', path: '/api/java/latest/index.html', kind: 'javadoc' },
  { id: 'javadoc-class', category: 'javadoc', path: '/api/java/latest/cn/gmkit/sm2/SM2.html', kind: 'javadoc' },
];

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
};

async function hasHtmlFiles(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory() && await hasHtmlFiles(full)) return true;
    if (entry.isFile() && entry.name.endsWith('.html')) return true;
  }
  return false;
}

export async function startStaticDistServer(rootDir) {
  const resolvedRoot = path.resolve(rootDir);
  let info;
  try {
    info = await stat(resolvedRoot);
  } catch {
    throw new Error(`静态构建目录不存在: ${resolvedRoot}`);
  }
  if (!info.isDirectory() || !(await hasHtmlFiles(resolvedRoot))) {
    throw new Error(`静态构建目录缺少 HTML 产物: ${resolvedRoot}`);
  }

  const server = createServer(async (request, response) => {
    try {
      const pathname = decodeURIComponent(new URL(request.url ?? '/', 'http://127.0.0.1').pathname);
      const target = path.resolve(resolvedRoot, `.${pathname}`);
      if (target !== resolvedRoot && !target.startsWith(resolvedRoot + path.sep)) {
        response.writeHead(403).end();
        return;
      }
      const candidates = pathname.endsWith('/')
        ? [path.join(target, 'index.html')]
        : [target, `${target}.html`, path.join(target, 'index.html')];
      for (const candidate of candidates) {
        try {
          const candidateStat = await stat(candidate);
          if (!candidateStat.isFile()) continue;
          const body = await readFile(candidate);
          response.writeHead(200, {
            'Content-Type': MIME_TYPES[path.extname(candidate).toLowerCase()] ?? 'application/octet-stream',
            'Cache-Control': 'no-store',
          });
          response.end(request.method === 'HEAD' ? undefined : body);
          return;
        } catch (error) {
          if (!['ENOENT', 'ENOTDIR', 'EISDIR'].includes(error.code)) throw error;
        }
      }
      response.writeHead(404).end();
    } catch {
      response.writeHead(500).end();
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const address = server.address();
  if (!address || typeof address !== 'object') {
    await new Promise((resolve) => server.close(resolve));
    throw new Error('本地静态服务未返回有效监听端口');
  }
  return {
    origin: `http://127.0.0.1:${address.port}`,
    async close() {
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

async function verifyMobileNavigation(page) {
  const issues = [];
  const navbarToggle = page.locator('.vp-toggle-navbar-button');
  const sidebarToggle = page.locator('.vp-toggle-sidebar-button');
  const navbarVisible = (await navbarToggle.count()) > 0 && await navbarToggle.first().isVisible();
  const sidebarVisible = (await sidebarToggle.count()) > 0 && await sidebarToggle.first().isVisible();

  if (!navbarVisible && !sidebarVisible) {
    issues.push('390px 视口未检测到可见的移动端导航切换按钮');
    return issues;
  }

  if (navbarVisible) {
    const btn = navbarToggle.first();
    const before = await btn.getAttribute('aria-expanded');
    if (before === 'true') {
      issues.push('移动端顶部导航初始不应处于展开状态');
    }
    await btn.click();
    await page.waitForFunction(
      () => document.querySelector('.vp-toggle-navbar-button')?.getAttribute('aria-expanded') === 'true'
        || Boolean(document.querySelector('.vp-nav-screen')),
      null,
      { timeout: 5000 },
    );
    const expandedOverflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    if (expandedOverflow.scrollWidth > expandedOverflow.clientWidth + 1) {
      issues.push(`移动端顶部导航展开后触发页面横向溢出 (${expandedOverflow.scrollWidth} > ${expandedOverflow.clientWidth})`);
    }
    await btn.click();
    await page.waitForFunction(
      () => document.querySelector('.vp-toggle-navbar-button')?.getAttribute('aria-expanded') !== 'true'
        && !document.querySelector('.vp-nav-screen'),
      null,
      { timeout: 5000 },
    );
  }

  if (sidebarVisible) {
    const btn = sidebarToggle.first();
    await btn.click();
    await page.waitForFunction(
      () => document.querySelector('.theme-container')?.classList.contains('open-sidebar')
        || document.querySelector('.theme-container')?.classList.contains('sidebar-open')
        || document.querySelector('.vp-toggle-sidebar-button')?.getAttribute('aria-expanded') === 'true',
      null,
      { timeout: 5000 },
    );
    const expandedOverflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    if (expandedOverflow.scrollWidth > expandedOverflow.clientWidth + 1) {
      issues.push(`移动端侧边栏展开后触发页面横向溢出 (${expandedOverflow.scrollWidth} > ${expandedOverflow.clientWidth})`);
    }
    const mask = page.locator('.vp-sidebar-mask');
    if ((await mask.count()) > 0 && await mask.first().isVisible()) {
      await mask.first().click({ position: { x: 360, y: 200 } });
    } else {
      await btn.click();
    }
    await page.waitForFunction(
      () => !document.querySelector('.theme-container')?.classList.contains('open-sidebar')
        && !document.querySelector('.theme-container')?.classList.contains('sidebar-open')
        && document.querySelector('.vp-toggle-sidebar-button')?.getAttribute('aria-expanded') !== 'true',
      null,
      { timeout: 5000 },
    );
  }

  return issues;
}

async function verifyHomeActions(page) {
  const issues = [];
  const preloaded = await page.evaluate(() => performance.getEntriesByType('resource')
    .some(({ name }) => name.includes('/gmkit-search-')));
  if (preloaded) issues.push('打开搜索前不应下载搜索索引');

  const { packages } = JSON.parse(await readFile(new URL('../catalog/packages.json', import.meta.url), 'utf8'));
  const tsVersion = packages.find(pkg => pkg.id === 'typescript').version;
  const javaVersion = packages.find(pkg => pkg.id === 'java').version;
  const badge = await page.locator('.gm-brand span').textContent();
  if (tsVersion === javaVersion ? badge !== `v${tsVersion}`
    : !badge.includes(`TS v${tsVersion}`) || !badge.includes(`Java v${javaVersion}`)) {
    issues.push('页首版本与包目录不一致');
  }
  const installers = {
    npm: `npm install gmkitx@${tsVersion}`,
    pnpm: `pnpm add gmkitx@${tsVersion}`,
    yarn: `yarn add gmkitx@${tsVersion}`,
    Maven: `<dependency>
  <groupId>cn.gmkit</groupId>
  <artifactId>gmkit</artifactId>
  <version>${javaVersion}</version>
</dependency>`,
    Gradle: `implementation("cn.gmkit:gmkit:${javaVersion}")`,
  };
  // 只在当前测试页记录复制内容，不写入运行者的剪贴板。
  await page.evaluate(() => {
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async (text) => { window.copiedInstall = text; } },
    });
  });
  for (const [name, expected] of Object.entries(installers)) {
    const button = page.getByRole('button', { name, exact: true });
    await button.click();
    if (await button.getAttribute('aria-pressed') !== 'true'
      || await page.locator('.gm-command code').textContent() !== expected) {
      issues.push(`${name} 安装示例或选中状态错误`);
    }
    await page.evaluate(() => { window.copiedInstall = null; });
    await page.getByRole('button', { name: '复制安装代码' }).click();
    if (await page.evaluate(() => window.copiedInstall) !== expected) {
      issues.push(`${name} 复制内容与包目录不符`);
    }
  }

  await page.getByRole('button', { name: '后量子', exact: true }).click();
  const features = await page.locator('.gm-features').innerText();
  if (!features.includes('ML-KEM') || features.includes('SM9')) issues.push('后量子筛选结果异常');

  await page.keyboard.press('Control+k');
  const search = page.getByRole('combobox', { name: '搜索文档' });
  await search.fill('sm4Encrypt');
  await page.getByRole('option').first().waitFor({ timeout: 5000 });
  await search.press('Enter');
  await page.waitForURL(/manual\/typescript\/api\/sm4\.html#.+/, { timeout: 5000 });
  return issues;
}

export async function runLayoutChecks({
  distDir = fileURLToPath(new URL('../.vuepress/dist', import.meta.url)),
  artifactDir = process.env.DOCS_LAYOUT_ARTIFACT_DIR || path.join(os.tmpdir(), 'gmkit-docs-layout-artifacts'),
  pages = DEFAULT_PAGES,
  widths = DEFAULT_WIDTHS,
  injectBeforeCheck = null,
} = {}) {
  const staticServer = await startStaticDistServer(distDir);
  let browser;
  const failures = [];
  let checkedCount = 0;

  try {
    browser = await chromium.launch({ headless: true });

    for (const width of widths) {
      const context = await browser.newContext({
        viewport: { width, height: 900 },
        deviceScaleFactor: 1,
      });

      await context.route('**/*', async (route) => {
        const request = route.request();
        const url = new URL(request.url());
        if (url.origin === staticServer.origin || url.protocol === 'data:' || url.protocol === 'blob:') {
          await route.continue();
          return;
        }
        if (request.resourceType() === 'stylesheet') {
          await route.fulfill({ status: 200, contentType: 'text/css; charset=utf-8', body: '/* external stylesheet stubbed in layout CI */' });
          return;
        }
        await route.fulfill({ status: 204, body: '' });
      });

      try {
        for (const entry of pages) {
          checkedCount += 1;
          const page = await context.newPage();
          const consoleErrors = [];
          const pageErrors = [];
          const resourceErrors = [];

          page.on('console', (msg) => {
            if (msg.type() === 'error') consoleErrors.push(msg.text());
          });
          page.on('pageerror', (err) => {
            pageErrors.push(err?.stack || err?.message || String(err));
          });
          page.on('response', (res) => {
            try {
              const url = new URL(res.url());
              if (url.origin === staticServer.origin && res.status() >= 400) {
                resourceErrors.push(`HTTP ${res.status()} ${url.pathname}`);
              }
            } catch {
              // ignore malformed URL
            }
          });
          page.on('requestfailed', (req) => {
            try {
              const url = new URL(req.url());
              if (url.origin === staticServer.origin) {
                resourceErrors.push(`FAILED ${url.pathname}: ${req.failure()?.errorText ?? 'unknown'}`);
              }
            } catch {
              // ignore malformed URL
            }
          });

          const targetUrl = `${staticServer.origin}${entry.path}`;
          const issues = [];
          let metrics = null;

          try {
            const response = await page.goto(targetUrl, { waitUntil: 'load', timeout: 20000 });
            if (!response) {
              issues.push(`导航未返回响应: ${targetUrl}`);
            } else if (response.status() !== 200) {
              issues.push(`页面 HTTP 状态码异常: ${response.status()} (${entry.path})`);
            }

            await page.evaluate(async () => {
              if (document.fonts?.ready) await document.fonts.ready;
              await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
            });

            if (typeof injectBeforeCheck === 'function') {
              await injectBeforeCheck(page, { entry, width });
              await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(resolve)));
            }

            metrics = await page.evaluate((pageKind) => {
              const describe = (el) => {
                const id = el.id ? `#${el.id}` : '';
                const cls = typeof el.className === 'string' && el.className.trim()
                  ? `.${el.className.trim().split(/\s+/).slice(0, 3).join('.')}`
                  : '';
                return `${el.tagName.toLowerCase()}${id}${cls}`;
              };

              const isVisible = (el) => {
                const style = getComputedStyle(el);
                if (style.display === 'none' || style.visibility === 'hidden' || Number(style.opacity) === 0) {
                  return false;
                }
                const rect = el.getBoundingClientRect();
                return rect.width > 0 && rect.height > 0;
              };

              const hasScrollableAncestor = (el) => {
                let current = el.parentElement;
                while (current && current !== document.body && current !== document.documentElement) {
                  const ox = getComputedStyle(current).overflowX;
                  if (ox === 'auto' || ox === 'scroll') return true;
                  current = current.parentElement;
                }
                return false;
              };

              const title = document.title.trim();
              const textLength = (document.body?.innerText ?? '').trim().length;
              const mainSelectors = pageKind === 'vuepress'
                ? ['[vp-content]', '.vp-home', '.vp-hero-info', 'main']
                : pageKind === 'typedoc'
                  ? ['.col-content', '.container-main', 'body']
                  : ['main', '.flex-content', 'body'];
              let mainBox = null;
              for (const sel of mainSelectors) {
                const candidate = document.querySelector(sel);
                if (candidate && isVisible(candidate)) {
                  const rect = candidate.getBoundingClientRect();
                  mainBox = { selector: sel, width: Math.round(rect.width), height: Math.round(rect.height) };
                  break;
                }
              }

              // 1) 禁止通过页面级 overflow-x: hidden / clip 掩盖横向溢出
              const maskedContainers = [];
              for (const sel of ['html', 'body', '#app', '.theme-container', '.vp-page']) {
                const el = document.querySelector(sel);
                if (!el) continue;
                const ox = getComputedStyle(el).overflowX;
                if (ox === 'hidden' || ox === 'clip') {
                  maskedContainers.push(`${sel}(overflow-x:${ox})`);
                }
              }

              const clientWidth = document.documentElement.clientWidth;
              const innerWidth = window.innerWidth;
              const docScrollWidth = document.documentElement.scrollWidth;
              const bodyScrollWidth = document.body ? document.body.scrollWidth : 0;

              // 2) 检查可见内容块是否超出视口右边界（排除内部滚动容器与屏幕外隐藏抽屉）
              const overflowingElements = [];
              const contentRoots = document.querySelectorAll(
                '[vp-content] *, .vp-home *, .vp-navbar, .col-content *, main *',
              );
              for (const el of contentRoots) {
                if (overflowingElements.length >= 10) break;
                if (!isVisible(el)) continue;
                const ox = getComputedStyle(el).overflowX;
                if (ox === 'auto' || ox === 'scroll') {
                  const rect = el.getBoundingClientRect();
                  if (rect.right > clientWidth + 1.5 || rect.left < -1.5) {
                    overflowingElements.push({
                      element: describe(el),
                      left: Math.round(rect.left * 10) / 10,
                      right: Math.round(rect.right * 10) / 10,
                      width: Math.round(rect.width * 10) / 10,
                    });
                  }
                  continue;
                }
                if (hasScrollableAncestor(el)) continue;
                const rect = el.getBoundingClientRect();
                if (rect.right > clientWidth + 1.5) {
                  overflowingElements.push({
                    element: describe(el),
                    left: Math.round(rect.left * 10) / 10,
                    right: Math.round(rect.right * 10) / 10,
                    width: Math.round(rect.width * 10) / 10,
                  });
                }
              }

              // 3) 检查长代码块、表格与签名块的内部滚动或换行约束
              const scrollableProblems = [];
              let testedInternalScrollCount = 0;
              const findScrollContainer = (el) => {
                let current = el;
                while (current && current !== document.body && current !== document.documentElement) {
                  const ox = getComputedStyle(current).overflowX;
                  if (ox === 'auto' || ox === 'scroll') return current;
                  current = current.parentElement;
                }
                return null;
              };

              for (const el of document.querySelectorAll('pre, table')) {
                if (!isVisible(el)) continue;
                const scrollContainer = findScrollContainer(el);
                if (el.scrollWidth > el.clientWidth + 2) {
                  if (!scrollContainer) {
                    scrollableProblems.push(`${describe(el)} 内容宽于容器 (${el.scrollWidth} > ${el.clientWidth}) 但未启用内部横向滚动`);
                  } else {
                    const beforePageX = window.scrollX;
                    const maxDelta = scrollContainer.scrollWidth - scrollContainer.clientWidth;
                    if (maxDelta > 2) {
                      scrollContainer.scrollLeft = Math.min(24, maxDelta);
                      const moved = scrollContainer.scrollLeft > 0;
                      const pageMoved = window.scrollX !== beforePageX;
                      scrollContainer.scrollLeft = 0;
                      if (!moved || pageMoved) {
                        scrollableProblems.push(`${describe(scrollContainer)} 内部滚动校验失败 (moved=${moved}, pageMoved=${pageMoved})`);
                      } else {
                        testedInternalScrollCount += 1;
                      }
                    }
                  }
                }
              }

              for (const sig of document.querySelectorAll('.tsd-signature, .member-signature')) {
                if (!isVisible(sig)) continue;
                const rect = sig.getBoundingClientRect();
                if (rect.right > clientWidth + 1.5 && !findScrollContainer(sig)) {
                  scrollableProblems.push(`长签名 ${describe(sig)} 超出视口 (${Math.round(rect.right)} > ${clientWidth})`);
                }
              }

              return {
                title,
                textLength,
                mainBox,
                maskedContainers,
                clientWidth,
                innerWidth,
                docScrollWidth,
                bodyScrollWidth,
                overflowingElements,
                scrollableProblems,
                testedInternalScrollCount,
              };
            }, entry.kind);

            if (!metrics.title || metrics.textLength < 40 || !metrics.mainBox || metrics.mainBox.width < 100 || metrics.mainBox.height < 60) {
              issues.push(`页面内容为空或主容器未渲染 (title="${metrics.title}", textLength=${metrics.textLength}, mainBox=${JSON.stringify(metrics.mainBox)})`);
            }
            if (metrics.maskedContainers.length > 0) {
              issues.push(`禁止在页面级容器使用隐藏溢出掩盖布局问题: ${metrics.maskedContainers.join(', ')}`);
            }
            if (metrics.docScrollWidth > metrics.clientWidth + 1 || metrics.bodyScrollWidth > Math.max(metrics.clientWidth, metrics.innerWidth) + 1) {
              issues.push(`页面发生横向溢出 (docScrollWidth=${metrics.docScrollWidth}, bodyScrollWidth=${metrics.bodyScrollWidth}, clientWidth=${metrics.clientWidth})`);
            }
            if (metrics.overflowingElements.length > 0) {
              issues.push(`存在超出视口右边界的可见元素: ${JSON.stringify(metrics.overflowingElements.slice(0, 5))}`);
            }
            if (metrics.scrollableProblems.length > 0) {
              issues.push(...metrics.scrollableProblems);
            }

            if (entry.kind === 'vuepress') {
              const samples = await page.locator('main pre').allTextContents();
              if (samples.some(text => text.includes('@include:'))) issues.push('代码框中有未展开的示例引用');
              if (entry.sample && !samples.some(text => text.includes(entry.sample))) {
                issues.push('缺少入门示例 ' + entry.sample);
              }
            }

            if (width === 390 && entry.mobileNav) {
              const navIssues = await verifyMobileNavigation(page);
              issues.push(...navIssues);
            }
            if (entry.id === 'home' && (width === 390 || width === 1440)) {
              issues.push(...await verifyHomeActions(page));
            }
          } catch (error) {
            issues.push(`页面检查执行异常: ${error instanceof Error ? error.message : String(error)}`);
          }

          if (consoleErrors.length > 0) {
            issues.push(`控制台错误 (${consoleErrors.length}): ${consoleErrors.join(' | ')}`);
          }
          if (pageErrors.length > 0) {
            issues.push(`未捕获页面异常 (${pageErrors.length}): ${pageErrors.join(' | ')}`);
          }
          if (resourceErrors.length > 0) {
            issues.push(`本地静态资源加载失败 (${resourceErrors.length}): ${resourceErrors.join(' | ')}`);
          }

          if (issues.length > 0) {
            await mkdir(artifactDir, { recursive: true });
            const baseName = `${entry.id}-${width}px`;
            const screenshotPath = path.join(artifactDir, `${baseName}.png`);
            const diagnosticPath = path.join(artifactDir, `${baseName}.json`);
            try {
              await page.screenshot({ path: screenshotPath, fullPage: false });
            } catch (screenshotError) {
              issues.push(`失败截图保存异常: ${screenshotError instanceof Error ? screenshotError.message : String(screenshotError)}`);
            }
            const diagnostic = {
              id: entry.id,
              category: entry.category,
              path: entry.path,
              url: targetUrl,
              width,
              issues,
              metrics,
              consoleErrors,
              pageErrors,
              resourceErrors,
              screenshotPath,
            };
            await writeFile(diagnosticPath, `${JSON.stringify(diagnostic, null, 2)}\n`, 'utf8');
            failures.push({ ...diagnostic, diagnosticPath });
          }

          await page.close();
        }
      } finally {
        await context.close();
      }
    }
  } finally {
    if (browser) await browser.close();
    await staticServer.close();
  }

  if (failures.length > 0) {
    const summary = failures
      .map((item) => `- [${item.id}@${item.width}px] (${item.path}): ${item.issues.join('; ')} [截图: ${item.screenshotPath}]`)
      .join('\n');
    const error = new Error(`[docs-layout] FAIL (${failures.length}/${checkedCount} failed):\n${summary}`);
    error.failures = failures;
    error.checkedCount = checkedCount;
    throw error;
  }

  return { checkedCount, pages: pages.length, widths };
}

const isCliEntry = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isCliEntry) {
  try {
    const distArg = process.argv[2] ? path.resolve(process.argv[2]) : undefined;
    const result = await runLayoutChecks({ distDir: distArg });
    console.log(`[docs-layout] PASS: ${result.checkedCount} checks (${result.pages} pages x ${result.widths.join('/')}px)`);
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
