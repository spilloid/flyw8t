// Check the exact static site that Pages uploads. Usage: node scripts/check-product-site.mjs
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { access, mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

const site = new URL('../site/', import.meta.url);
const captures = ['devices', 'enrollment', 'windows-device', 'support'].map(name => 'screenshots/' + name + '.png');
const manifest = await readFile(new URL('../Cargo.toml', site), 'utf8');
const version = /\[workspace\.package\][^\[]*?^version\s*=\s*"([^"]+)"/m.exec(manifest)?.[1];
assert.ok(version, 'Missing workspace version');
const html = await readFile(new URL('index.html', site), 'utf8');
const publicPage = 'https://spilloid.github.io/flyw8t/';
assert.ok(html.includes(`<link rel="canonical" href="${publicPage}">`), 'Check the public canonical');
assert.ok(html.includes(`<meta property="og:image" content="${publicPage}screenshots/devices.png">`), 'Check the preview screenshot');
assert.ok(html.includes('Console tour · v' + version + '<'), 'Refresh the console tour for v' + version);
assert.ok(html.includes('/releases/tag/v' + version + '"><span>v' + version + '</span>'), 'Update the release link');
const browsers = process.platform === 'win32'
  ? [process.env.ProgramFiles, process.env['ProgramFiles(x86)']].filter(Boolean).map(root => path.join(root, 'Google/Chrome/Application/chrome.exe'))
  : ['/usr/bin/google-chrome', '/usr/bin/chromium'];
if (process.env.CHROME_BIN) browsers.unshift(process.env.CHROME_BIN);
const chromePath = (await Promise.all(browsers.map(async p => { try { await access(p); return p; } catch { return null; } }))).find(Boolean);
assert.ok(chromePath, 'Install Chrome or set CHROME_BIN to its executable');
for (const file of captures) {
  const bytes = await readFile(new URL(file, site));
  assert.equal(bytes.subarray(0, 8).toString('hex'), '89504e470d0a1a0a', file + ' must be a PNG');
}

const profile = await mkdtemp(path.join(tmpdir(), 'flyw8t-pages-'));
const chrome = spawn(chromePath, ['--headless', '--user-data-dir=' + profile, '--remote-debugging-address=127.0.0.1',
  '--remote-debugging-port=0', '--disable-background-networking', '--disable-sync', '--disable-extensions',
  '--no-first-run', '--no-default-browser-check', 'about:blank'], { stdio: 'ignore', windowsHide: true });
const stopped = new Promise(resolve => { chrome.once('error', resolve); chrome.once('exit', resolve); });
let ws;
try {
  let port;
  const deadline = Date.now() + 60000;
  while (!port && Date.now() < deadline) {
    if (chrome.exitCode !== null || !chrome.pid) throw Error('Chrome exited during startup');
    try { port = Number((await readFile(path.join(profile, 'DevToolsActivePort'), 'utf8')).split('\n')[0]); }
    catch { /* The file appears when the browser is ready. */ }
    if (!port) await delay(100);
  }
  assert.ok(port, 'Chrome debugging port unavailable');
  const pages = await (await fetch('http://127.0.0.1:' + port + '/json/list', { signal: AbortSignal.timeout(5000) })).json();
  ws = new WebSocket(pages.find(p => p.type === 'page').webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = () => reject(Error('Chrome connection failed')); });
  let sequence = 0;
  function command(method, params = {}) {
    const id = ++sequence;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { ws.removeEventListener('message', receive); reject(Error(method + ' timed out')); }, 10000);
      function receive(event) {
        const reply = JSON.parse(event.data);
        if (reply.id !== id) return;
        clearTimeout(timer);
        ws.removeEventListener('message', receive);
        if (reply.error) reject(Error(method + ': ' + reply.error.message)); else resolve(reply.result);
      }
      ws.addEventListener('message', receive);
      ws.send(JSON.stringify({ id, method, params }));
    });
  }

  // This function runs in the page. Decode lazy images as well, and check the visible
  // caption's keyboard-accessible link to the same full-size image.
  async function inspect() {
    if (document.readyState !== 'complete') await new Promise(resolve => window.addEventListener('load', resolve, { once: true }));
    const home = document.querySelector('.bar a.brand');
    const logo = home.querySelector('img');
    // Media emulation can change before <picture> swaps its selected resource.
    const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
    const expectedLogo = new URL(reduced ? 'brand-static.svg' : 'brand.svg', location.href).href;
    const deadline = performance.now() + 3000;
    while (logo.currentSrc !== expectedLogo && performance.now() < deadline) {
      await new Promise(resolve => requestAnimationFrame(resolve));
    }
    await logo.decode();
    await document.fonts.ready;
    const inter = [...document.fonts].some(font => font.family === 'Inter' && font.status === 'loaded');
    const scenery = document.querySelector('.landscape img');
    await scenery.decode();
    const bounds = scenery.getBoundingClientRect();
    const beacon = { x: bounds.left + .862 * bounds.width, y: bounds.top + .2106 * bounds.height };
    const pulse = getComputedStyle(scenery.parentElement, '::before');
    const blink = scenery.parentElement.getAnimations({ subtree: true }).find(animation => animation.animationName === 'beacon');
    let flashes = false;
    if (blink) {
      blink.pause();
      blink.currentTime = 330;
      const lit = pulse.opacity;
      blink.currentTime = 1500;
      flashes = lit === '1' && pulse.opacity === '0';
      blink.play();
    }
    const landscape = beacon.x > 0 && beacon.x < innerWidth && beacon.y > home.getBoundingClientRect().bottom &&
      (reduced ? !blink && pulse.animationName === 'none' : flashes && pulse.animationDuration === '3s');
    const figures = [...document.querySelectorAll('main figure')];
    const images = await Promise.all(figures.map(async figure => {
      const img = figure.querySelector('img');
      img.loading = 'eager';
      await img.decode();
      const link = figure.querySelector('figcaption a[href]');
      const name = (link?.getAttribute('aria-label') || link?.textContent || '').trim();
      return { file: img.getAttribute('src'), decoded: img.naturalWidth > 0 && img.naturalHeight > 0,
        alt: !!img.alt.trim(), linked: !!name && link.tabIndex >= 0 && link.href === img.currentSrc && link.getClientRects().length > 0 };
    }));
    const brand = home.getAttribute('aria-label') === 'flyw8t home' && home.tabIndex >= 0 &&
      home.href === new URL('./', location.href).href && logo.currentSrc === expectedLogo &&
      logo.clientWidth === (innerWidth <= 510 ? 105 : innerWidth <= 1000 ? 120 : 138) &&
      Math.abs(logo.clientWidth * 34 / 105 - logo.clientHeight) <= 1;
    const logoInfo = [logo.currentSrc.split('/').pop(), logo.clientWidth, logo.clientHeight];
    return { brand, logoInfo, inter, landscape, images, width: innerWidth, dark: matchMedia('(prefers-color-scheme: dark)').matches,
      overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
      sections: [...document.querySelectorAll('a[href^="#"]')].every(a => document.getElementById(a.hash.slice(1))) };
  }

  // Exercise local state and keyboard navigation without contacting a real console.
  function tour() {
    const get = selector => document.querySelector(selector);
    const menu = get('.menu');
    if (menu.clientWidth) {
      menu.click();
      if (!get('#navigation').clientWidth || document.activeElement !== get('#navigation a')) return 'open menu';
      document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      if (get('#navigation').clientWidth || document.activeElement !== menu) return 'dismiss menu';
    } else if (!get('#navigation').clientWidth) return 'missing navigation';
    const rows = () => [...document.querySelectorAll('.device:not([hidden])')];
    const search = get('.search input');
    const filter = get('#fleet select');
    if (!search.clientWidth || rows().length !== 6) return 'initial fleet';
    const set = (control, value, type) => {
      control.value = value;
      control.dispatchEvent(new Event(type, { bubbles: true }));
    };
    set(filter, 'disk', 'change');
    if (rows().length !== 1 || !rows()[0].textContent.includes('Print station')) return 'disk filter';
    set(search, 'Meeting', 'input');
    if (rows().length || !get('.summary').textContent.includes('No matching')) return 'empty filter';
    set(filter, 'offline', 'change');
    if (rows().length !== 1) return 'offline search';
    const row = rows()[0];
    row.querySelector('summary').click();
    if (!row.open || !row.querySelector('p').clientWidth) return 'report';
    get('#tab-fleet').dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    if (get('#history').hidden || !get('#fleet').hidden || document.activeElement !== get('#tab-history')) return 'keyboard tabs';
    get('#tab-sharing').click();
    if (!get('#sharing a').clientWidth) return 'support';
    get('#tab-fleet').click();
    const enlarge = get('#enlarge');
    enlarge.click();
    if (!get('#wide').open || !get('#wide').contains(row) || document.activeElement !== enlarge) return 'expand demo';
    enlarge.click();
    if (get('#wide').open || !get('#preview').contains(row) || document.activeElement !== enlarge) return 'restore demo';
    if (!row.open || rows().length !== 1) return 'lost filter';
    row.querySelector('summary').click();
    set(search, '', 'input');
    set(filter, 'all', 'change');
    const link = get('figcaption a');
    link.click();
    if (!get('#gallery').open || get('#gallery img').src !== link.href) return 'open screenshot';
    get('#gallery [data-step="1"]').click();
    if (get('#gallery img').src !== document.querySelectorAll('figcaption a')[1].href) return 'next screenshot';
    get('#gallery').close();
    return 'passed';
  }

  await command('Network.enable');
  await command('Network.setBlockedURLs', { urls: ['http://*', 'https://*'] });
  await command('Page.navigate', { url: new URL('index.html', site).href });
  for (const [width, theme] of [[320, 'dark'], [390, 'light'], [768, 'dark'], [1440, 'light']]) {
    await command('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false });
    await command('Emulation.setEmulatedMedia', { features: [
      { name: 'prefers-color-scheme', value: theme },
      { name: 'prefers-reduced-motion', value: theme === 'dark' ? 'reduce' : 'no-preference' },
    ] });
    const result = await command('Runtime.evaluate', { expression: '(' + inspect.toString() + ')()', awaitPromise: true, returnByValue: true });
    assert.ok(!result.exceptionDetails, 'Page inspection failed at ' + width + 'px ' + result.exceptionDetails?.exception?.description);
    const { images, overflow, sections } = result.result.value;
    assert.ok(result.result.value.brand, 'Missing or broken Lookout home link at ' + width + 'px ' + result.result.value.logoInfo);
    assert.ok(result.result.value.inter && result.result.value.landscape, 'Check Inter and the lookout beacon at ' + width + 'px');
    assert.equal(result.result.value.width, width);
    assert.equal(result.result.value.dark, theme === 'dark');
    assert.deepEqual(images.map(i => i.file).sort(), [...captures].sort(), 'Expected the complete console tour');
    for (const i of images) assert.ok(i.decoded && i.alt && i.linked, i.file + ' needs an image description and full-size caption link');
    assert.ok(!overflow && sections, 'Horizontal overflow or a broken in-page link at ' + width + 'px');
    const walkthrough = await command('Runtime.evaluate', { expression: '(' + tour.toString() + ')()', returnByValue: true });
    assert.ok(!walkthrough.exceptionDetails, 'Tour error at ' + width + 'px ' + walkthrough.exceptionDetails?.exception?.description);
    assert.equal(walkthrough.result.value, 'passed', 'Tour failure at ' + width + 'px in ' + walkthrough.result.value);
    console.log(width + 'px ' + theme + ' passed layout, branding, demo and screenshots');
  }
} finally {
  if (ws?.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify({ id: 0, method: 'Browser.close' }));
    await Promise.race([stopped, delay(2000)]);
  }
  ws?.close();
  if (chrome.pid && chrome.exitCode === null) chrome.kill();
  await stopped;
  // Remove only the randomly named Chrome profile this check created.
  if (path.dirname(profile) === path.resolve(tmpdir()) && path.basename(profile).startsWith('flyw8t-pages-')) {
    await rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}
