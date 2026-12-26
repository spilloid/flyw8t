// Self-test the offline fixture. This does not make a Flyw8t connection.
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const {pathToFileURL} = require('node:url');
const {join} = require('node:path');

(async () => {
  const opts = process.env.CHROMIUM_PATH ? {executablePath: process.env.CHROMIUM_PATH} : {};
  const browser = await chromium.launch(opts);
  const sentence = 'The factory is still running.';
  try {
    for (const [width, height] of [[1280,800], [800,600], [390,844]]) {
      const page = await browser.newPage({viewport:{width,height}});
      const faults = [];
      page.on('pageerror', e => faults.push(e.message));
      page.on('request', r => { if (!r.url().startsWith('file:')) faults.push('unexpected network request'); });
      await page.goto(pathToFileURL(join(__dirname, 'typing-target.html')).href);
      const box = page.locator('textarea');
      const seen = new Set();
      let trial;
      async function expectState(state, n = 0) {
        assert.equal(await page.title(), 'Flyw8tQA ' + trial + ' ' + state + ' ' + n + '/' + sentence.length);
      }
      async function fresh() {
        await page.reload();
        trial = await page.locator('#run').textContent();
        assert.match(trial,/^[0-9a-f]{12}$/);
        assert(!seen.has(trial));
        seen.add(trial);
        await expectState('WAIT');
        assert.equal(await box.inputValue(), '');
        assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth + 1));
      }
      async function ready() {
        await fresh();
        // The installed Windows pilot currently aims at 50% across, 65% down.
        await page.mouse.click(width * .50, height * .65);
        await expectState('READY');
      }
      await ready();
      await page.keyboard.type(sentence.slice(0,-1));
      await expectState('TYPING', sentence.length-1);
      await page.keyboard.type('.');
      await expectState('MATCH',sentence.length);
      await page.keyboard.type('x');
      await expectState('FAIL',sentence.length);
      await ready();
      await page.keyboard.type('the');
      await expectState('FAIL');
      await ready();
      await page.keyboard.insertText(sentence);
      await expectState('FAIL');
      await ready();
      await page.keyboard.type('The');
      await page.mouse.click(8,8);
      await expectState('FAIL',3);
      await fresh();
      await page.keyboard.press('Tab');
      await page.keyboard.type('T');
      await expectState('FAIL');
      await ready();
      await page.keyboard.type(sentence, {delay: 15});
      await expectState('MATCH',sentence.length);
      await fresh();
      assert.deepEqual(faults, []);
      console.log(width + 'x' + height + ' OK: real click, exact text, missing period, extra, wrong case, bulk insert, focus loss, no click, fresh ID, no network');
      await page.close();
    }
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode=1; });
