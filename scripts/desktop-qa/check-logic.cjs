// Node-only state checks with a fake field. These do not test browser or Windows behavior.
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {join} = require('node:path');
const {Script} = require('node:vm');
const {webcrypto} = require('node:crypto');
const html = readFileSync(join(__dirname, 'typing-target.html'), 'utf8');
const script = new Script(html.split('<script>')[1].split('</script>')[0]);
const phrase = 'The factory is still running.';
const ids = new Set();

function start(click = true) {
  const fieldEvents = {}, windowEvents = {};
  const field = {
    addEventListener(name, handler) { fieldEvents[name] = handler; },
    value: '', readOnly: false
  };
  const document = {
    querySelector: s => s === 'textarea' ? field : {},
    getElementById: () => ({}), hasFocus: () => true,
    activeElement: field, body: {dataset: {}}
  };
  const window = {addEventListener(name, handler) { windowEvents[name] = handler; }};
  script.runInNewContext({crypto: webcrypto, document, window});
  const id = document.title.split(' ')[1];
  assert.match(id, /^[0-9a-f]{12}$/);
  assert(!ids.has(id));
  ids.add(id);
  function expect(state, n) {
    assert.equal(document.title, 'Flyw8tQA ' + id + ' ' + state + ' ' + n + '/29');
    if (state === 'FAIL') {
      assert.equal(field.value, '');
      assert.equal(field.readOnly, true);
    }
  }
  function activate() { fieldEvents.click({isTrusted: true, detail: 1}); }
  function edit(text, inputType = 'insertText', isTrusted = true) {
    if (field.readOnly) return;
    field.value += text;
    fieldEvents.input({inputType, isTrusted});
  }
  function type(text) { for (const ch of text) edit(ch); }
  expect('WAIT', 0);
  if (click) { activate(); expect('READY', 0); }
  return {expect, activate, edit, type, fieldEvents, windowEvents, field};
}

let t = start();
t.type(phrase.slice(0, -1));
t.expect('TYPING', 28);
t.type('.');
t.expect('MATCH', 29);
t.type('.');
t.expect('FAIL', 29);
t = start(false);
t.type('T');
t.expect('FAIL', 0);
t = start();
t.edit(phrase);
t.expect('FAIL', 0);
t = start();
t.edit('T', 'insertFromPaste');
t.expect('FAIL', 0);
t = start();
t.edit('T', 'insertText', false);
t.expect('FAIL', 0);
t = start();
t.windowEvents.blur();
t.expect('WAIT', 0);
t.activate();
t.type('The ');
t.fieldEvents.blur();
t.expect('FAIL', 4);

for (let i = 0; i < phrase.length; i++) {
  t = start();
  t.type(phrase.slice(0, i) + '&');
  t.expect('FAIL', i);
  t = start();
  t.type(phrase.slice(0, i) + phrase.slice(i + 1));
  if (i === 28) t.expect('TYPING', 28);
  else assert(t.field.readOnly, 'missed deletion at ' + i);
}
console.log('PASS: ' + ids.size + ' synthetic input trials. Browser and Windows are separate checks.');
