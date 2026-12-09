// The human a card belongs to is visible in the card detail, not only in Edit.
// The header box (Owner / Due date / Epic) carries read-only "Assigned to" and
// "Requested by", and the Details facts line repeats them.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { test } from 'node:test';

const src = readFileSync(new URL('../crates/amux-dashboard/static/app.js', import.meta.url), 'utf8');
const slice = (name) => {
  const i = src.indexOf('function ' + name + '(');
  assert.ok(i >= 0, name + ' not found');
  let d = 0;
  for (let k = src.indexOf('{', i); k < src.length; k++) {
    if (src[k] === '{') d++; else if (src[k] === '}' && --d === 0) return src.slice(i, k + 1);
  }
};
const constant = (name) => {
  const m = src.match(new RegExp('const ' + name + " = '([^']*)';"));
  assert.ok(m, name + ' not found');
  return m[1];
};
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const NO_ASSIGNEE = constant('_BD_NO_ASSIGNEE');
const NO_REQUESTER = constant('_BD_NO_REQUESTER');
const { people, cells } = new Function('esc', '_BD_NO_ASSIGNEE', '_BD_NO_REQUESTER',
  slice('_personFull') + '\n' + slice('_bdCardPeople') + '\n' + slice('_bdPeopleCells')
  + '\nreturn { people: _bdCardPeople, cells: _bdPeopleCells };')(esc, NO_ASSIGNEE, NO_REQUESTER);
const text = (html) => html.replace(/<wbr>/g, '').replace(/<[^>]+>/g, '|').replace(/\|+/g, '|');

test('header cells name the assignee and the requester without the member: prefix', () => {
  const html = cells({ assignee: 'member:ana@example.test', requester: 'member:ben@example.test' });
  assert.equal(text(html), '|Assigned to|ana@example.test|Requested by|ben@example.test|');
  assert.match(html, /class="bd-prop-assignee"/);
  assert.match(html, /class="bd-prop-requester"/);
  assert.doesNotMatch(html, /bd-person-empty/);
});

test('a card with nobody assigned says so instead of leaving the cell blank', () => {
  const html = cells({});
  assert.equal(text(html), '|Assigned to|' + NO_ASSIGNEE + '|Requested by|' + NO_REQUESTER + '|');
  assert.equal((html.match(/bd-person-empty/g) || []).length, 2);
  assert.equal(NO_ASSIGNEE, 'Nobody assigned');
});

test('assignee and requester are independent', () => {
  assert.deepEqual(people({ assignee: 'member:ana@example.test' }), {
    assignee: 'ana@example.test', requester: '',
    assigneeText: 'ana@example.test', requesterText: NO_REQUESTER,
  });
  assert.equal(people({ requester: 'ben@example.test' }).assigneeText, NO_ASSIGNEE);
});

test('a name is escaped, never injected as markup', () => {
  const html = cells({ assignee: '<img src=x onerror=alert(1)>' });
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /&lt;img/);
});

test('the header box and the Details facts both render the people', () => {
  assert.match(slice('_bdEnhanceRecord'), /_bdPeopleCells\(item\)/, 'header box must include Assigned to / Requested by');
  const meta = slice('_bdRenderMeta');
  assert.match(meta, /_bdCardPeople\(item\)/, 'Details facts must include the assignee');
  assert.match(meta, />Assigned to '/);
  assert.match(meta, />Requested by '/);
});

test('the Edit tab keeps the editable assignee and Hand over', () => {
  const edit = slice('_bdRenderAssignee');
  assert.match(edit, /Hand over/);
  assert.match(edit, /_bdHandOver\(/);
});
