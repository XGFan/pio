// Unit tests for popup.html document metadata. Run with: node extension/test/popup.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const popupHtml = readFileSync(new URL('../popup.html', import.meta.url), 'utf8');

test('popup.html declares English document language', () => {
  assert.match(popupHtml, /<html\s+lang="en">/);
  assert.doesNotMatch(popupHtml, /lang="zh-CN"/);
});

test('popup.html wraps active-bar, sub-form, and #subs inside a single <main> landmark', () => {
  const mainMatch = popupHtml.match(/<main>([\s\S]*?)<\/main>/);
  assert.ok(mainMatch, 'expected a <main> landmark element');
  assert.equal((popupHtml.match(/<main\b/g) || []).length, 1);
  assert.match(mainMatch[1], /<section\s+class="active-bar">/);
  assert.match(mainMatch[1], /<section\s+class="sub-form">/);
  assert.match(mainMatch[1], /<div\s+id="subs"\s+class="subs"><\/div>/);
});
