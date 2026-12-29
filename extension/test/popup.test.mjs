// Unit tests for popup.html document metadata. Run with: node extension/test/popup.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const popupHtml = readFileSync(new URL('../popup.html', import.meta.url), 'utf8');

test('popup.html declares English document language', () => {
  assert.match(popupHtml, /<html\s+lang="en">/);
  assert.doesNotMatch(popupHtml, /lang="zh-CN"/);
});

test('popup.html declares ARIA live regions for active proxy status and form errors', () => {
  assert.match(popupHtml, /id="active-name"[^>]*role="status"[^>]*aria-live="polite"/);
  assert.match(popupHtml, /id="add-error"[^>]*role="alert"/);
});
