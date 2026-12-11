import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mergeConfig } from '../src/config.mjs';

test('merge', () => { assert.deepEqual(mergeConfig({ a: { x: 1, y: 2 } }, { a: { y: 3 } }), { a: { x: 1, y: 3 } }); });
