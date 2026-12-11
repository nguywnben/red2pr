import { test } from 'node:test';
import assert from 'node:assert/strict';
import { totalCents } from '../src/cart.mjs';

test('cart total', () => { assert.equal(totalCents([{ price: 250, qty: 2 }, { price: 100, qty: 1 }]), 600); });
