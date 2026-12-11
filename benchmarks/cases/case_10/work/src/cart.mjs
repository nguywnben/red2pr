export function totalCents(items) {
  return items.reduce((sum, i) => sum + i.price, 0); // BUG: ignores qty
}
