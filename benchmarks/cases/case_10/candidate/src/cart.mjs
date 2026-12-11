export function totalCents(items) {
  return items.reduce((sum, i) => sum + i.price * i.qty, 0);
}
