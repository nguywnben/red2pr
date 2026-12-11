export function debounce(fn, waitMs) {
  let timer = null;
  return (...args) => { fn(...args); }; // BUG: immediate, no trailing
}
