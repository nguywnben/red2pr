export function mergeConfig(base, override) {
  return { ...base, ...override }; // BUG: shallow; nested base lost
}
