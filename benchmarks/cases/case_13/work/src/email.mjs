export function isValidEmail(value) {
  return value.includes('@'); // BUG: accepts missing domain part
}
