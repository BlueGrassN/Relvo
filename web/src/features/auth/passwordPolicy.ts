// The panel counts Unicode scalar values for the minimum and raw UTF-8 bytes for the cap.
export const MIN_PASSWORD_CHARS = 12;
export const MAX_PASSWORD_BYTES = 1024;

export function withinPasswordLimit(value: string) {
  return value.length <= MAX_PASSWORD_BYTES && new TextEncoder().encode(value).length <= MAX_PASSWORD_BYTES;
}

export function validNewPassword(value: string) {
  return withinPasswordLimit(value) && Array.from(value).length >= MIN_PASSWORD_CHARS;
}
