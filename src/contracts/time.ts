const PATTERN = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$/;

/** Nanoseconds since the epoch, or null for impossible dates. */
export function parseUtc(text: string): bigint | null {
  const match = PATTERN.exec(text);
  if (match === null) return null;
  const [, year, month, day, hour, minute, second, fraction = ""] = match;
  const whole = `${year}-${month}-${day}T${hour}:${minute}:${second}`;
  const date = new Date(`${whole}Z`);
  // Date rolls impossible days over, so compare what it understood.
  if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 19) !== whole) return null;
  return BigInt(date.getTime()) * 1_000_000n + BigInt(fraction.padEnd(9, "0"));
}

export function isDate(text: string): boolean {
  return parseUtc(`${text}T00:00:00Z`) !== null;
}

export function nowUtc(): string {
  return new Date().toISOString();
}
