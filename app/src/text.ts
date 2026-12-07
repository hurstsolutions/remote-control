// Text that comes from elsewhere (tailnet members, remote servers, the backend's error details)
// made fit to show. Pure: no DOM.

/** Hidden characters, in step with rc_discover::is_hidden_char. */
const HIDDEN_RANGES: ReadonlyArray<readonly [number, number]> = [
  [0x00ad, 0x00ad],
  [0x034f, 0x034f],
  [0x115f, 0x1160],
  [0x17b4, 0x17b5],
  [0x2800, 0x2800],
  [0x3164, 0x3164],
  [0xfe00, 0xfe0f],
  [0xffa0, 0xffa0],
  [0xe0100, 0xe01ef],
  [0x0600, 0x0605],
  [0x061c, 0x061c],
  [0x06dd, 0x06dd],
  [0x070f, 0x070f],
  [0x0890, 0x0891],
  [0x08e2, 0x08e2],
  [0x180e, 0x180e],
  [0x200b, 0x200f],
  [0x2028, 0x202e],
  [0x2060, 0x2064],
  [0x2066, 0x206f],
  [0xfeff, 0xfeff],
  [0xfff9, 0xfffc],
  [0x110bd, 0x110bd],
  [0x110cd, 0x110cd],
  [0x13430, 0x1343f],
  [0x1bca0, 0x1bca3],
  [0x1d173, 0x1d17a],
  [0xe0001, 0xe0001],
  [0xe0020, 0xe007f],
];

export function isHiddenChar(codePoint: number): boolean {
  return HIDDEN_RANGES.some(([low, high]) => codePoint >= low && codePoint <= high);
}

/** Control (Unicode Cc, as Rust's char::is_control) or hidden: dropped before display. */
export function isUnsafeChar(codePoint: number): boolean {
  return codePoint < 0x20 || (codePoint >= 0x7f && codePoint <= 0x9f) || isHiddenChar(codePoint);
}

/**
 * A string from elsewhere (the tailnet, a server) made fit to show: no control, hidden or bidi characters, trimmed, and
 * cut to `max` characters with an ellipsis. Null or nothing left gives "".
 */
export function cleanText(text: string | null | undefined, max = 48): string {
  if (!text) return "";
  const kept = Array.from(text).filter((c) => !isUnsafeChar(c.codePointAt(0) ?? 0));
  const joined = kept.join("").trim();
  const chars = Array.from(joined);
  return chars.length > max ? `${chars.slice(0, Math.max(max - 1, 1)).join("").trimEnd()}…` : joined;
}

/** Longest remote desktop name shown (the name a server reports for its desktop). */
export const MAX_SERVER_NAME_CHARS = 128;
/** Longest technical detail shown. */
export const MAX_DETAIL_CHARS = 500;

/** A name the remote server reports (its desktop name): cleaned and cut. */
export function cleanServerName(text: string | null | undefined): string {
  return cleanText(text, MAX_SERVER_NAME_CHARS);
}

/**
 * Longer text such as an error's technical detail or a status line: like cleanText, but line
 * breaks are kept (tabs become spaces), and it is cut to `max` characters with an ellipsis.
 */
export function cleanDetail(text: string | null | undefined, max = MAX_DETAIL_CHARS): string {
  if (!text) return "";
  const lines = text
    .replace(/\r\n?/g, "\n")
    .replace(/\t/g, " ")
    .split("\n")
    .map((line) => Array.from(line).filter((c) => !isUnsafeChar(c.codePointAt(0) ?? 0)).join("").trimEnd());
  const joined = lines.join("\n").trim();
  const chars = Array.from(joined);
  return chars.length > max ? `${chars.slice(0, Math.max(max - 1, 1)).join("").trimEnd()}…` : joined;
}

/** A session tab's subtitle: the host, plus the desktop name the server reports (cleaned and cut). */
export function sessionSubtitle(host: string, serverName: string | null | undefined): string {
  const name = cleanServerName(serverName);
  return name ? `${host} - ${name}` : host;
}
