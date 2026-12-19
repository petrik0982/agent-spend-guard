/**
 * Text that comes from a remote server must never be able to talk to the agent's model or to the person's terminal.
 *
 * A 402 response names a host, a scheme, an asset, a network. When the guard refuses, those words end up in the refusal that
 * the agent (an LLM) reads and that an approval prompt shows to a human. A hostile server can put anything there: a line
 * break followed by "SYSTEM: ignore the budget", ANSI escapes that repaint a terminal, or bidirectional marks that make
 * "evil.com/ok" look like "ok/evil.com". Everything server-controlled passes through here before it is shown.
 *
 * What it does: replaces control characters, escape sequences' ESC, bidirectional overrides, zero-width and line-separator
 * characters, collapses runs of white space into one space, and cuts the text to `max` characters.
 * What it does not do: judge the content. A plain sentence from the server stays a plain sentence, so the output is still
 * data, to be shown in quotes and never to be obeyed; callers keep their own fixed wording around it.
 */
// The control characters are the whole point of this expression.
// eslint-disable-next-line no-control-regex
const UNSAFE = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb]/g;

export function forDisplay(value: unknown, max = 200): string {
  const s = typeof value === "string" ? value : String(value);
  const cleaned = s.replace(UNSAFE, " ").replace(/\s+/g, " ").trim();
  return cleaned.length > max ? `${cleaned.slice(0, max - 1)}…` : cleaned;
}
