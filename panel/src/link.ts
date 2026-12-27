/** The port an address without one means, in the app. */
const DEFAULT_PORT = 9987;

/** Whether an address only works on this computer or its own network. */
export function isLocal(host: string): boolean {
  const name = host.toLowerCase().replace(/^\[|\]$/g, "");
  if (name.includes(":")) return name === "::1" || /^(f[cd]|fe[89ab])/.test(name);
  if (/^\d+(\.\d+){3}$/.test(name)) return /^(127|10|192\.168|169\.254|172\.(1[6-9]|2\d|3[01]))\./.test(name);
  return !name.includes(".") || name.endsWith(".local");
}

const isLoopback = (host: string) => host === "localhost" || host === "[::1]" || host === "::1" || host.startsWith("127.");

/**
 * The address to put in links. The server cannot know what reaches it from
 * outside, so this is its domain or public address when one is set, else the
 * address the panel was opened at, else one of the server's own.
 */
export function guessAddress(connect: { port: number; address: { host: string; port: number } | null; addresses: string[] }, viewed: string): string {
  const host = connect.address?.host || (isLoopback(viewed) ? "" : viewed) || connect.addresses[0] || "";
  const port = connect.address?.port ?? connect.port;
  const plain = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  return plain && port !== DEFAULT_PORT ? `${plain}:${port}` : plain;
}

/** An address as `host:port`, lower case, or null when it can't go in a link. */
export function linkAddress(address: string): string | null {
  const parts = /^(\[[0-9a-f:.]+\]|[a-z0-9.-]+)(?::(\d{1,5}))?$/.exec(address.trim().toLowerCase());
  const port = Number(parts?.[2] ?? DEFAULT_PORT);
  return parts && port >= 1 && port <= 65535 ? `${parts[1]}:${port}` : null;
}

/**
 * The link the app makes for the same invite (native/core/src/invite.rs in
 * the desktop app), or null when the address can't be one.
 */
export function inviteLink(address: string, fingerprint: string, token: string): string | null {
  const fp = fingerprint.replaceAll(":", "").toLowerCase();
  const full = linkAddress(address);
  if (!full || !/^[0-9a-f]{64}$/.test(fp)) return null;
  const shown = full.replace(`]:${DEFAULT_PORT}`, "]").replace(new RegExp(`^([^:]+):${DEFAULT_PORT}$`), "$1");
  return `invid://join?a=${shown.replace("[", "%5B").replace("]", "%5D")}&fp=${fp}&t=${token}`;
}
