// Console logging with a short memory, so the web panel can show recent lines.

export interface LogLine {
  at: number;
  level: "info" | "warn" | "error";
  source: string;
  text: string;
}

const KEEP = 500;
const lines: LogLine[] = [];
let quiet = false;

/** Tests switch console output off; lines are still kept. */
export function silenceLogs(value: boolean): void {
  quiet = value;
}

function write(level: LogLine["level"], source: string, text: string): void {
  const line = { at: Date.now(), level, source, text };
  lines.push(line);
  if (lines.length > KEEP) lines.shift();
  if (quiet) return;
  const stamp = new Date(line.at).toISOString();
  (level === "error" ? console.error : console.log)(`${stamp} ${level.toUpperCase().padEnd(5)} [${source}] ${text}`);
}

export const log = {
  info: (source: string, text: string) => write("info", source, text),
  warn: (source: string, text: string) => write("warn", source, text),
  error: (source: string, text: string) => write("error", source, text),
};

export function recentLogs(limit = 200): LogLine[] {
  return lines.slice(-limit);
}
