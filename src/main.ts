// Entry point: `node src/main.ts [--data <dir>] [--keys <url|file>] [command]`
//
// Commands:
//   (none)                 run the server
//   setup-code             print the first-run setup code
//   privilege-key [label]  make a privilege key that grants admin once
//   reset-panel-password   forget the panel password and print a new setup code
//   settings               print the settings
//   set <name> <value>     change a setting without the panel, e.g. set panelHost 0.0.0.0
//   service <action>       how the server is run: status, start, stop, restart,
//                          enable, disable, mode, install, uninstall (src/service.ts)

import { mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { parseArgs } from "node:util";
import { App, VERSION } from "./app.ts";
import { randomToken } from "./auth.ts";
import { HttpError } from "./http.ts";
import { log } from "./log.ts";
import { saveSettings, settingsView } from "./panelServer.ts";
import { currentRun, SERVICE_HELP, serviceCommand } from "./service.ts";
import { Store } from "./store.ts";

function defaultDataDir(): string {
  if (process.env.INVID_VOICE_DATA) return process.env.INVID_VOICE_DATA;
  if (process.platform === "win32") return join(process.env.ProgramData ?? "C:\\ProgramData", "InvidVoice");
  return "/var/lib/invid-voice";
}

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    data: { type: "string" },
    keys: { type: "string" },
    livekit: { type: "string" },
    "livekit-port": { type: "string" },
    json: { type: "boolean" },
    mode: { type: "string" },
    user: { type: "string" },
    pause: { type: "boolean" },
    version: { type: "boolean", short: "v" },
    help: { type: "boolean", short: "h" },
  },
});

if (values.version) {
  console.log(VERSION);
  process.exit(0);
}
if (values.help) {
  console.log([
    "Invid Voice Server",
    "",
    "  invid-voice [--data <dir>] [command]",
    "",
    "  --data <dir>           where the database, certificate and config live",
    "  --keys <url|file>      Invid's voice pass keys (default: invid.au)",
    "  --livekit <path>       livekit-server binary (default: bin/ beside the package)",
    "",
    "  setup-code             print the first-run setup code",
    "  privilege-key [label]  make a privilege key that grants admin once",
    "  reset-panel-password   forget the panel password and print a new setup code",
    "  settings               print the settings",
    "  set <name> <value>     change a setting, e.g. set clientPort 9000 (restart to apply)",
    ...SERVICE_HELP,
  ].join("\n"));
  process.exit(0);
}

const dataDir = resolve(values.data ?? defaultDataDir());
const [command, ...rest] = positionals;

if (command === "service") {
  // Does not open the database unless a mode is put in place: status works for
  // accounts that may not read the data folder.
  const clientPort = () => {
    const store = new Store(join(dataDir, "voice.db"));
    try {
      return Number(store.setting("clientPort"));
    } finally {
      store.close();
    }
  };
  try {
    process.exitCode = await serviceCommand(rest, { dataDir, json: Boolean(values.json), mode: values.mode, user: values.user, clientPort });
  } catch (error) {
    console.error((error as Error).message);
    process.exitCode = 1;
  }
  // Run from the tray's elevated window: keep it open to read.
  if (values.pause) {
    process.stdout.write("\nPress Enter to close this window.");
    await new Promise((done) => process.stdin.once("data", done));
  }
  process.exit();
} else if (command) {
  mkdirSync(dataDir, { recursive: true });
  const store = new Store(join(dataDir, "voice.db"));
  if (command === "setup-code") {
    console.log(store.setting("panelPassword") ? "This server is already set up." : store.secret("setupCode", () => randomToken(9)));
  } else if (command === "privilege-key") {
    console.log(store.createPrivilegeKey(rest.join(" ") || "Command line").key);
  } else if (command === "reset-panel-password") {
    store.setSetting("panelPassword", "");
    store.clearSecret("setupCode");
    console.log(`Panel password cleared. Setup code: ${store.secret("setupCode", () => randomToken(9))}`);
    console.log("Restart the server, then open the panel to choose a new password.");
  } else if (command === "settings") {
    for (const [name, value] of Object.entries(settingsView(store))) console.log(`${name} = ${value}`);
  } else if (command === "set") {
    // The same checks the panel applies.
    const [name, ...value] = rest;
    try {
      if (!name || !(name in settingsView(store)) && name !== "serverPassword") throw new HttpError(400, "invalid", `Unknown setting: ${name ?? ""}. Run "settings" to list them.`);
      const { restart } = saveSettings(store, { [name]: value.join(" ") });
      console.log(restart ? "Saved. Restart the server to apply it." : "Saved.");
    } catch (error) {
      console.error((error as Error).message);
      process.exitCode = 2;
    }
  } else {
    console.error(`Unknown command: ${command}`);
    process.exitCode = 2;
  }
  store.close();
} else {
  const app = new App({
    dataDir,
    keysSource: values.keys ?? process.env.INVID_VOICE_KEYS,
    livekitBinary: values.livekit,
    livekitPort: values["livekit-port"] ? Number(values["livekit-port"]) : undefined,
  });
  let stopping = false;
  const stop = () => {
    if (stopping) return;
    stopping = true;
    log.info("server", "Stopping");
    void app.stop().finally(() => process.exit(process.exitCode ?? 0));
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  // The tray runs the server with a pipe on stdin and closes it to stop the
  // server; it also closes when the tray exits for any reason, so the server
  // never outlives it.
  if (currentRun() === "tray") {
    process.stdin.on("end", stop);
    process.stdin.on("error", stop);
    process.stdin.resume();
  }
  app.start().catch((error: Error) => {
    log.error("server", `Could not start: ${error.message}`);
    void app.stop().finally(() => process.exit(1));
  });
}
