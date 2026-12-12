import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import {
  api,
  ApiError,
  type AuditEntry,
  type Ban,
  type Channel,
  type Emoji,
  type LogLine,
  type Member,
  type Overview,
  type PrivilegeKey,
  type Settings,
} from "./api";
import logo from "./logo.svg";

const POLL_MS = 4000;
const TABS = ["Overview", "Channels", "People", "Emoji", "Privilege keys", "Settings", "Logs"] as const;
type Tab = (typeof TABS)[number];

const when = (at: number) => new Date(at).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const message = (failure: unknown) => (failure instanceof Error ? failure.message : "Something went wrong.");

/** Runs `load` now and every few seconds while mounted. */
function usePolled<T>(load: () => Promise<T>, onSignedOut: () => void): [T | null, string, () => void] {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState("");
  const run = useRef<() => void>(() => undefined);
  useEffect(() => {
    let live = true;
    run.current = () => {
      load().then((next) => {
        if (!live) return;
        setData(next);
        setError("");
      }, (failure) => {
        if (!live) return;
        if (failure instanceof ApiError && failure.status === 401) onSignedOut();
        else setError(message(failure));
      });
    };
    run.current();
    const timer = setInterval(() => run.current(), POLL_MS);
    return () => {
      live = false;
      clearInterval(timer);
    };
  }, []);
  return [data, error, () => run.current()];
}

/** Runs an action, showing its failure and refreshing afterwards. */
function useAction(refresh: () => void): [(work: () => Promise<unknown>) => Promise<boolean>, string, boolean] {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  async function act(work: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await work();
      refresh();
      return true;
    } catch (failure) {
      setError(message(failure));
      return false;
    } finally {
      setBusy(false);
    }
  }
  return [act, error, busy];
}

function Field({ label, hint, children }: { label: string; hint?: string; children: ComponentChildren }) {
  return (
    <label class="field">
      <span>{label}</span>
      {children}
      {hint && <small>{hint}</small>}
    </label>
  );
}

function Notice({ tone = "error", children }: { tone?: "error" | "info" | "warn"; children: ComponentChildren }) {
  return children ? <p class={`notice notice--${tone}`} role={tone === "error" ? "alert" : "status"}>{children}</p> : null;
}

function Card({ title, actions, children }: { title: string; actions?: ComponentChildren; children: ComponentChildren }) {
  return (
    <section class="card">
      <header class="card__head">
        <h2>{title}</h2>
        {actions}
      </header>
      {children}
    </section>
  );
}

export function App() {
  const [state, setState] = useState<{ setup: boolean; signedIn: boolean; version: string } | null>(null);
  const [error, setError] = useState("");
  const load = () => api<typeof state>("/state").then(setState, (failure) => setError(message(failure)));
  useEffect(() => void load(), []);

  if (!state) {
    return (
      <Gate title="Invid Voice Server">
        {error ? <><Notice>{error}</Notice><button class="button" onClick={() => { setError(""); void load(); }}>Try again</button></> : <p class="muted">Loading…</p>}
      </Gate>
    );
  }
  if (state.setup) return <Setup onDone={load} />;
  if (!state.signedIn) return <Login onDone={load} />;
  return <Dashboard version={state.version} onSignedOut={load} />;
}

function Gate({ title, children }: { title: string; children: ComponentChildren }) {
  return (
    <main class="gate">
      <div class="gate__card">
        <img src={logo} alt="" width="40" height="40" />
        <h1>{title}</h1>
        {children}
      </div>
    </main>
  );
}

function Setup({ onDone }: { onDone: () => void }) {
  const [form, setForm] = useState({ code: "", serverName: "", password: "", again: "" });
  const [act, error, busy] = useAction(onDone);
  const mismatch = form.again !== "" && form.password !== form.again;
  const set = (key: keyof typeof form) => (event: Event) => setForm({ ...form, [key]: (event.currentTarget as HTMLInputElement).value });
  return (
    <Gate title="Set up your voice server">
      <p class="muted">The setup code was printed in the server's log when it first started. You can print it again with <code>invid-voice setup-code</code>.</p>
      <form class="stack" onSubmit={(event) => { event.preventDefault(); void act(() => api("/setup", { body: form })); }}>
        <Field label="Setup code"><input class="input" required autoComplete="off" value={form.code} onInput={set("code")} /></Field>
        <Field label="Server name" hint="Shown to everyone who connects."><input class="input" required maxLength={60} value={form.serverName} onInput={set("serverName")} /></Field>
        <Field label="Panel password" hint="At least 10 characters."><input class="input" type="password" required minLength={10} autoComplete="new-password" value={form.password} onInput={set("password")} /></Field>
        <Field label="Repeat password"><input class="input" type="password" required autoComplete="new-password" value={form.again} onInput={set("again")} /></Field>
        <Notice>{mismatch ? "The passwords don't match." : error}</Notice>
        <button class="button button--primary" disabled={busy || mismatch}>Finish setup</button>
      </form>
    </Gate>
  );
}

function Login({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [act, error, busy] = useAction(onDone);
  return (
    <Gate title="Invid Voice Server">
      <form class="stack" onSubmit={(event) => { event.preventDefault(); void act(() => api("/login", { body: { password } })); }}>
        <Field label="Panel password"><input class="input" type="password" required autoFocus autoComplete="current-password" value={password} onInput={(event) => setPassword(event.currentTarget.value)} /></Field>
        <Notice>{error}</Notice>
        <button class="button button--primary" disabled={busy}>Sign in</button>
      </form>
    </Gate>
  );
}

function Dashboard({ version, onSignedOut }: { version: string; onSignedOut: () => void }) {
  const [tab, setTab] = useState<Tab>("Overview");
  return (
    <div class="shell">
      <header class="topbar">
        <img src={logo} alt="" width="28" height="28" />
        <strong>Invid Voice Server</strong>
        <span class="muted">v{version}</span>
        <nav aria-label="Sections">
          {TABS.map((name) => (
            <button key={name} class={`tab${tab === name ? " is-active" : ""}`} aria-current={tab === name ? "page" : undefined} onClick={() => setTab(name)}>{name}</button>
          ))}
        </nav>
        <button class="button button--ghost button--sm" onClick={() => void api("/logout", { method: "POST", body: {} }).finally(onSignedOut)}>Sign out</button>
      </header>
      <main class="page">
        {tab === "Overview" && <OverviewTab onSignedOut={onSignedOut} />}
        {tab === "Channels" && <ChannelsTab onSignedOut={onSignedOut} />}
        {tab === "People" && <PeopleTab onSignedOut={onSignedOut} />}
        {tab === "Emoji" && <EmojiTab onSignedOut={onSignedOut} />}
        {tab === "Privilege keys" && <KeysTab onSignedOut={onSignedOut} />}
        {tab === "Settings" && <SettingsTab onSignedOut={onSignedOut} />}
        {tab === "Logs" && <LogsTab onSignedOut={onSignedOut} />}
      </main>
    </div>
  );
}

interface TabProps {
  onSignedOut: () => void;
}

const VOICE_LABEL = { running: "Running", starting: "Starting", stopped: "Stopped", failed: "Failed, retrying" };

function OverviewTab({ onSignedOut }: TabProps) {
  const [data, loadError, refresh] = usePolled(() => api<Overview>("/overview"), onSignedOut);
  const [channels] = usePolled(() => api<{ channels: Channel[] }>("/channels"), onSignedOut);
  const [act, error, busy] = useAction(refresh);
  if (!data) return <Notice>{loadError}</Notice>;
  const { voice, tls, connect } = data;
  const voiceAction = (action: "start" | "stop" | "restart") => act(() => api("/voice", { body: { action } }));
  const host = connect.domain || connect.addresses[0] || "your-server-address";
  const address = connect.port === 9987 ? host : `${host}:${connect.port}`;
  const channelName = (id: string | null) => channels?.channels.find((channel) => channel.id === id)?.name ?? "Not in a channel";

  return (
    <>
      <Notice>{loadError || error}</Notice>
      <Card
        title="Voice service"
        actions={(
          <div class="row">
            <button class="button button--primary button--sm" disabled={busy || voice.state === "running" || voice.state === "starting"} onClick={() => void voiceAction("start")}>Start</button>
            <button class="button button--sm" disabled={busy || voice.state === "stopped"} onClick={() => { if (confirm("Stop voice? Everyone is dropped from their channel. Text keeps working.")) void voiceAction("stop"); }}>Stop</button>
            <button class="button button--sm" disabled={busy || voice.state === "stopped"} onClick={() => { if (confirm("Restart voice? Everyone is dropped from their channel for a moment.")) void voiceAction("restart"); }}>Restart</button>
          </div>
        )}
      >
        <p><span class={`status status--${voice.state}`}>{VOICE_LABEL[voice.state]}</span>{voice.state === "running" && <span class="muted"> since {when(voice.startedAt)}</span>}</p>
        {voice.lastError && <Notice>{voice.lastError}</Notice>}
      </Card>

      <div class="grid">
        <Card title="How people connect">
          <p>In Invid Desktop, choose <strong>Connections</strong>, then <strong>Connect</strong>, and enter:</p>
          <p class="copy">{address}</p>
          {tls.mode === "self-signed" && (
            <>
              <p class="muted">The app asks people to confirm this certificate fingerprint the first time they connect:</p>
              <p class="copy copy--sm">{tls.fingerprint}</p>
            </>
          )}
          {tls.mode !== "self-signed" && <p class="muted">Certificate valid until {when(tls.expiresAt)}.</p>}
          {tls.problem && <Notice tone="warn">Certificate problem: {tls.problem}{tls.mode === "self-signed" && " The self-signed certificate is in use."}</Notice>}
        </Card>
        <Card title="Server">
          <dl class="facts">
            <dt>Name</dt><dd>{data.server.name}</dd>
            <dt>Online</dt><dd>{data.online.length}</dd>
            <dt>Channels</dt><dd>{data.counts.channels}</dd>
            <dt>People seen</dt><dd>{data.counts.members}</dd>
            <dt>Admins</dt><dd>{data.counts.admins}</dd>
            <dt>Bans</dt><dd>{data.counts.bans}</dd>
          </dl>
        </Card>
      </div>

      {data.initialKey && (
        <Card title="Become an admin">
          <p>Connect with the app, right-click the server name, choose <strong>Use privilege key</strong> and enter this key. It works once.</p>
          <p class="copy">{data.initialKey}</p>
        </Card>
      )}

      <Card title={`Online now (${data.online.length})`}>
        {data.online.length === 0 ? <p class="muted">Nobody is connected.</p> : (
          <table class="table">
            <thead><tr><th>Name</th><th>Channel</th><th>State</th></tr></thead>
            <tbody>
              {data.online.map((person) => (
                <tr key={person.id}>
                  <td>{person.username}{person.admin && <span class="badge">Admin</span>}</td>
                  <td>{channelName(person.channelId)}</td>
                  <td class="muted">{[person.serverMuted && "Server muted", person.muted && "Muted", person.deafened && "Deafened"].filter(Boolean).join(", ") || "Listening"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}

function ChannelsTab({ onSignedOut }: TabProps) {
  const [data, loadError, refresh] = usePolled(() => api<{ channels: Channel[]; bitrates: { min: number; max: number; default: number } }>("/channels"), onSignedOut);
  const [act, error, busy] = useAction(refresh);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<Channel["kind"]>("voice");
  const [editing, setEditing] = useState<Channel | null>(null);
  if (!data) return <Notice>{loadError}</Notice>;
  const { channels, bitrates } = data;
  const move = (index: number, by: number) => {
    const ids = channels.map((channel) => channel.id);
    [ids[index], ids[index + by]] = [ids[index + by], ids[index]];
    void act(() => api("/channels/order", { body: { ids } }));
  };

  return (
    <>
      <Notice>{loadError || error}</Notice>
      <Card title="Channels">
        <p class="muted">A voice channel is a room people join to talk, with its own text chat. A text channel is chat only. People land in the default channel, always a voice one, when they connect. A channel's kind can't be changed later.</p>
        <table class="table">
          <thead><tr><th>Name</th><th>Topic</th><th>Quality</th><th>Screen sharing</th><th /></tr></thead>
          <tbody>
            {channels.map((channel, index) => (
              <tr key={channel.id}>
                <td><KindIcon kind={channel.kind} />{channel.name}{channel.isDefault && <span class="badge">Default</span>}</td>
                <td class="muted">{channel.topic || "None"}</td>
                <td class={channel.kind === "text" ? "muted" : undefined}>{channel.kind === "text" ? "Text only" : `${channel.bitrate / 1000} kbps Opus`}</td>
                <td class={channel.kind === "text" ? "muted" : undefined}>{channel.kind === "text" ? "None" : channel.screenshare ? "Allowed, up to 1080p" : "Off"}</td>
                <td class="table__actions">
                  <button class="button button--ghost button--sm" aria-label={`Move ${channel.name} up`} disabled={busy || index === 0} onClick={() => move(index, -1)}>Up</button>
                  <button class="button button--ghost button--sm" aria-label={`Move ${channel.name} down`} disabled={busy || index === channels.length - 1} onClick={() => move(index, 1)}>Down</button>
                  <button class="button button--sm" onClick={() => setEditing(channel)}>Edit</button>
                  <button
                    class="button button--sm is-danger"
                    disabled={busy || channel.isDefault}
                    title={channel.isDefault ? "Make another channel the default first" : undefined}
                    onClick={() => { if (confirm(`Delete ${channel.name} and its text history?`)) void act(() => api(`/channels/${channel.id}`, { method: "DELETE" })); }}
                  >Delete</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <form class="row" onSubmit={(event) => { event.preventDefault(); void act(() => api("/channels", { body: { name, kind } })).then((ok) => ok && setName("")); }}>
          <input class="input" placeholder="New channel name" aria-label="New channel name" required maxLength={40} value={name} onInput={(event) => setName(event.currentTarget.value)} />
          <label class="check"><input type="radio" name="kind" checked={kind === "voice"} onChange={() => setKind("voice")} /> <KindIcon kind="voice" />Voice</label>
          <label class="check"><input type="radio" name="kind" checked={kind === "text"} onChange={() => setKind("text")} /> <KindIcon kind="text" />Text</label>
          <button class="button button--primary" disabled={busy}>Add channel</button>
        </form>
      </Card>
      {editing && (
        <ChannelEditor
          channel={editing}
          bitrates={bitrates}
          onClose={() => setEditing(null)}
          onSave={(change) => act(() => api(`/channels/${editing.id}`, { method: "PATCH", body: change })).then((ok) => { if (ok) setEditing(null); })}
        />
      )}
    </>
  );
}

/** `#` for a text channel, a speaker for a voice one, as the app shows them. */
function KindIcon({ kind }: { kind: Channel["kind"] }) {
  if (kind === "text") return <span class="kind-icon" title="Text channel" aria-label="Text channel">#</span>;
  return (
    <span class="kind-icon" title="Voice channel" aria-label="Voice channel">
      <svg viewBox="0 0 24 24" width="14" height="14" aria-hidden="true"><path fill="currentColor" d="M3 9v6h4l5 5V4L7 9H3zm13.5 3A4.5 4.5 0 0 0 14 7.97v8.05c1.48-.73 2.5-2.25 2.5-4.02zM14 3.23v2.06c2.89.86 5 3.54 5 6.71s-2.11 5.85-5 6.71v2.06c4.01-.91 7-4.49 7-8.77s-2.99-7.86-7-8.77z" /></svg>
    </span>
  );
}

function ChannelEditor({ channel, bitrates, onClose, onSave }: {
  channel: Channel;
  bitrates: { min: number; max: number };
  onClose: () => void;
  onSave: (change: object) => void;
}) {
  const [form, setForm] = useState({ name: channel.name, topic: channel.topic, kbps: channel.bitrate / 1000, screenshare: channel.screenshare, isDefault: channel.isDefault });
  // Bitrate, screen sharing and being the default only mean something where people talk.
  const voice = channel.kind === "voice";
  return (
    <div class="dialog-back" role="dialog" aria-modal="true" aria-label={`Edit ${channel.name}`} onClick={(event) => { if (event.target === event.currentTarget) onClose(); }} onKeyDown={(event) => { if (event.key === "Escape") onClose(); }}>
      <form class="dialog stack" onSubmit={(event) => { event.preventDefault(); onSave({ name: form.name, topic: form.topic, ...(voice && { bitrate: form.kbps * 1000, screenshare: form.screenshare }), ...(form.isDefault && !channel.isDefault && { isDefault: true }) }); }}>
        <h2>Edit {voice ? "voice" : "text"} channel</h2>
        <Field label="Name"><input class="input" required maxLength={40} value={form.name} onInput={(event) => setForm({ ...form, name: event.currentTarget.value })} /></Field>
        <Field label="Topic"><input class="input" maxLength={200} value={form.topic} onInput={(event) => setForm({ ...form, topic: event.currentTarget.value })} /></Field>
        {voice && (
          <>
            <Field label={`Voice quality: ${form.kbps} kbps`} hint="Opus. 64 kbps suits speech; higher uses more bandwidth per person.">
              <input type="range" min={bitrates.min / 1000} max={bitrates.max / 1000} step={8} value={form.kbps} onInput={(event) => setForm({ ...form, kbps: Number(event.currentTarget.value) })} />
            </Field>
            <label class="check"><input type="checkbox" checked={form.screenshare} onChange={(event) => setForm({ ...form, screenshare: event.currentTarget.checked })} /> Allow screen sharing (up to 1080p)</label>
            <label class="check"><input type="checkbox" checked={form.isDefault} disabled={channel.isDefault} onChange={(event) => setForm({ ...form, isDefault: event.currentTarget.checked })} /> Default channel</label>
          </>
        )}
        <div class="row row--end">
          <button type="button" class="button button--ghost" onClick={onClose}>Cancel</button>
          <button class="button button--primary">Save</button>
        </div>
      </form>
    </div>
  );
}

function PeopleTab({ onSignedOut }: TabProps) {
  const [data, loadError, refresh] = usePolled(() => api<{ members: Member[] }>("/members"), onSignedOut);
  const [bans, , refreshBans] = usePolled(() => api<{ bans: Ban[] }>("/bans"), onSignedOut);
  const [act, error, busy] = useAction(() => { refresh(); refreshBans(); });
  if (!data) return <Notice>{loadError}</Notice>;
  const post = (member: Member, action: string, body: object = {}) => act(() => api(`/members/${member.id}/${action}`, { body }));

  return (
    <>
      <Notice>{loadError || error}</Notice>
      <Card title="People">
        <p class="muted">Everyone who has connected. Names come from their Invid account.</p>
        {data.members.length === 0 ? <p class="muted">Nobody has connected yet.</p> : (
          <table class="table">
            <thead><tr><th>Name</th><th>Last seen</th><th /></tr></thead>
            <tbody>
              {data.members.map((member) => (
                <tr key={member.id}>
                  <td>
                    {member.username}
                    {member.admin && <span class="badge">Admin</span>}
                    {member.serverMuted && <span class="badge badge--warn">Server muted</span>}
                  </td>
                  <td class="muted">{member.online ? <span class="status status--running">Online</span> : when(member.lastSeen)}</td>
                  <td class="table__actions">
                    <button class="button button--sm" disabled={busy} onClick={() => void post(member, "admin", { admin: !member.admin })}>{member.admin ? "Remove admin" : "Make admin"}</button>
                    <button class="button button--sm" disabled={busy} onClick={() => void post(member, "mute", { muted: !member.serverMuted })}>{member.serverMuted ? "Unmute" : "Server mute"}</button>
                    <button class="button button--sm" disabled={busy || !member.online} onClick={() => { const reason = prompt(`Kick ${member.username}? Reason (optional):`); if (reason !== null) void post(member, "kick", { reason }); }}>Kick</button>
                    <button class="button button--sm is-danger" disabled={busy} onClick={() => { const reason = prompt(`Ban ${member.username}? Reason (optional):`); if (reason !== null) void post(member, "ban", { reason }); }}>Ban</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="Bans">
        {!bans?.bans.length ? <p class="muted">Nobody is banned.</p> : (
          <table class="table">
            <thead><tr><th>Name</th><th>Reason</th><th>By</th><th>When</th><th /></tr></thead>
            <tbody>
              {bans.bans.map((ban) => (
                <tr key={ban.memberId}>
                  <td>{ban.username}</td>
                  <td class="muted">{ban.reason || "None given"}</td>
                  <td class="muted">{ban.bannedBy}</td>
                  <td class="muted">{when(ban.createdAt)}</td>
                  <td class="table__actions"><button class="button button--sm" disabled={busy} onClick={() => void act(() => api(`/bans/${ban.memberId}`, { method: "DELETE" }))}>Unban</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}

const EMOJI_NAME = /^[a-z0-9_]{2,32}$/;

function EmojiTab({ onSignedOut }: TabProps) {
  const [data, loadError, refresh] = usePolled(() => api<{ emojis: Emoji[] }>("/emojis"), onSignedOut);
  const [act, error, busy] = useAction(refresh);
  const [name, setName] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const picker = useRef<HTMLInputElement>(null);
  if (!data) return <Notice>{loadError}</Notice>;

  async function add() {
    if (!file) throw new Error("Choose an image.");
    const bytes = new Uint8Array(await file.arrayBuffer());
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    await api("/emojis", { body: { name, data: btoa(binary) } });
    setName("");
    setFile(null);
    if (picker.current) picker.current.value = "";
  }

  const clean = name.trim().toLowerCase().replace(/^:|:$/g, "");
  return (
    <>
      <Notice>{loadError || error}</Notice>
      <Card title="Custom emoji">
        <p class="muted">Everyone on the server can use these in chat by typing the shortcut between colons, such as <code>:gg:</code>, or from the app's emoji picker. Images up to 256 KB; square ones look best.</p>
        <form class="row" onSubmit={(event) => { event.preventDefault(); void act(add); }}>
          <input
            class="input"
            placeholder="Shortcut, such as gg"
            aria-label="Shortcut"
            maxLength={34}
            value={name}
            onInput={(event) => setName(event.currentTarget.value)}
          />
          <input
            ref={picker}
            class="input"
            type="file"
            accept="image/png,image/gif,image/webp,image/jpeg"
            aria-label="Emoji image"
            onChange={(event) => {
              const chosen = event.currentTarget.files?.[0] ?? null;
              setFile(chosen);
              if (chosen && !name) setName(chosen.name.replace(/\.[^.]+$/, "").toLowerCase().replace(/[^a-z0-9_]+/g, "_").slice(0, 32));
            }}
          />
          <button class="button button--primary" disabled={busy || !file || !EMOJI_NAME.test(clean)}>Add emoji</button>
        </form>
        {clean && !EMOJI_NAME.test(clean) && <p class="muted">A shortcut is 2 to 32 lowercase letters, numbers or underscores.</p>}
        {data.emojis.length === 0 ? <p class="muted">No custom emoji yet.</p> : (
          <table class="table">
            <thead><tr><th>Emoji</th><th>Shortcut</th><th>Size</th><th /></tr></thead>
            <tbody>
              {data.emojis.map((emoji) => (
                <tr key={emoji.id}>
                  <td><img class="emoji-preview" src={`/api/emojis/${emoji.id}`} alt={`:${emoji.name}:`} width="32" height="32" /></td>
                  <td><code>:{emoji.name}:</code></td>
                  <td class="muted">{Math.ceil(emoji.size / 1024)} KB</td>
                  <td class="table__actions"><button class="button button--sm is-danger" disabled={busy} onClick={() => void act(() => api(`/emojis/${emoji.id}`, { method: "DELETE" }))}>Remove</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}

function KeysTab({ onSignedOut }: TabProps) {
  const [data, loadError, refresh] = usePolled(() => api<{ keys: PrivilegeKey[] }>("/keys"), onSignedOut);
  const [act, error, busy] = useAction(refresh);
  const [label, setLabel] = useState("");
  const [made, setMade] = useState("");
  if (!data) return <Notice>{loadError}</Notice>;
  return (
    <>
      <Notice>{loadError || error}</Notice>
      <Card title="Privilege keys">
        <p class="muted">A privilege key makes whoever enters it in the app an admin. Each key works once.</p>
        <form class="row" onSubmit={(event) => { event.preventDefault(); void act(async () => { setMade((await api<{ key: string }>("/keys", { body: { label } })).key); setLabel(""); }); }}>
          <input class="input" placeholder="Who is it for? (optional)" aria-label="Label" maxLength={60} value={label} onInput={(event) => setLabel(event.currentTarget.value)} />
          <button class="button button--primary" disabled={busy}>Create key</button>
        </form>
        {made && (
          <>
            <Notice tone="info">Copy this key now. It is not shown again.</Notice>
            <p class="copy">{made}</p>
          </>
        )}
        {data.keys.length > 0 && (
          <table class="table">
            <thead><tr><th>Label</th><th>Created</th><th>Used</th><th /></tr></thead>
            <tbody>
              {data.keys.map((key) => (
                <tr key={key.id}>
                  <td>{key.label || "No label"}</td>
                  <td class="muted">{when(key.createdAt)}</td>
                  <td class="muted">{key.usedAt ? `${key.usedBy}, ${when(key.usedAt)}` : "Not yet"}</td>
                  <td class="table__actions">{!key.usedAt && <button class="button button--sm is-danger" disabled={busy} onClick={() => void act(() => api(`/keys/${key.id}`, { method: "DELETE" }))}>Revoke</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}

function SettingsTab({ onSignedOut }: TabProps) {
  const [form, setForm] = useState<Settings | null>(null);
  const [serverPassword, setServerPassword] = useState("");
  const [panelPassword, setPanelPassword] = useState("");
  const [error, setError] = useState("");
  const [saved, setSaved] = useState<"" | "saved" | "restart" | "restarting">("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<{ settings: Settings }>("/settings").then((data) => setForm(data.settings), (failure) => {
      if (failure instanceof ApiError && failure.status === 401) onSignedOut();
      else setError(message(failure));
    });
  }, []);
  if (!form) return <Notice>{error}</Notice>;

  const text = (key: keyof Settings) => ({
    value: String(form[key]),
    onInput: (event: Event) => setForm({ ...form, [key]: (event.currentTarget as HTMLInputElement).value }),
  });

  async function save(extra: object = {}) {
    setBusy(true);
    setError("");
    try {
      const body = {
        ...form,
        hasServerPassword: undefined,
        ...(serverPassword && { serverPassword }),
        ...(panelPassword && { panelPassword }),
        ...extra,
      };
      const result = await api<{ settings: Settings; restartNeeded: boolean }>("/settings", { method: "PUT", body });
      setForm(result.settings);
      setServerPassword("");
      setPanelPassword("");
      setSaved(result.restartNeeded ? "restart" : "saved");
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  async function restart() {
    if (!confirm("Restart the server? Everyone is disconnected for a few seconds.")) return;
    await api("/restart", { body: {} }).catch(() => undefined);
    setSaved("restarting");
    // The panel may come back on another port or over TLS.
    setTimeout(() => location.reload(), 4000);
  }

  return (
    <form class="stack" onSubmit={(event) => { event.preventDefault(); void save(); }}>
      <Card title="Server">
        <div class="grid">
          <Field label="Server name"><input class="input" required maxLength={60} {...text("serverName")} /></Field>
          <Field label="User limit"><input class="input" type="number" min={1} max={1000} required {...text("maxUsers")} /></Field>
        </div>
        <div class="grid">
          <Field label="Server password" hint={form.hasServerPassword ? "A password is set. Type a new one to change it." : "Leave empty to let any Invid account connect."}>
            <input class="input" type="password" autoComplete="new-password" maxLength={128} value={serverPassword} onInput={(event) => setServerPassword(event.currentTarget.value)} />
          </Field>
          <Field label="Panel password" hint="Type a new one to change it. At least 10 characters.">
            <input class="input" type="password" autoComplete="new-password" minLength={10} maxLength={128} value={panelPassword} onInput={(event) => setPanelPassword(event.currentTarget.value)} />
          </Field>
        </div>
        {form.hasServerPassword && <button type="button" class="button button--sm" disabled={busy} onClick={() => void save({ serverPassword: null })}>Remove server password</button>}
      </Card>

      <Card title="Chat uploads">
        <p class="muted">The largest image, video and sound people can send in a channel's chat. 0 refuses that kind. They count towards the storage limit below.</p>
        <div class="grid">
          <Field label="Images (MB)" hint="PNG, JPEG, GIF and WebP.">
            <input class="input" type="number" min={0} max={4096} required {...text("maxImageMb")} />
          </Field>
          <Field label="Video (MB)" hint="MP4 and WebM.">
            <input class="input" type="number" min={0} max={4096} required {...text("maxVideoMb")} />
          </Field>
          <Field label="Sound (MB)" hint="MP3, Ogg, WAV, WebM and M4A.">
            <input class="input" type="number" min={0} max={4096} required {...text("maxAudioMb")} />
          </Field>
        </div>
      </Card>

      <Card title="Channel files">
        <div class="grid">
          <Field label="Largest file (MB)" hint="People can keep files in each channel. 0 switches file transfer off.">
            <input class="input" type="number" min={0} max={4096} required {...text("maxFileMb")} />
          </Field>
          <Field label="Storage for all files (MB)" hint="Uploads are refused once the server holds this much.">
            <input class="input" type="number" min={1} required {...text("filesQuotaMb")} />
          </Field>
        </div>
      </Card>

      <Card title="Encryption">
        <p class="muted">Voice, text and files are encrypted end to end by the apps. Someone new to a channel gets the keys to its history from another member who is online.</p>
        <label class="check">
          <input type="checkbox" checked={form.historyEscrow} onChange={(event) => setForm({ ...form, historyEscrow: event.currentTarget.checked })} /> Let newcomers read history straight away
        </label>
        <p class="muted">The server then keeps a key that can read text history, so you (or anyone who gets this server's data) could read it. Voice stays private. Turning this off deletes that key.</p>
      </Card>

      <Card title="Network">
        <p class="muted">Changes here take effect after a restart. Open the app port (TCP) and both media ports in your firewall.</p>
        <div class="grid grid--3">
          <Field label="App port (TCP)"><input class="input" type="number" min={1} max={65535} required {...text("clientPort")} /></Field>
          <Field label="Media port (UDP)"><input class="input" type="number" min={1} max={65535} required {...text("rtcUdpPort")} /></Field>
          <Field label="Media fallback port (TCP)"><input class="input" type="number" min={1} max={65535} required {...text("rtcTcpPort")} /></Field>
        </div>
        <Field label="Public IP address" hint="The address media is sent to. Leave empty to detect it; set it if people can connect but hear nothing.">
          <input class="input" placeholder="Detected automatically" {...text("publicIp")} />
        </Field>
      </Card>

      <Card title="Certificate">
        <Field label="How the server proves who it is">
          <select class="input" value={form.tlsMode} onChange={(event) => setForm({ ...form, tlsMode: event.currentTarget.value })}>
            <option value="self-signed">Self-signed: people connect by IP address and confirm a fingerprint once</option>
            <option value="acme">Let's Encrypt: for a domain name, needs port 80 open</option>
            <option value="files">My own certificate files</option>
          </select>
        </Field>
        {form.tlsMode !== "self-signed" && <Field label="Domain"><input class="input" placeholder="voice.example.com" required={form.tlsMode === "acme"} {...text("domain")} /></Field>}
        {form.tlsMode === "acme" && <Field label="Email for expiry notices (optional)"><input class="input" type="email" {...text("acmeEmail")} /></Field>}
        {form.tlsMode === "files" && (
          <div class="grid">
            <Field label="Certificate file (PEM, full chain)"><input class="input" required {...text("certFile")} /></Field>
            <Field label="Private key file (PEM)"><input class="input" required {...text("keyFile")} /></Field>
          </div>
        )}
      </Card>

      <Card title="Web panel">
        <div class="grid">
          <Field label="Listen address" hint="127.0.0.1 keeps the panel to this machine. 0.0.0.0 opens it to the network, over TLS.">
            <input class="input" required {...text("panelHost")} />
          </Field>
          <Field label="Panel port"><input class="input" type="number" min={1} max={65535} required {...text("panelPort")} /></Field>
        </div>
      </Card>

      <Notice>{error}</Notice>
      {saved === "saved" && <Notice tone="info">Saved.</Notice>}
      {saved === "restart" && <Notice tone="warn">Saved. Restart the server to apply the network, certificate or panel changes.</Notice>}
      {saved === "restarting" && <Notice tone="info">Restarting. This page reloads in a few seconds; if the panel moved, open its new address.</Notice>}
      <div class="row">
        <button class="button button--primary" disabled={busy}>Save settings</button>
        <button type="button" class="button" disabled={busy} onClick={() => void restart()}>Restart server</button>
      </div>
    </form>
  );
}

function LogsTab({ onSignedOut }: TabProps) {
  const [logs, loadError] = usePolled(() => api<{ lines: LogLine[] }>("/logs"), onSignedOut);
  const [audit] = usePolled(() => api<{ entries: AuditEntry[] }>("/audit"), onSignedOut);
  return (
    <>
      <Notice>{loadError}</Notice>
      <Card title="Server log">
        <pre class="log" tabIndex={0}>
          {logs?.lines.map((line) => (
            <span key={`${line.at}${line.text}`} class={`log__${line.level}`}>{new Date(line.at).toLocaleTimeString()} [{line.source}] {line.text}{"\n"}</span>
          ))}
        </pre>
      </Card>
      <Card title="Admin actions">
        {!audit?.entries.length ? <p class="muted">Nothing yet.</p> : (
          <table class="table">
            <thead><tr><th>When</th><th>Who</th><th>Action</th><th>Detail</th></tr></thead>
            <tbody>
              {audit.entries.map((entry) => (
                <tr key={entry.id}><td class="muted">{when(entry.at)}</td><td>{entry.actor}</td><td>{entry.action}</td><td class="muted">{entry.detail}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}
