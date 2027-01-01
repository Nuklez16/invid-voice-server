import { Fragment, type ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import {
  api,
  ApiError,
  type AuditEntry,
  type Ban,
  type Category,
  type Channel,
  type Emoji,
  type Invite,
  type LogLine,
  type Member,
  type Override,
  type Overview,
  type PermissionKeys,
  type PrivilegeKey,
  type Role,
  type ServiceInfo,
  type UpdateInfo,
  type Settings,
  type Bot,
  type Webhook,
} from "./api";
import { guessAddress, inviteLink, isLocal, linkAddress } from "./link";
import logo from "./logo.svg";

const POLL_MS = 4000;
const TABS = ["Overview", "Channels", "Roles", "People", "Emoji", "Privilege keys", "Settings", "Logs"] as const;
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
        {tab === "Roles" && <RolesTab onSignedOut={onSignedOut} />}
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
  // Not where the panel was opened: that can be a tunnel or a proxy.
  const address = guessAddress(connect, "") || "your-server-address";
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
                  <td><MemberName member={person} />{person.kind === "bot" && <span class="badge">Bot</span>}{person.admin && <span class="badge">Admin</span>}</td>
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

interface ChannelsData {
  channels: Channel[];
  bitrates: { min: number; max: number; default: number };
  limits: ChannelLimits;
}

interface ChannelLimits {
  description: number;
  userLimit: number;
}

interface CategoriesData {
  categories: Category[];
  icons: string[];
}

function ChannelsTab({ onSignedOut }: TabProps) {
  const [data, loadError, refresh] = usePolled(() => api<ChannelsData>("/channels"), onSignedOut);
  const [categoryData, , refreshCategories] = usePolled(() => api<CategoriesData>("/categories"), onSignedOut);
  const [act, error, busy] = useAction(() => { refresh(); refreshCategories(); });
  const blank = { name: "", kind: "voice" as Channel["kind"], audioMode: "voice" as Channel["audioMode"], categoryId: "", userLimit: 0, description: "" };
  const [form, setForm] = useState(blank);
  const [editing, setEditing] = useState<Channel | null>(null);
  if (!data) return <Notice>{loadError}</Notice>;
  const { channels, bitrates, limits } = data;
  const categories = categoryData?.categories ?? [];
  // Without a default, a new voice channel becomes it, and the default has no user limit.
  const hasDefault = channels.some((channel) => channel.isDefault);
  const categoryName = (id: string | null) => categories.find((category) => category.id === id)?.name ?? "None";
  const move = (index: number, by: number) => {
    const ids = channels.map((channel) => channel.id);
    [ids[index], ids[index + by]] = [ids[index + by], ids[index]];
    void act(() => api("/channels/order", { body: { ids } }));
  };
  const add = () => api("/channels", {
    body: {
      name: form.name,
      kind: form.kind,
      categoryId: form.categoryId || null,
      description: form.description,
      ...(form.kind === "voice" && { audioMode: form.audioMode }),
      ...(form.kind === "voice" && hasDefault && { userLimit: form.userLimit }),
    },
  });

  return (
    <>
      <Notice>{loadError || error}</Notice>
      <Card title="Channels">
        <p class="muted">A voice channel is a room people join to talk, with its own text chat. A text channel is chat only. People land in the default channel, always a voice one, when they connect. A channel's kind can't be changed later.</p>
        <table class="table">
          <thead><tr><th>Name</th><th>Category</th><th>Topic</th><th>Quality</th><th>User limit</th><th>Screen sharing</th><th /></tr></thead>
          <tbody>
            {channels.map((channel, index) => (
              <tr key={channel.id}>
                <td><KindIcon kind={channel.kind} />{channel.name}{channel.isDefault && <span class="badge">Default</span>}{channel.isAfk && <span class="badge" title={`People idle for ${channel.afkMinutes} minutes are moved here`}>AFK</span>}{channel.hasPassword && <span class="badge">Password</span>}</td>
                <td class={channel.categoryId ? undefined : "muted"}>{categoryName(channel.categoryId)}</td>
                <td class="muted">{channel.topic || "None"}</td>
                <td class={channel.kind === "text" ? "muted" : undefined}>{channel.kind === "text" ? "Text only" : `${channel.audioMode === "music" ? "Music" : "Voice"} · ${channel.bitrate / 1000} kbps Opus`}</td>
                <td class={channel.userLimit ? undefined : "muted"}>{channel.userLimit ? `${channel.userLimit} people` : "None"}</td>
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
        <form class="stack" onSubmit={(event) => { event.preventDefault(); void act(add).then((ok) => ok && setForm(blank)); }}>
          <div class="row">
            <input class="input" placeholder="New channel name" aria-label="New channel name" required maxLength={40} value={form.name} onInput={(event) => setForm({ ...form, name: event.currentTarget.value })} />
            <label class="check"><input type="radio" name="kind" checked={form.kind === "voice"} onChange={() => setForm({ ...form, kind: "voice" })} /> <KindIcon kind="voice" />Voice</label>
            <label class="check"><input type="radio" name="kind" checked={form.kind === "text"} onChange={() => setForm({ ...form, kind: "text" })} /> <KindIcon kind="text" />Text</label>
          </div>
          <div class="grid">
            {form.kind === "voice" && <Field label="Audio mode"><select class="input" value={form.audioMode} onChange={(event) => setForm({ ...form, audioMode: event.currentTarget.value as Channel["audioMode"] })}><option value="voice">Voice (mono)</option><option value="music">Music (stereo)</option></select></Field>}
            <Field label="Category">
              <CategorySelect categories={categories} value={form.categoryId} onChange={(categoryId) => setForm({ ...form, categoryId })} />
            </Field>
            {form.kind === "voice" && hasDefault && (
              <Field label="User limit" hint="The most people in it at once. 0 is no limit.">
                <input class="input" type="number" min={0} max={limits.userLimit} step={1} required value={form.userLimit} onInput={(event) => setForm({ ...form, userLimit: Number(event.currentTarget.value) })} />
              </Field>
            )}
          </div>
          <Field label="Description" hint="Shown in the app's channel info. Optional.">
            <textarea class="input" rows={3} maxLength={limits.description} value={form.description} onInput={(event) => setForm({ ...form, description: event.currentTarget.value })} />
          </Field>
          <div class="row">
            <button class="button button--primary" disabled={busy}>Add channel</button>
          </div>
        </form>
      </Card>
      <CategoriesCard data={categoryData} busy={busy} act={act} />
      {editing && (
        <ChannelEditor
          channel={editing}
          bitrates={bitrates}
          limits={limits}
          categories={categories}
          onClose={() => setEditing(null)}
          onSave={(change) => act(() => api(`/channels/${editing.id}`, { method: "PATCH", body: change })).then((ok) => { if (ok) setEditing(null); })}
        />
      )}
    </>
  );
}

function CategorySelect({ categories, value, onChange }: { categories: Category[]; value: string; onChange: (id: string) => void }) {
  return (
    <select class="input" value={value} onChange={(event) => onChange(event.currentTarget.value)}>
      <option value="">None</option>
      {categories.map((category) => <option key={category.id} value={category.id}>{category.name}</option>)}
    </select>
  );
}

/** An icon's Material Symbols name, as words. */
const iconLabel = (icon: string) => icon.charAt(0).toUpperCase() + icon.slice(1).replace(/_/g, " ");

function IconSelect({ icons, value, label, onChange }: { icons: string[]; value: string; label: string; onChange: (icon: string) => void }) {
  return (
    <select class="input" aria-label={label} value={value} onChange={(event) => onChange(event.currentTarget.value)}>
      {icons.map((icon) => <option key={icon} value={icon}>{iconLabel(icon)}</option>)}
    </select>
  );
}

/** An image to upload (an emoji or an icon), as the base64 the server takes. */
async function base64(file: File): Promise<string> {
  let binary = "";
  for (const byte of new Uint8Array(await file.arrayBuffer())) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Headings the app groups channels under. Deleting one keeps its channels. */
function CategoriesCard({ data, busy, act }: { data: CategoriesData | null; busy: boolean; act: (work: () => Promise<unknown>) => Promise<boolean> }) {
  const [name, setName] = useState("");
  const [icon, setIcon] = useState("folder");
  if (!data) return null;
  return (
    <Card title="Categories">
      <p class="muted">The app lists channels under these headings, each with its icon. A custom icon (an image up to 256 KB; square ones look best) is shown instead, where the app supports it. Choose a channel's category when you edit it. Deleting a category keeps its channels.</p>
      {data.categories.length === 0 ? <p class="muted">No categories yet.</p> : (
        <table class="table">
          <thead><tr><th>Name</th><th>Icon</th><th>Custom icon</th><th /></tr></thead>
          <tbody>
            {data.categories.map((category) => <CategoryRow key={`${category.id}${category.name}${category.icon}`} category={category} icons={data.icons} busy={busy} act={act} />)}
          </tbody>
        </table>
      )}
      <form class="row" onSubmit={(event) => { event.preventDefault(); void act(() => api("/categories", { body: { name, icon } })).then((ok) => ok && setName("")); }}>
        <input class="input" placeholder="New category name" aria-label="New category name" required maxLength={40} value={name} onInput={(event) => setName(event.currentTarget.value)} />
        <div><IconSelect icons={data.icons} value={icon} label="New category icon" onChange={setIcon} /></div>
        <button class="button button--primary" disabled={busy}>Add category</button>
      </form>
    </Card>
  );
}

function CategoryRow({ category, icons, busy, act }: { category: Category; icons: string[]; busy: boolean; act: (work: () => Promise<unknown>) => Promise<boolean> }) {
  const [name, setName] = useState(category.name);
  const [icon, setIcon] = useState(category.icon);
  const picker = useRef<HTMLInputElement>(null);
  const changed = name.trim() !== category.name || icon !== category.icon;
  const imagePath = `/categories/${category.id}/image`;
  return (
    <tr>
      <td><input class="input" aria-label={`Name of ${category.name}`} required maxLength={40} value={name} onInput={(event) => setName(event.currentTarget.value)} /></td>
      <td><IconSelect icons={icons} value={icon} label={`Icon of ${category.name}`} onChange={setIcon} /></td>
      <td>
        <div class="row">
          {category.image
            ? <img class="emoji-preview" src={category.image} alt={`Custom icon of ${category.name}`} width="32" height="32" />
            : <span class="muted">None</span>}
          <input
            ref={picker}
            type="file"
            hidden
            accept="image/png,image/gif,image/webp,image/jpeg"
            aria-label={`Custom icon image for ${category.name}`}
            onChange={(event) => {
              const chosen = event.currentTarget.files?.[0];
              event.currentTarget.value = "";
              if (chosen) void act(async () => api(imagePath, { method: "PUT", body: { data: await base64(chosen) } }));
            }}
          />
          <button type="button" class="button button--sm" disabled={busy} aria-label={`${category.image ? "Replace" : "Upload"} the custom icon of ${category.name}`} onClick={() => picker.current?.click()}>
            {category.image ? "Replace" : "Upload"}
          </button>
          {category.image && (
            <button type="button" class="button button--sm" disabled={busy} aria-label={`Remove the custom icon of ${category.name}`} onClick={() => void act(() => api(imagePath, { method: "DELETE" }))}>Remove</button>
          )}
        </div>
      </td>
      <td class="table__actions">
        <button class="button button--sm" disabled={busy || !changed || !name.trim()} onClick={() => void act(() => api(`/categories/${category.id}`, { method: "PATCH", body: { name, icon } }))}>Save</button>
        <button class="button button--sm is-danger" disabled={busy} onClick={() => { if (confirm(`Delete the ${category.name} category? Its channels stay, without a category.`)) void act(() => api(`/categories/${category.id}`, { method: "DELETE" })); }}>Delete</button>
      </td>
    </tr>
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

function ChannelEditor({ channel, bitrates, limits, categories, onClose, onSave }: {
  channel: Channel;
  bitrates: { min: number; max: number };
  limits: ChannelLimits;
  categories: Category[];
  onClose: () => void;
  onSave: (change: object) => void;
}) {
  const [form, setForm] = useState({
    name: channel.name, topic: channel.topic, kbps: channel.bitrate / 1000, screenshare: channel.screenshare, isDefault: channel.isDefault, slowmode: channel.slowmode,
    categoryId: channel.categoryId ?? "", description: channel.description, userLimit: channel.userLimit, audioMode: channel.audioMode ?? "voice",
    password: "", removePassword: false,
  });
  // Sent only when changed: a new password, or null to remove it. The
  // default channel has none, as it has no user limit.
  const password = form.removePassword || (form.isDefault && channel.hasPassword) ? { password: null }
    : form.password && !form.isDefault ? { password: form.password } : {};
  // Bitrate, screen sharing and being the default only mean something where people talk.
  const voice = channel.kind === "voice";
  return (
    <div class="dialog-back" role="dialog" aria-modal="true" aria-label={`Edit ${channel.name}`} onClick={(event) => { if (event.target === event.currentTarget) onClose(); }} onKeyDown={(event) => { if (event.key === "Escape") onClose(); }}>
      <form class="dialog dialog--wide stack" onSubmit={(event) => { event.preventDefault(); onSave({ name: form.name, topic: form.topic, slowmode: form.slowmode, categoryId: form.categoryId || null, description: form.description, ...(voice && { bitrate: form.kbps * 1000, audioMode: form.audioMode, screenshare: form.screenshare, userLimit: form.isDefault ? 0 : form.userLimit, ...password }), ...(form.isDefault && !channel.isDefault && { isDefault: true }) }); }}>
        <h2>Edit {voice ? "voice" : "text"} channel</h2>
        <Field label="Name"><input class="input" required maxLength={40} value={form.name} onInput={(event) => setForm({ ...form, name: event.currentTarget.value })} /></Field>
        <Field label="Topic"><input class="input" maxLength={200} value={form.topic} onInput={(event) => setForm({ ...form, topic: event.currentTarget.value })} /></Field>
        <Field label="Description" hint="Shown in the app's channel info. Line breaks are kept.">
          <textarea class="input" rows={4} maxLength={limits.description} value={form.description} onInput={(event) => setForm({ ...form, description: event.currentTarget.value })} />
        </Field>
        <Field label="Category">
          <CategorySelect categories={categories} value={form.categoryId} onChange={(categoryId) => setForm({ ...form, categoryId })} />
        </Field>
        <Field label="Slow mode" hint="How long each person waits between messages here, and in its threads. People with Bypass slow mode don't.">
          <select class="input" value={form.slowmode} onChange={(event) => setForm({ ...form, slowmode: Number(event.currentTarget.value) })}>
            {[...new Set([...SLOWMODES, form.slowmode])].sort((a, b) => a - b).map((seconds) => <option key={seconds} value={seconds}>{slowmodeLabel(seconds)}</option>)}
          </select>
        </Field>
        {voice && (
          <>
            <Field label="Audio mode" hint="Changes apply the next time each person joins. Older apps may not follow this setting."><select class="input" value={form.audioMode} onChange={(event) => setForm({ ...form, audioMode: event.currentTarget.value as Channel["audioMode"] })}><option value="voice">Voice (mono)</option><option value="music">Music (stereo)</option></select></Field>
            {/* Everyone lands in the default channel, so it never has a limit. */}
            {!form.isDefault && (
              <Field label="User limit" hint="The most people in it at once. 0 is no limit. People who can manage channels, and people moved in, still get in. Lowering it below how many are in now removes nobody; it only keeps newcomers out.">
                <input class="input" type="number" min={0} max={limits.userLimit} step={1} required value={form.userLimit} onInput={(event) => setForm({ ...form, userLimit: Number(event.currentTarget.value) })} />
              </Field>
            )}
            {/* Everyone lands in the default channel, so it never has a password either. */}
            {!form.isDefault && (
              <Field label="Password" hint={channel.hasPassword
                ? "Password set. Type a new one to change it. People who can manage channels, people already inside and people moved in don't need it."
                : "Leave empty for none. People who can manage channels and people moved in don't need it. Adding one removes nobody already inside."}>
                <input class="input" type="password" autoComplete="new-password" maxLength={128} disabled={form.removePassword} placeholder={channel.hasPassword ? "Password set" : "No password"} value={form.password} onInput={(event) => setForm({ ...form, password: event.currentTarget.value })} />
              </Field>
            )}
            {!form.isDefault && channel.hasPassword && <label class="check"><input type="checkbox" checked={form.removePassword} onChange={(event) => setForm({ ...form, removePassword: event.currentTarget.checked, password: "" })} /> Remove the password</label>}
            <Field label={`Voice quality: ${form.kbps} kbps`} hint="Opus. 64 kbps suits speech; higher uses more bandwidth per person.">
              <input type="range" min={bitrates.min / 1000} max={bitrates.max / 1000} step={8} value={form.kbps} onInput={(event) => setForm({ ...form, kbps: Number(event.currentTarget.value) })} />
            </Field>
            <label class="check"><input type="checkbox" checked={form.screenshare} onChange={(event) => setForm({ ...form, screenshare: event.currentTarget.checked })} /> Allow screen sharing (up to 1080p)</label>
            <label class="check"><input type="checkbox" checked={form.isDefault} disabled={channel.isDefault} onChange={(event) => setForm({ ...form, isDefault: event.currentTarget.checked })} /> Default channel{!channel.isDefault && form.userLimit > 0 && " (removes its user limit)"}{!channel.isDefault && channel.hasPassword && " (removes its password)"}</label>
          </>
        )}
        <div class="row row--end">
          <button type="button" class="button button--ghost" onClick={onClose}>Cancel</button>
          <button class="button button--primary">Save</button>
        </div>
        <ChannelPermissions channel={channel} />
      </form>
    </div>
  );
}

const SLOWMODES = [0, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600];

function slowmodeLabel(seconds: number): string {
  if (seconds === 0) return "Off";
  if (seconds < 60) return `${seconds} seconds`;
  if (seconds < 3600) return `${seconds / 60} minute${seconds === 60 ? "" : "s"}`;
  return `${seconds / 3600} hour${seconds === 3600 ? "" : "s"}`;
}

/** What each permission is called in the panel. */
const PERMISSION_LABELS: Record<string, [string, string]> = {
  "channel.manage": ["Manage channels", "Create, edit, reorder and delete channels and categories, their permissions and slow mode; join full channels"],
  "member.poke": ["Poke", "Send someone a pop-up with a short note"],
  "member.kick": ["Kick", "Disconnect people below them"],
  "member.move": ["Move", "Move people below them between voice channels"],
  "member.mute": ["Server mute and time out", "Silence people below them, or keep them from posting for a while"],
  "member.ban": ["Ban", "Ban and unban people below them"],
  "nickname.manage": ["Manage nicknames", "Change or remove the nicknames of people below them"],
  "invite.create": ["Create invites", "Make invite links, which let people in without the server password"],
  "webhook.manage": ["Manage webhooks", "Make, change and delete webhooks, which let other programs post in channels they can see"],
  "role.manage": ["Manage roles", "Make, edit and give roles below their own, with permissions they hold"],
  "server.manage": ["Manage server", "The server's icon; anti-spam settings; see, change and revoke everyone's invites"],
  "channel.view": ["View channel", "See it, its history, typing and files"],
  "voice.connect": ["Connect", "Join the voice channel"],
  "voice.speak": ["Speak", "Use their microphone in voice"],
  "voice.screenshare": ["Share screen", "Share a screen where the channel allows it"],
  "text.send": ["Send messages", "Post in the chat"],
  "text.attach": ["Attach files", "Send attachments and use channel files"],
  "text.react": ["Add reactions", "React to messages"],
  "text.mentionEveryone": ["Mention @everyone", "Use @everyone, @here and roles that aren't mentionable"],
  "text.manage": ["Manage messages", "Delete others' messages and files, pin, end others' polls, and manage threads"],
  "text.bypassSlowmode": ["Bypass slow mode", "Not limited by a channel's slow mode"],
  "thread.create": ["Start threads", "Start threads off messages or the channel"],
  "poll.create": ["Create polls", "Post polls people can vote in"],
  "watch.start": ["Watch together", "Start a YouTube, SoundCloud or Twitch session in a voice channel and control it while in charge"],
  "voice.record": ["Record", "Record a voice channel; everyone in it is shown who is recording"],
  "voice.priority": ["Priority speaker", "Turn everyone else in the channel down while they speak"],
  "voice.whisper": ["Whisper", "Talk privately to chosen people in voice"],
  "command.use": ["Use bot commands", "Use the slash commands of bots in the chat"],
};

const permissionLabel = (key: string) => PERMISSION_LABELS[key]?.[0] ?? key;

function RoleName({ role }: { role: Role }) {
  return <><span class="swatch" style={role.colour ? { background: role.colour } : undefined} aria-hidden="true" />{role.id === "everyone" ? "@everyone" : role.name}</>;
}

/** A channel's permission overrides: for everyone or a role, each permission inherited, allowed or denied. */
function ChannelPermissions({ channel }: { channel: Channel }) {
  const [roles, setRoles] = useState<{ roles: Role[]; keys: PermissionKeys } | null>(null);
  const [overrides, setOverrides] = useState<Override[]>([]);
  const [target, setTarget] = useState("everyone");
  const [draft, setDraft] = useState<Record<string, "allow" | "deny" | "">>({});
  const [act, error, busy] = useAction(() => undefined);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    void api<{ roles: Role[]; keys: PermissionKeys }>("/roles").then(setRoles, () => undefined);
    void api<{ overrides: Override[] }>(`/channels/${channel.id}/overrides`).then((data) => setOverrides(data.overrides), () => undefined);
  }, [channel.id]);
  useEffect(() => {
    const current = overrides.find((item) => item.target === target);
    setDraft(Object.fromEntries([...(current?.allow ?? []).map((key) => [key, "allow"]), ...(current?.deny ?? []).map((key) => [key, "deny"])]));
    setSaved(false);
  }, [target, overrides]);
  if (!roles) return null;
  // Voice keys mean nothing in a text channel.
  const keys = roles.keys.channel.filter((key) => channel.kind === "voice" || !key.startsWith("voice."));
  const targets = roles.roles.filter((role) => role.id !== "admin").reverse();

  async function save() {
    const allow = Object.keys(draft).filter((key) => draft[key] === "allow");
    const deny = Object.keys(draft).filter((key) => draft[key] === "deny");
    const result = await api<{ overrides: Override[] }>(`/channels/${channel.id}/overrides`, { method: "PUT", body: { target, allow, deny } });
    setOverrides(result.overrides);
    setSaved(true);
  }

  return (
    <fieldset class="group">
      <legend>Permissions in this channel</legend>
      <p class="muted">By default people have their roles' permissions. Here you can allow or deny some for everyone or for one role; a role's setting wins over everyone's. Admins always have every permission.</p>
      <Field label="For">
        <select class="input" value={target} onChange={(event) => setTarget(event.currentTarget.value)}>
          {targets.map((role) => (
            <option key={role.id} value={role.id}>{role.id === "everyone" ? "@everyone" : role.name}{overrides.some((item) => item.target === role.id) ? " (set)" : ""}</option>
          ))}
        </select>
      </Field>
      <table class="table">
        <thead><tr><th>Permission</th><th>Setting</th></tr></thead>
        <tbody>
          {keys.map((key) => (
            <tr key={key}>
              <td>{permissionLabel(key)}<br /><small>{PERMISSION_LABELS[key]?.[1]}</small></td>
              <td>
                <select class="input" aria-label={`${permissionLabel(key)} for this channel`} value={draft[key] ?? ""} onChange={(event) => setDraft({ ...draft, [key]: event.currentTarget.value as "allow" | "deny" | "" })}>
                  <option value="">From roles</option>
                  <option value="allow">Allow</option>
                  <option value="deny">Deny</option>
                </select>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <Notice>{error}</Notice>
      {saved && <Notice tone="info">Channel permissions saved.</Notice>}
      <div class="row row--end">
        <button type="button" class="button" disabled={busy} onClick={() => void act(save)}>Save channel permissions</button>
      </div>
    </fieldset>
  );
}

function RolesTab({ onSignedOut }: TabProps) {
  const [data, loadError, refresh] = usePolled(() => api<{ roles: Role[]; keys: PermissionKeys }>("/roles"), onSignedOut);
  const [act, error, busy] = useAction(refresh);
  const [name, setName] = useState("");
  const [editing, setEditing] = useState<Role | null>(null);
  if (!data) return <Notice>{loadError}</Notice>;
  // Shown top to bottom; everyone stays at the bottom and Admin at the top.
  const ordered = [...data.roles].reverse();
  const middle = data.roles.filter((role) => role.id !== "everyone" && role.id !== "admin");
  const move = (role: Role, by: number) => {
    const ids = middle.map((item) => item.id);
    const index = ids.indexOf(role.id);
    [ids[index], ids[index + by]] = [ids[index + by], ids[index]];
    void act(() => api("/roles/order", { body: { roleIds: ids } }));
  };

  return (
    <>
      <Notice>{loadError || error}</Notice>
      <Card title="Roles">
        <p class="muted">Roles give people permissions. Everybody has @everyone; higher roles come first. Someone can only manage roles, and act on people, below their own highest role. Admin has every permission.</p>
        <table class="table">
          <thead><tr><th>Role</th><th>Permissions</th><th /></tr></thead>
          <tbody>
            {ordered.map((role) => {
              const index = middle.indexOf(role);
              const fixed = index === -1;
              return (
                <tr key={role.id}>
                  <td><RoleName role={role} />{role.hoist && <span class="badge">Shown apart</span>}{role.mentionable && <span class="badge">Mentionable</span>}</td>
                  <td class="muted">{role.permissions.includes("*") ? "Everything" : role.permissions.length ? role.permissions.map(permissionLabel).join(", ") : "None"}</td>
                  <td class="table__actions">
                    {!fixed && <button class="button button--ghost button--sm" aria-label={`Move ${role.name} up`} disabled={busy || index === middle.length - 1} onClick={() => move(role, 1)}>Up</button>}
                    {!fixed && <button class="button button--ghost button--sm" aria-label={`Move ${role.name} down`} disabled={busy || index === 0} onClick={() => move(role, -1)}>Down</button>}
                    <button class="button button--sm" onClick={() => setEditing(role)}>Edit</button>
                    {!fixed && <button class="button button--sm is-danger" disabled={busy} onClick={() => { if (confirm(`Delete the ${role.name} role? People lose it and its channel permissions go.`)) void act(() => api(`/roles/${role.id}`, { method: "DELETE" })); }}>Delete</button>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <form class="row" onSubmit={(event) => { event.preventDefault(); void act(() => api("/roles", { body: { name } })).then((ok) => ok && setName("")); }}>
          <input class="input" placeholder="New role name" aria-label="New role name" required maxLength={32} value={name} onInput={(event) => setName(event.currentTarget.value)} />
          <button class="button button--primary" disabled={busy}>Add role</button>
        </form>
      </Card>
      {editing && (
        <RoleEditor
          role={editing}
          keys={data.keys}
          onClose={() => setEditing(null)}
          onSave={(change) => act(() => api(`/roles/${editing.id}`, { method: "PATCH", body: change })).then((ok) => { if (ok) setEditing(null); })}
        />
      )}
    </>
  );
}

function RoleEditor({ role, keys, onClose, onSave }: { role: Role; keys: PermissionKeys; onClose: () => void; onSave: (change: object) => void }) {
  const [form, setForm] = useState({ name: role.name, colour: role.colour ?? "#99aab5", coloured: role.colour !== null, mentionable: role.mentionable, hoist: role.hoist, permissions: role.permissions });
  const admin = role.id === "admin";
  const everyone = role.id === "everyone";
  const toggle = (key: string, on: boolean) => setForm({ ...form, permissions: on ? [...form.permissions, key] : form.permissions.filter((item) => item !== key) });
  const group = (title: string, list: string[]) => (
    <fieldset class="group">
      <legend>{title}</legend>
      <div class="perm-grid">
        {list.map((key) => (
          <label key={key} class="check check--top">
            <input type="checkbox" checked={form.permissions.includes(key)} onChange={(event) => toggle(key, event.currentTarget.checked)} />
            <span>{permissionLabel(key)}<br /><small>{PERMISSION_LABELS[key]?.[1]}</small></span>
          </label>
        ))}
      </div>
    </fieldset>
  );
  return (
    <div class="dialog-back" role="dialog" aria-modal="true" aria-label={`Edit ${role.name}`} onClick={(event) => { if (event.target === event.currentTarget) onClose(); }} onKeyDown={(event) => { if (event.key === "Escape") onClose(); }}>
      <form
        class="dialog dialog--wide stack"
        onSubmit={(event) => {
          event.preventDefault();
          onSave({
            ...(!everyone && { name: form.name }),
            colour: form.coloured ? form.colour : null,
            mentionable: form.mentionable,
            hoist: form.hoist,
            ...(!admin && { permissions: form.permissions }),
          });
        }}
      >
        <h2>Edit {everyone ? "@everyone" : role.name}</h2>
        {!everyone && <Field label="Name"><input class="input" required maxLength={32} value={form.name} onInput={(event) => setForm({ ...form, name: event.currentTarget.value })} /></Field>}
        <div class="row">
          <label class="check"><input type="checkbox" checked={form.coloured} onChange={(event) => setForm({ ...form, coloured: event.currentTarget.checked })} /> Colour</label>
          <input type="color" aria-label="Role colour" disabled={!form.coloured} value={form.colour} onInput={(event) => setForm({ ...form, colour: event.currentTarget.value })} />
          <label class="check"><input type="checkbox" checked={form.hoist} onChange={(event) => setForm({ ...form, hoist: event.currentTarget.checked })} /> Show apart in the member list</label>
          <label class="check"><input type="checkbox" checked={form.mentionable} onChange={(event) => setForm({ ...form, mentionable: event.currentTarget.checked })} /> Anyone can mention it</label>
        </div>
        {admin ? <p class="muted">Admin always has every permission.</p> : (
          <>
            {group("Server", keys.server)}
            {group("Channels (can be changed per channel)", keys.channel)}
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

/** Which roles one person has. */
function MemberRoles({ member, roles, onClose, onSave }: { member: Member; roles: Role[]; onClose: () => void; onSave: (roleIds: string[]) => void }) {
  const [chosen, setChosen] = useState<string[]>(member.roles);
  const choices = roles.filter((role) => role.id !== "everyone").reverse();
  return (
    <div class="dialog-back" role="dialog" aria-modal="true" aria-label={`Roles of ${member.username}`} onClick={(event) => { if (event.target === event.currentTarget) onClose(); }} onKeyDown={(event) => { if (event.key === "Escape") onClose(); }}>
      <form class="dialog stack" onSubmit={(event) => { event.preventDefault(); onSave(chosen); }}>
        <h2>Roles of {member.username}</h2>
        {choices.map((role) => (
          <label key={role.id} class="check">
            <input type="checkbox" checked={chosen.includes(role.id)} onChange={(event) => setChosen(event.currentTarget.checked ? [...chosen, role.id] : chosen.filter((id) => id !== role.id))} />
            <RoleName role={role} />
          </label>
        ))}
        <div class="row row--end">
          <button type="button" class="button button--ghost" onClick={onClose}>Cancel</button>
          <button class="button button--primary">Save</button>
        </div>
      </form>
    </div>
  );
}

/** A nickname with the account name after it, or the account name alone. */
function MemberName({ member }: { member: { username: string; nickname?: string } }) {
  return member.nickname ? <>{member.nickname} <span class="muted">({member.username})</span></> : <>{member.username}</>;
}

/** Why an invite doesn't work for now, by its maker's standing. */
const PAUSED: Record<NonNullable<Invite["paused"]>, string> = {
  banned: "Not working: its maker is banned",
  permission: "Not working: its maker can't create invites",
};

/** How long an invite can last, in hours; "" is for ever. */
const LASTS: [string, string][] = [["1", "1 hour"], ["6", "6 hours"], ["12", "12 hours"], ["24", "1 day"], ["168", "7 days"], ["720", "30 days"], ["", "Never"]];
const LINK_ADDRESS = "invid.inviteAddress";

/** What is sent for how long an invite lasts and how often it can be used. */
const inviteHours = (choice: string) => (choice ? Number(choice) : null);
const inviteUses = (text: string) => (text.trim() ? Number(text) : null);

function UsesInput({ value, onInput }: { value: string; onInput: (value: string) => void }) {
  return <input class="input" type="number" min={1} max={1000} step={1} placeholder="No limit" value={value} onInput={(event) => onInput(event.currentTarget.value)} />;
}

function CopyLink({ link, label }: { link: string; label: string }) {
  const field = useRef<HTMLInputElement>(null);
  const [copied, setCopied] = useState(false);
  async function copy() {
    field.current?.select();
    // Without a secure page there is no clipboard to write to, only the older way.
    const done = await (navigator.clipboard?.writeText(link).then(() => true, () => false) ?? false) || document.execCommand("copy");
    setCopied(done);
    if (done) setTimeout(() => setCopied(false), 2000);
  }
  return (
    <div class="row invite-link">
      <input ref={field} class="input" readOnly aria-label={label} value={link} onFocus={(event) => event.currentTarget.select()} />
      <button type="button" class="button button--sm" onClick={() => void copy()}>{copied ? "Copied" : "Copy"}</button>
    </div>
  );
}

/**
 * A working invite's links: the short one to share, made when asked for, and
 * the direct one, which leaves the website out, behind a button. `trouble` is
 * why the short one couldn't be made; the direct one then takes its place.
 */
function InviteLinks({ short, direct, site, trouble, busy, onMake }: { short: string | undefined; direct: string; site: boolean; trouble: string | undefined; busy: boolean; onMake: () => void }) {
  const [open, setOpen] = useState(false);
  if (!site && !short) return <CopyLink link={direct} label="Invite link" />;
  const only = !short && Boolean(trouble);
  return (
    <div class="invite-links">
      {short && <CopyLink link={short} label="Invite link" />}
      {only && <p class="muted">{trouble} This direct link works too, for people who have Invid Desktop.</p>}
      {(open || only) && <CopyLink link={direct} label="Direct link" />}
      <div class="row">
        {!short && <button type="button" class="button button--sm button--primary" disabled={busy} onClick={onMake}>{only ? "Try again" : "Get link"}</button>}
        {!only && <button type="button" class="button button--sm" aria-expanded={open} onClick={() => setOpen(!open)}>Direct link</button>}
      </div>
    </div>
  );
}

/** Changes when an invite ends and how often it can be used. */
function InviteEditor({ invite, busy, onClose, onSave }: { invite: Invite; busy: boolean; onClose: () => void; onSave: (change: object) => void }) {
  const before = invite.maxUses === null ? "" : String(invite.maxUses);
  const [lasts, setLasts] = useState("keep");
  const [uses, setUses] = useState(before);
  const change = { ...(lasts !== "keep" && { hours: inviteHours(lasts) }), ...(uses.trim() !== before && { maxUses: inviteUses(uses) }) };
  return (
    <form class="row invite-edit" onSubmit={(event) => { event.preventDefault(); onSave(change); }}>
      <Field label="Ends" hint="Counted from now.">
        <select class="input" value={lasts} onChange={(event) => setLasts(event.currentTarget.value)}>
          <option value="keep">{invite.expiresAt === null ? "Never (as now)" : `${when(invite.expiresAt)} (as now)`}</option>
          {LASTS.filter(([hours]) => hours || invite.expiresAt !== null).map(([hours, label]) => <option key={hours} value={hours}>{hours ? `In ${label}` : label}</option>)}
        </select>
      </Field>
      <Field label="Most uses" hint={`Used ${invite.uses} so far. Empty is no limit.`}><UsesInput value={uses} onInput={setUses} /></Field>
      <button type="button" class="button button--ghost button--sm" onClick={onClose}>Cancel</button>
      <button class="button button--primary button--sm" disabled={busy || !Object.keys(change).length}>Save</button>
    </form>
  );
}

/** Everyone's invite links, and the panel's own. */
function InvitesCard({ onSignedOut }: TabProps) {
  const [data, loadError, refresh] = usePolled(() => api<{ invites: Invite[]; short: boolean }>("/invites"), onSignedOut);
  const [channels] = usePolled(() => api<{ channels: Channel[] }>("/channels"), onSignedOut);
  const [server] = usePolled(() => api<Overview>("/overview"), onSignedOut);
  const [act, error, busy] = useAction(refresh);
  const blank = { channelId: "", lasts: "168", uses: "" };
  const [form, setForm] = useState(blank);
  const [editing, setEditing] = useState("");
  const [typed, setTyped] = useState(() => localStorage.getItem(LINK_ADDRESS) ?? "");
  const guess = server ? guessAddress(server.connect, location.hostname) : "";
  const address = typed.trim() || guess;
  const link = (token: string) => (server ? inviteLink(address, server.tls.fingerprint, token) : null);
  const state = (invite: Invite) => {
    if (invite.revoked) return "Revoked";
    if (invite.expiresAt !== null && invite.expiresAt <= Date.now()) return "Expired";
    if (invite.paused) return PAUSED[invite.paused];
    if (invite.maxUses !== null && invite.uses >= invite.maxUses) return "Used up";
    return "";
  };
  // Why an invite has no short link at an address, by both.
  const [trouble, setTrouble] = useState<Record<string, string>>({});
  const at = linkAddress(address);
  const shorten = (token: string) => act(async () => {
    const key = `${token} ${at}`;
    const failure = await api(`/invites/${token}/link`, { body: { address } }).then(() => "", (problem) => {
      if (problem instanceof ApiError && problem.status === 401) onSignedOut();
      return message(problem);
    });
    setTrouble((before) => ({ ...before, [key]: failure }));
  });
  const make = () => api<{ invite: Invite }>("/invites", { body: { channelId: form.channelId || null, hours: inviteHours(form.lasts), maxUses: inviteUses(form.uses) } });
  // A new one gets its short link at once.
  async function create() {
    let token = "";
    if (!await act(async () => { token = (await make()).invite.token; })) return;
    setForm(blank);
    if (at && data?.short) await shorten(token);
  }
  return (
    <Card title="Invites">
      <Notice>{loadError || error}</Notice>
      <p class="muted">Links that let people in without the server password. One keeps working after its maker leaves the server, until it ends or is revoked. It stops while its maker is banned or may no longer create invites. Those made here belong to the panel.{data?.short && " Getting a link gives the invite and this server's address to the Invid website, which opens it in the app. A direct link leaves the website out."}</p>
      <form class="row invite-edit" onSubmit={(event) => { event.preventDefault(); void create(); }}>
        <Field label="Leads to">
          <select class="input" value={form.channelId} onChange={(event) => setForm({ ...form, channelId: event.currentTarget.value })}>
            <option value="">The server</option>
            {channels?.channels.map((channel) => <option key={channel.id} value={channel.id}>{channel.name}</option>)}
          </select>
        </Field>
        <Field label="Ends after">
          <select class="input" value={form.lasts} onChange={(event) => setForm({ ...form, lasts: event.currentTarget.value })}>
            {LASTS.map(([hours, label]) => <option key={hours} value={hours}>{label}</option>)}
          </select>
        </Field>
        <Field label="Most uses"><UsesInput value={form.uses} onInput={(uses) => setForm({ ...form, uses })} /></Field>
        <button class="button button--primary" disabled={busy}>Create invite</button>
      </form>
      <Field label="Address in these links" hint="Where people reach this server from outside. The server can't check this, so make sure it is right. Kept in this browser.">
        <input class="input" placeholder={guess || "voice.example.org"} value={typed} onInput={(event) => { const next = event.currentTarget.value; setTyped(next); localStorage.setItem(LINK_ADDRESS, next); }} />
      </Field>
      {server && !link("") && <Notice>{address ? "That address can't go in a link. Enter a name or IP address, with a port if it isn't 9987." : "Enter the address people reach this server at to get links."}</Notice>}
      {server && link("") && isLocal(address.replace(/:\d+$/, "")) && <Notice tone="warn">Links with {address} only work on this server's own network. For people elsewhere, enter its public address or domain here, or set it under Settings so invites made in the app use it too.</Notice>}
      {!data?.invites.length ? <p class="muted">No invites.</p> : (
        <table class="table">
          <thead><tr><th>Made by</th><th>Leads to</th><th>Made</th><th>Uses</th><th>Ends</th><th /></tr></thead>
          <tbody>
            {data.invites.map((invite) => {
              const dead = state(invite);
              const url = dead ? null : link(invite.token);
              const open = editing === invite.token;
              return (
                <Fragment key={invite.token}>
                  <tr class={url || open ? "has-more" : undefined}>
                    <td>{invite.creator.id === 0 ? "The panel" : invite.creator.username || invite.creator.id}</td>
                    <td class="muted">{channels?.channels.find((channel) => channel.id === invite.channelId)?.name ?? "The server"}</td>
                    <td class="muted">{when(invite.createdAt)}</td>
                    <td class="muted">{invite.uses}{invite.maxUses !== null && ` of ${invite.maxUses}`}</td>
                    <td class="muted">{dead || (invite.expiresAt === null ? "Never" : when(invite.expiresAt))}</td>
                    <td class="table__actions">
                      {!invite.revoked && <button class="button button--sm" aria-expanded={open} onClick={() => setEditing(open ? "" : invite.token)}>Change</button>}
                      {!invite.revoked && <button class="button button--sm is-danger" disabled={busy} onClick={() => { if (confirm("Revoke this invite? Its link stops working for good. People it let in stay.")) void act(() => api(`/invites/${invite.token}`, { method: "DELETE" })); }}>Revoke</button>}
                    </td>
                  </tr>
                  {(url || open) && !invite.revoked && (
                    <tr>
                      <td colSpan={6}>
                        {url && at && <InviteLinks key={at} short={invite.links?.[at]} direct={url} site={data.short} trouble={trouble[`${invite.token} ${at}`]} busy={busy} onMake={() => void shorten(invite.token)} />}
                        {open && <InviteEditor invite={invite} busy={busy} onClose={() => setEditing("")} onSave={(change) => void act(() => api(`/invites/${invite.token}`, { method: "PATCH", body: change })).then((ok) => { if (ok) setEditing(""); })} />}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      )}
    </Card>
  );
}

function PeopleTab({ onSignedOut }: TabProps) {
  const [data, loadError, refresh] = usePolled(() => api<{ members: Member[] }>("/members"), onSignedOut);
  const [bans, , refreshBans] = usePolled(() => api<{ bans: Ban[] }>("/bans"), onSignedOut);
  const [roles] = usePolled(() => api<{ roles: Role[] }>("/roles"), onSignedOut);
  const [act, error, busy] = useAction(() => { refresh(); refreshBans(); });
  const [editing, setEditing] = useState<Member | null>(null);
  if (!data) return <Notice>{loadError}</Notice>;
  const roleOf = (id: string) => roles?.roles.find((role) => role.id === id);
  const post = (member: Member, action: string, body: object = {}) => act(() => api(`/members/${member.id}/${action}`, { body }));

  return (
    <>
      <Notice>{loadError || error}</Notice>
      <Card title="People">
        <p class="muted">Everyone who has connected. Names come from their Invid account; a nickname on this server is shown first, with the account name after it. Bots are deleted under Settings.</p>
        {data.members.length === 0 ? <p class="muted">Nobody has connected yet.</p> : (
          <table class="table">
            <thead><tr><th>Name</th><th>Roles</th><th>Last seen</th><th /></tr></thead>
            <tbody>
              {data.members.map((member) => (
                <tr key={member.id}>
                  <td>
                    <MemberName member={member} />
                    {member.kind === "bot" && <span class="badge">Bot</span>}
                    {member.serverMuted && <span class="badge badge--warn">Server muted</span>}
                    {member.timeoutUntil !== null && member.timeoutUntil > Date.now() && <span class="badge badge--warn">Timed out until {when(member.timeoutUntil)}</span>}
                  </td>
                  <td>{member.roles.map(roleOf).filter((role): role is Role => Boolean(role)).sort((a, b) => b.position - a.position).map((role) => <span key={role.id} class="role-chip"><RoleName role={role} /></span>)}</td>
                  <td class="muted">{member.online ? <span class="status status--running">Online{member.devices > 1 ? ` on ${member.devices} devices` : ""}</span> : when(member.lastSeen)}</td>
                  <td class="table__actions">
                    <button class="button button--sm" disabled={busy || !roles} onClick={() => setEditing(member)}>Roles</button>
                    {member.kind !== "bot" && <>
                      <button class="button button--sm" disabled={busy} onClick={() => void post(member, "mute", { muted: !member.serverMuted })}>{member.serverMuted ? "Unmute" : "Server mute"}</button>
                      <button class="button button--sm" disabled={busy || !member.online} onClick={() => { const reason = prompt(`Kick ${member.username}? Reason (optional):`); if (reason !== null) void post(member, "kick", { reason }); }}>Kick</button>
                      <button class="button button--sm is-danger" disabled={busy} onClick={() => { const reason = prompt(`Ban ${member.username}? Reason (optional):`); if (reason !== null) void post(member, "ban", { reason }); }}>Ban</button>
                    </>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <PruneInactive busy={busy} act={act} />
      <InvitesCard onSignedOut={onSignedOut} />
      {editing && roles && (
        <MemberRoles
          member={editing}
          roles={roles.roles}
          onClose={() => setEditing(null)}
          onSave={(roleIds) => void act(() => api(`/members/${editing.id}/roles`, { body: { roleIds } })).then((ok) => { if (ok) setEditing(null); })}
        />
      )}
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
                  <td class="table__actions"><button class="button button--sm" disabled={busy} onClick={() => { if (confirm(`Unban ${ban.username}? They can connect again.`)) void act(() => api(`/bans/${ban.memberId}`, { method: "DELETE" })); }}>Unban</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}

/**
 * Removing members who haven't been seen for a while: the count for a
 * threshold first, then a confirmation. Each loses their roles and devices
 * and leaves the member list until they connect again. Bans stay.
 */
function PruneInactive({ busy, act }: { busy: boolean; act: (work: () => Promise<unknown>) => Promise<boolean> }) {
  const [days, setDays] = useState(90);
  const [count, setCount] = useState<number | null>(null);
  const [checking, setChecking] = useState(false);
  const [problem, setProblem] = useState("");
  const valid = Number.isInteger(days) && days >= 7 && days <= 3650;
  async function preview() {
    setChecking(true);
    setProblem("");
    try {
      setCount((await api<{ count: number }>(`/members/inactive/${days}`)).count);
    } catch (failure) {
      setProblem(failure instanceof Error ? failure.message : "Couldn't count inactive members.");
    } finally {
      setChecking(false);
    }
  }
  async function remove() {
    if (!count || !confirm(`Remove ${count} member${count === 1 ? "" : "s"} not seen for ${days} days or more? They lose their roles and devices and leave the member list until they connect again. Bans stay.`)) return;
    if (await act(() => api("/members/prune", { body: { days } }))) setCount(null);
  }
  return (
    <Card title="Remove inactive members">
      <p class="muted">People not connected now and not seen for this many days lose their roles and devices, and leave the member list. If they connect again they come back as new members. Banned people stay banned.</p>
      <Notice>{problem}</Notice>
      <Field label="Not seen for (days)" hint="At least 7.">
        <input
          class="input"
          type="number"
          min={7}
          max={3650}
          value={days}
          onInput={(event) => { setDays(Number(event.currentTarget.value)); setCount(null); }}
        />
      </Field>
      <div class="table__actions">
        <button class="button button--sm" disabled={!valid || checking || busy} onClick={() => void preview()}>Check how many</button>
        {count !== null && (
          count === 0
            ? <span class="muted">Nobody matches.</span>
            : <button class="button button--sm is-danger" disabled={busy} onClick={() => void remove()}>Remove {count} member{count === 1 ? "" : "s"}</button>
        )}
      </div>
    </Card>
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
    await api("/emojis", { body: { name, data: await base64(file) } });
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
                  <td class="table__actions"><button class="button button--sm is-danger" disabled={busy} onClick={() => { if (confirm(`Remove :${emoji.name}:? Its reactions on messages go too.`)) void act(() => api(`/emojis/${emoji.id}`, { method: "DELETE" })); }}>Remove</button></td>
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
                  <td class="table__actions">{!key.usedAt && <button class="button button--sm is-danger" disabled={busy} onClick={() => { if (confirm(`Revoke the key ${key.label ? `for ${key.label}` : "with no label"}? It can no longer be used.`)) void act(() => api(`/keys/${key.id}`, { method: "DELETE" })); }}>Revoke</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}

/** The largest image the server keeps as an icon. */
const ICON_MAX_KB = 256;

/** The picture the app shows for this server. It changes at once, apart from the form around it. */
function ServerIcon({ initial, onSignedOut }: TabProps & { initial: string | null }) {
  const [icon, setIcon] = useState(initial);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const picker = useRef<HTMLInputElement>(null);

  async function change(work: () => Promise<{ icon?: string }>) {
    setBusy(true);
    setError("");
    try {
      setIcon((await work()).icon ?? null);
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) onSignedOut();
      else setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="field" role="group" aria-labelledby="server-icon-label">
      <span id="server-icon-label">Server icon</span>
      <div class="row">
        {icon
          ? <img class="server-icon" src={icon} alt="The server's icon" width="64" height="64" />
          : <span class="server-icon server-icon--none">None</span>}
        <input
          ref={picker}
          type="file"
          hidden
          accept="image/png,image/jpeg,image/webp,image/gif"
          aria-label="Server icon image"
          onChange={(event) => {
            const chosen = event.currentTarget.files?.[0];
            event.currentTarget.value = "";
            if (!chosen) return;
            if (chosen.size > ICON_MAX_KB * 1024) setError(`A server icon can be up to ${ICON_MAX_KB} KB.`);
            else void change(async () => api("/server-icon", { method: "PUT", body: { data: await base64(chosen) } }));
          }}
        />
        <button type="button" class="button button--sm" disabled={busy} aria-label={`${icon ? "Replace" : "Upload"} the server icon`} onClick={() => picker.current?.click()}>
          {icon ? "Replace" : "Upload"}
        </button>
        {icon && <button type="button" class="button button--sm" disabled={busy} aria-label="Remove the server icon" onClick={() => void change(() => api("/server-icon", { method: "DELETE" }))}>Remove</button>}
      </div>
      <small>Square picture, 512 × 512 pixels works best. PNG, JPEG, WebP or GIF, up to {ICON_MAX_KB} KB.</small>
      <Notice>{error}</Notice>
    </div>
  );
}

function SettingsTab({ onSignedOut }: TabProps) {
  const [form, setForm] = useState<Settings | null>(null);
  const [icon, setIcon] = useState<string | null>(null);
  const [channels, setChannels] = useState<Channel[]>([]);
  const [serverPassword, setServerPassword] = useState("");
  const [panelPassword, setPanelPassword] = useState("");
  const [error, setError] = useState("");
  const [saved, setSaved] = useState<"" | "saved" | "restart" | "restarting">("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<{ settings: Settings; icon: string | null }>("/settings").then((data) => {
      setIcon(data.icon);
      setForm(data.settings);
    }, (failure) => {
      if (failure instanceof ApiError && failure.status === 401) onSignedOut();
      else setError(message(failure));
    });
    api<{ channels: Channel[] }>("/channels").then((data) => setChannels(data.channels), () => undefined);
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
        <ServerIcon initial={icon} onSignedOut={onSignedOut} />
        <div class="field" role="group" aria-labelledby="name-colour-label">
          <span id="name-colour-label">Default name colour</span>
          <div class="row">
            <label class="check"><input type="checkbox" checked={Boolean(form.nameColour)} onChange={(event) => setForm({ ...form, nameColour: event.currentTarget.checked ? "#99aab5" : "" })} /> Colour</label>
            <input type="color" aria-label="Default name colour" disabled={!form.nameColour} value={form.nameColour || "#99aab5"} onInput={(event) => setForm({ ...form, nameColour: event.currentTarget.value })} />
          </div>
          <small>For people whose roles have no colour, such as guests. Off uses the app's normal text colour.</small>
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

      <Card title="Anti-spam">
        <p class="muted">Going over a limit refuses the message and says when to try again. Three refusals within a minute time the person out of text for 5 minutes (they can still read and talk in voice). 0 switches a limit off.</p>
        <div class="grid">
          <Field label="Messages per 10 seconds" hint="Per person, across their devices.">
            <input class="input" type="number" min={0} max={1000} required {...text("spamMessages")} />
          </Field>
          <Field label="Mentions per message" hint="People and roles together.">
            <input class="input" type="number" min={0} max={1000} required {...text("spamMentions")} />
          </Field>
          <Field label="Attachments per minute">
            <input class="input" type="number" min={0} max={1000} required {...text("spamAttachments")} />
          </Field>
          <Field label="New members wait (minutes)" hint="Before someone new can post. People with a role don't wait.">
            <input class="input" type="number" min={0} max={10080} required {...text("spamNewMemberMinutes")} />
          </Field>
        </div>
      </Card>

      <Card title="AFK channel">
        <p class="muted">People whose apps have been idle this long are moved to the AFK channel, where nobody can talk or share their screen. Apps that don't report activity are never moved. It can't be the default channel or have a password.</p>
        <div class="grid">
          <Field label="AFK channel">
            <select class="input" value={form.afkChannel} onChange={(event) => setForm({ ...form, afkChannel: event.currentTarget.value })}>
              <option value="">None</option>
              {channels.filter((channel) => channel.kind === "voice" && (channel.id === form.afkChannel || (!channel.isDefault && !channel.hasPassword))).map((channel) => (
                <option key={channel.id} value={channel.id}>{channel.name}</option>
              ))}
            </select>
          </Field>
          <Field label="Move after (minutes)" hint="1 to 240.">
            <input class="input" type="number" min={1} max={240} required {...text("afkMinutes")} />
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
        <p class="muted">Changes here take effect after a restart, except the public address. Open the app port for TCP and UDP in your firewall.</p>
        <div class="grid grid--3">
          <Field label="Opus voice frames" hint="5 ms sends twice as many packets.">
            <select class="input" value={form.voiceFrameMs} onChange={(event) => setForm({ ...form, voiceFrameMs: Number(event.currentTarget.value) })}>
              <option value={10}>10 ms</option>
              <option value={5}>5 ms</option>
            </select>
          </Field>
          <Field label="App port (TCP and UDP)"><input class="input" type="number" min={1} max={65535} required {...text("clientPort")} /></Field>
        </div>
        <Field label="Public address" hint="Where people reach this server from outside: an IP address or domain name, with a port if your router uses one other than the app port. Invites use it. The server can't find it out by itself.">
          <input class="input" placeholder="203.0.113.7 or voice.example.org:9000" {...text("publicIp")} />
        </Field>
      </Card>

      <Card title="Webhooks">
        <p class="muted">Webhooks let other programs post in a channel. People with Manage webhooks make them in the app. They post over HTTPS to this server's public address or domain, on a port of its own that takes nothing else. Open that port for TCP in your firewall.</p>
        <Field label="Webhook port (TCP)" hint="0 is off. Takes effect when you save, without a restart. It can't be the app port or the panel port.">
          <input class="input" type="number" min={0} max={65535} required {...text("integrationsPort")} />
        </Field>
        <label class="check">
          <input type="checkbox" checked={form.webhookPictures} onChange={(event) => setForm({ ...form, webhookPictures: event.currentTarget.checked })} /> Show pictures in webhook messages
        </label>
        <p class="muted">The server fetches the pictures a post names and stores them encrypted. The sites they come from see this server's address, never your members'. Turn this off if the server should make no such requests.</p>
        {form.tlsMode === "self-signed" && <p class="muted">This server's certificate is self-signed. Outside services that check certificates, such as GitHub, refuse it: for those, choose Let's Encrypt or your own certificate below.</p>}
        <WebhookList channels={channels} onSignedOut={onSignedOut} />
      </Card>

      <Card title="Bots">
        <p class="muted">Bots are programs that take part as members: they read and write in the channels they can see. People with Manage server make them in the app. A bot connects on the app port as any app does, and doesn't count towards the user limit.</p>
        <BotList onSignedOut={onSignedOut} />
      </Card>

      <Card title="Invite links">
        <Field label="Website for short links" hint="It keeps the address and invite behind each link you get under People. Leave it empty to use direct links only.">
          <input class="input" placeholder="Direct links only" {...text("inviteSite")} />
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

      <Card title="Updates">
        <label class="check">
          <input type="checkbox" checked={form.autoUpdate} onChange={(event) => setForm({ ...form, autoUpdate: event.currentTarget.checked })} /> Install updates automatically
        </label>
        <p class="muted">The server checks for a new version every 6 hours and after it starts. Each one is signed, and the server installs only what the signature allows. Installing restarts the server, so everyone connected drops for a moment. With this off, you install from here.</p>
        <UpdateStatus onSignedOut={onSignedOut} />
      </Card>

      <ServiceCard onSignedOut={onSignedOut} />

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

/** Every webhook, made in the app; here they can only be deleted. */
function WebhookList({ channels, onSignedOut }: TabProps & { channels: Channel[] }) {
  const [data, loadError, refresh] = usePolled(() => api<{ webhooks: Webhook[]; port: number; problem: string; needsAddress: "" | "IPv4" | "any" }>("/webhooks"), onSignedOut);
  const [act, error, busy] = useAction(refresh);
  return (
    <>
      {data?.needsAddress === "any" && data.port > 0 && <Notice tone="warn">Set this server's public address to let webhooks show pictures. It knows no public address of its own, from its network, its domain or Public address, so it fetches none.</Notice>}
      {data?.needsAddress === "IPv4" && data.port > 0 && <Notice tone="warn">Set this server's public IPv4 address to let webhooks show more pictures. It knows only its IPv6 one, so it fetches none from the many sites that have only IPv4 addresses.</Notice>}
      <Notice>{loadError || error || data?.problem}</Notice>
      {data && data.webhooks.length > 0 && data.port === 0 && <Notice tone="warn">The webhook port is off, so nothing can be posted to these webhooks.</Notice>}
      {!data ? null : !data.webhooks.length ? <p class="muted">No webhooks.</p> : (
        <table class="table">
          <thead><tr><th>Name</th><th>Channel</th><th>Made by</th><th>Last used</th><th>Ready</th><th /></tr></thead>
          <tbody>
            {data.webhooks.map((webhook) => (
              <tr key={webhook.id}>
                <td>{webhook.name}</td>
                <td class="muted">{channels.find((channel) => channel.id === webhook.channelId)?.name ?? webhook.channelId}</td>
                <td class="muted">{webhook.creator.username || webhook.creator.id}</td>
                <td class="muted">{webhook.lastUsed === null ? "Never" : when(webhook.lastUsed)}</td>
                <td class="muted">{webhook.ready ? "Yes" : "Waiting for the channel's key"}</td>
                <td class="table__actions">
                  <button type="button" class="button button--sm is-danger" disabled={busy} onClick={() => { if (confirm(`Delete the webhook ${webhook.name}? Programs that use it can't post any more. Its messages stay.`)) void act(() => api(`/webhooks/${webhook.id}`, { method: "DELETE" })); }}>Delete</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

/** Every bot, made in the app; here they can only be deleted. */
function BotList({ onSignedOut }: TabProps) {
  const [data, loadError, refresh] = usePolled(() => api<{ bots: Bot[] }>("/bots"), onSignedOut);
  const [act, error, busy] = useAction(refresh);
  return (
    <>
      <Notice>{loadError || error}</Notice>
      {!data ? null : !data.bots.length ? <p class="muted">No bots.</p> : (
        <table class="table">
          <thead><tr><th>Name</th><th>Made by</th><th>Token told to</th><th>Devices</th><th /></tr></thead>
          <tbody>
            {data.bots.map((bot) => (
              <tr key={bot.id}>
                <td>{bot.name}{bot.needsToken && <span class="badge badge--warn">Needs a new token</span>}</td>
                <td class="muted">{bot.creator.username || bot.creator.id}, {when(bot.createdAt)}</td>
                <td class="muted">{bot.tokenBy.username || bot.tokenBy.id}</td>
                <td class="muted">
                  {!bot.devices.length ? "None" : bot.devices.map((device) => (
                    <div key={device.id}>
                      <code>{device.id.slice(0, 8)}</code> added {when(device.createdAt)}, {device.connected ? "connected" : `last used ${when(device.lastSeen)}`}{" "}
                      <button type="button" class="button button--sm" disabled={busy || device.connected} title={device.connected ? "Connected now. It can be removed once it isn't." : undefined} onClick={() => { if (confirm(`Remove this device of ${bot.name}? The channels' keys are made anew without it.`)) void act(() => api(`/bots/${bot.id}/devices/${device.id}`, { method: "DELETE" })); }}>Remove</button>
                    </div>
                  ))}
                </td>
                <td class="table__actions">
                  <button type="button" class="button button--sm is-danger" disabled={busy} onClick={() => { if (confirm(`Delete the bot ${bot.name}? It is disconnected at once and its token stops working. Its messages stay.`)) void act(() => api(`/bots/${bot.id}`, { method: "DELETE" })); }}>Delete</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

/** How long the panel keeps checking after Check now or Install now. */
const UPDATE_WAIT_MS = 10 * 60_000;

/** The update check's last result, and Check now / Install now. */
function UpdateStatus({ onSignedOut }: TabProps) {
  const [info, setInfo] = useState<UpdateInfo | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [askedAt, setAskedAt] = useState(0);

  const load = () => api<UpdateInfo>("/update").then((next) => {
    setInfo(next);
    setError("");
  }, (failure) => {
    if (failure instanceof ApiError && failure.status === 401) onSignedOut();
    // While an update installs, the server is briefly away.
  });
  useEffect(() => void load(), []);
  useEffect(() => {
    if (!askedAt) return;
    const timer = setInterval(() => {
      if (Date.now() - askedAt > UPDATE_WAIT_MS) setAskedAt(0);
      else void load();
    }, 3000);
    return () => clearInterval(timer);
  }, [askedAt]);

  async function ask(action: "check" | "install") {
    if (action === "install" && !confirm("Install the update now? The server restarts, and everyone connected drops for a moment.")) return;
    setBusy(true);
    setError("");
    try {
      const result = await api<{ update: UpdateInfo }>("/update", { body: { action } });
      setInfo(result.update);
      setAskedAt(Date.now());
    } catch (failure) {
      setError(message(failure));
    } finally {
      setBusy(false);
    }
  }

  if (!info) return <p class="muted">Loading…</p>;
  if (!info.packaged) return <p class="muted">This is version {info.current}. Updates install only on a server installed from a release package.</p>;
  const status = info.status;
  const working = status && ["checking", "downloading", "installing"].includes(status.state) && Date.now() - status.at < UPDATE_WAIT_MS;
  const checked = status?.checkedAt ? ` Last checked ${when(status.checkedAt)}.` : "";
  let line = `This is version ${info.current}. Not checked yet.`;
  if (status?.state === "checking") line = `This is version ${info.current}. Checking for updates…`;
  else if (status?.state === "downloading") line = `Downloading version ${status.target}…`;
  else if (status?.state === "installing") line = `Installing version ${status.target}. The server restarts in a moment.`;
  else if (status?.state === "available") line = `Version ${status.latest} is available; this is ${info.current}.${checked}`;
  else if (status?.state === "done" && status.target === info.current) line = `Updated to version ${info.current} ${when(status.at)}.${checked}`;
  else if (status?.state === "current" || status?.state === "done") line = `Version ${info.current} is up to date.${checked}`;
  else if (status?.state === "failed") line = `This is version ${info.current}.${checked}`;
  const offer = status?.latest && status.latest !== info.current && (status.state === "available" || status.state === "failed");

  return (
    <>
      <p>{line}</p>
      {status?.state === "failed" && status.message && <Notice tone="warn">{status.target && status.target !== info.current ? `The update to ${status.target} failed: ` : ""}{status.message}{status.target && status.target !== info.current ? " It is tried again a day later, or now with Install now." : ""}</Notice>}
      {info.checkNow.available ? (
        <div class="row">
          <button type="button" class="button" disabled={busy || Boolean(working)} onClick={() => void ask("check")}>Check now</button>
          {offer && <button type="button" class="button button--primary" disabled={busy || Boolean(working)} onClick={() => void ask("install")}>Install {status!.latest}</button>}
        </div>
      ) : <p class="muted">{info.checkNow.reason}</p>}
      <Notice>{error}</Notice>
    </>
  );
}

const RUN_LABEL = { service: "As a service", tray: "From the tray icon", manual: "Started by hand" };
const SERVICE_STATE: Record<ServiceInfo["service"]["state"], [string, string]> = {
  running: ["Running", "running"],
  starting: ["Starting", "starting"],
  stopping: ["Stopping", "starting"],
  stopped: ["Stopped", "stopped"],
  failed: ["Failed", "failed"],
  paused: ["Paused", "starting"],
  unknown: ["Unknown", "stopped"],
};
/** How long the panel waits for a mode switch before it stops checking. */
const SWITCH_WAIT_MS = 4 * 60_000;

/** How the server is run, and switching between a Windows service and the tray (or, on Linux, starting at boot). */
function ServiceCard({ onSignedOut }: TabProps) {
  const [info, setInfo] = useState<ServiceInfo | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [switchingSince, setSwitchingSince] = useState(0);

  const load = () => api<ServiceInfo>("/service").then((next) => {
    setInfo(next);
    setError("");
  }, (failure) => {
    if (failure instanceof ApiError && failure.status === 401) onSignedOut();
    else setError(message(failure));
  });
  useEffect(() => void load(), []);

  // During a switch this server either stays (the helper failed and says why)
  // or stops and comes back in the other mode, as a new process that wants a
  // new sign-in.
  useEffect(() => {
    if (!switchingSince) return;
    const timer = setInterval(() => {
      if (Date.now() - switchingSince > SWITCH_WAIT_MS) {
        setSwitchingSince(0);
        setError("The server has not come back yet. Check the tray icon or the logs on the server.");
        return;
      }
      api<ServiceInfo>("/service").then((next) => {
        setInfo(next);
        if (next.lastSwitch && next.lastSwitch.at >= switchingSince && (next.lastSwitch.state === "failed" || next.lastSwitch.state === "done")) setSwitchingSince(0);
      }, (failure) => {
        if (failure instanceof ApiError && failure.status === 401) onSignedOut();
        // Not answering: it is between modes.
      });
    }, 3000);
    return () => clearInterval(timer);
  }, [switchingSince]);

  async function post(path: string, body: object) {
    setBusy(true);
    setError("");
    try {
      const result = await api<{ service: ServiceInfo }>(path, { body });
      setInfo(result.service);
      return true;
    } catch (failure) {
      setError(message(failure));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function switchTo(mode: "service" | "tray") {
    const who = info?.user ? `${info.user}'s` : "the";
    const text = mode === "tray"
      ? `Run the server from ${who} tray icon instead of as a service?\n\nIt stops for a few seconds and comes back running as that account, only while they are signed in to Windows. You will need to sign in to this panel again.`
      : "Run the server as a Windows service?";
    if (!confirm(text)) return;
    const since = Date.now() - 1000;
    if (await post("/service/mode", { mode })) setSwitchingSince(since);
  }

  if (!info) return <Card title="Service">{error ? <Notice>{error}</Notice> : <p class="muted">Loading…</p>}</Card>;
  const windows = info.platform === "windows";
  const [stateLabel, stateClass] = SERVICE_STATE[info.service.state];
  const last = info.lastSwitch;
  const recent = last && Date.now() - last.at < 24 * 3600_000;

  return (
    <Card title="Service">
      <dl class="facts">
        <dt>Runs</dt><dd>{RUN_LABEL[info.running]}</dd>
        {windows && info.packaged && <><dt>Mode</dt><dd>{info.mode === "tray" ? "Tray" : "Service"}{info.user && <span class="muted"> for {info.user}</span>}</dd></>}
        {info.service.installed && <><dt>{windows ? "Windows service" : `systemd unit`}</dt><dd><span class={`status status--${stateClass}`}>{stateLabel}</span></dd></>}
        {windows && info.packaged && !info.service.installed && <><dt>Windows service</dt><dd class="muted">Not installed</dd></>}
        {info.boot && <><dt>Starts at boot</dt><dd>{info.service.startAtBoot === null ? "Unknown" : info.service.startAtBoot ? "Yes" : "No"}</dd></>}
      </dl>

      {info.running === "service" && windows && <p class="muted">The server runs whether or not anyone is signed in to Windows, and starts with the machine. The tray icon shows its state and can start, stop and restart it.</p>}
      {info.running === "tray" && <p class="muted">The server runs from {info.user ? `${info.user}'s` : "a"} tray icon, as that account, while they are signed in to Windows. Signing out or quitting the tray stops it.</p>}
      {info.running === "service" && info.platform === "linux" && <p class="muted">systemd runs the server as the <code>invid-voice</code> user and restarts it if it stops.</p>}
      {info.running === "manual" && <p class="muted">This server was started by hand, not by a service{info.packaged ? " (for example from a terminal)" : ""}, so there is nothing to switch here.{!info.packaged && " Install it from a release package to run it as a service."}</p>}

      {info.switchTo && (info.switchTo.available ? (
        <div class="row">
          <button type="button" class="button" disabled={busy || Boolean(switchingSince)} onClick={() => void switchTo(info.switchTo!.mode)}>
            {info.switchTo.mode === "tray" ? "Run from the tray instead" : "Run as a service instead"}
          </button>
        </div>
      ) : (
        <>
          <p class="muted">{info.switchTo.mode === "tray" ? "To run from the tray instead: " : "To run as a service instead: "}{info.switchTo.reason}</p>
          <p class="copy copy--sm">{info.switchTo.command}</p>
        </>
      ))}

      {info.boot && (info.boot.canChange ? (
        <label class="check">
          <input type="checkbox" checked={info.service.startAtBoot === true} disabled={busy} onChange={(event) => void post("/service/boot", { enabled: event.currentTarget.checked })} /> Start the server when the machine starts
        </label>
      ) : (
        <>
          <p class="muted">To {info.service.startAtBoot ? "stop it starting" : "make it start"} when the machine starts, run this on the server (the server's own account may not change that):</p>
          <p class="copy copy--sm">{info.service.startAtBoot ? info.boot.disableCommand : info.boot.enableCommand}</p>
        </>
      ))}

      {switchingSince > 0 && <Notice tone="info">Switching. The server stops for a few seconds and comes back in the other mode; this page then asks you to sign in again.</Notice>}
      {!switchingSince && recent && last.state === "failed" && <Notice tone="warn">The switch to {last.target} mode failed: {last.message}</Notice>}
      {!switchingSince && recent && last.state === "done" && <p class="muted">Switched to {last.target} mode {when(last.at)}.</p>}
      <Notice>{error}</Notice>
    </Card>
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
