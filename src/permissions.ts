// Roles, channel overrides and how they resolve into what someone may do
// (docs/design/community.md, section 1). Pure functions plus a snapshot the
// hub builds from the store, so every check in one request reads the same data.

/** Keys that can be set per channel with an override. */
export const CHANNEL_KEYS = [
  "channel.view",
  "voice.connect",
  "voice.speak",
  "voice.screenshare",
  "text.send",
  "text.attach",
  "text.react",
  "text.mentionEveryone",
  "text.manage",
  "text.bypassSlowmode",
  "thread.create",
  "poll.create",
  "watch.start",
  "voice.record",
  "voice.priority",
  "voice.whisper",
  "command.use",
] as const;

/** Keys that only mean something server-wide. */
export const SERVER_KEYS = [
  "channel.manage",
  "member.poke",
  "member.kick",
  "member.move",
  "member.mute",
  "member.ban",
  "nickname.manage",
  "invite.create",
  "webhook.manage",
  "role.manage",
  "server.manage",
] as const;

export type ChannelKey = (typeof CHANNEL_KEYS)[number];
export type ServerKey = (typeof SERVER_KEYS)[number];
export type PermissionKey = ChannelKey | ServerKey;

export const PERMISSION_KEYS: readonly string[] = [...SERVER_KEYS, ...CHANNEL_KEYS];
/** Every permission: the Admin role. */
export const ALL = "*";

export const EVERYONE_ROLE = "everyone";
export const ADMIN_ROLE = "admin";

/** What the everyone role held when roles came in (schema step 7). Later steps add to it: poll.create, watch.start, command.use. */
export const EVERYONE_DEFAULTS: PermissionKey[] = [
  "member.poke", "channel.view", "voice.connect", "voice.speak", "voice.screenshare", "text.send", "text.attach", "text.react", "thread.create",
];

/** Permission names from before roles, as they map now. */
export const LEGACY_KEYS: Record<string, string> = {
  "role.grant": "role.manage",
  "message.moderate": "text.manage",
  "file.manage": "text.manage",
};

export interface Role {
  id: string;
  name: string;
  /** `#rrggbb`, or null for none. */
  colour: string | null;
  /** Higher is higher. everyone is 0; Admin is always the top. */
  position: number;
  permissions: string[];
  mentionable: boolean;
  /** Shown separately in the member list. */
  hoist: boolean;
}

export interface Override {
  channelId: string;
  /** "everyone" or a role id. */
  target: string;
  allow: string[];
  deny: string[];
}

export const has = (permissions: readonly string[], key: string): boolean => permissions.includes(ALL) || permissions.includes(key);

/** A person's server permissions: the union of the everyone role's and their roles'. `*` swallows the rest. */
export function serverPermissions(roles: readonly Pick<Role, "permissions">[]): string[] {
  const all = new Set(roles.flatMap((role) => role.permissions));
  return all.has(ALL) ? [ALL] : [...all];
}

/**
 * A person's permissions in one channel, Discord's order: their server
 * permissions (`*` stops here), then the everyone override (deny, then allow),
 * then all their roles' overrides together (the union of denies, then the
 * union of allows). Returns channel-scope keys only, or `["*"]`.
 */
export function channelPermissions(server: readonly string[], everyone: Override | undefined, roles: readonly Override[]): string[] {
  if (server.includes(ALL)) return [ALL];
  const held = new Set(server);
  if (everyone) {
    for (const key of everyone.deny) held.delete(key);
    for (const key of everyone.allow) held.add(key);
  }
  for (const key of roles.flatMap((override) => override.deny)) held.delete(key);
  for (const key of roles.flatMap((override) => override.allow)) held.add(key);
  return CHANNEL_KEYS.filter((key) => held.has(key));
}

/** `["*"]` spelled out as every channel key, for apps that check keys one by one. */
export const expandChannel = (permissions: readonly string[]): string[] => (permissions.includes(ALL) ? [...CHANNEL_KEYS] : [...permissions]);

/**
 * A snapshot of roles, who holds them, overrides and which channel a thread
 * belongs to. Answers are memoised; the hub makes a new one whenever the
 * store's permission data changes.
 */
export class Access {
  readonly roles: Role[];
  private readonly byId: Map<string, Role>;
  private readonly memberRoles: Map<number, string[]>;
  private readonly overrides: Map<string, Override[]>;
  /** A thread's parent, by thread id. */
  private readonly parents: Map<string, string>;
  private readonly serverCache = new Map<number, string[]>();
  private readonly channelCache = new Map<string, string[]>();

  constructor(roles: Role[], memberRoles: Map<number, string[]>, overrides: Override[], parents: Map<string, string>) {
    this.roles = [...roles].sort((left, right) => left.position - right.position);
    this.byId = new Map(roles.map((role) => [role.id, role]));
    this.memberRoles = memberRoles;
    this.overrides = new Map();
    for (const override of overrides) this.overrides.set(override.channelId, [...(this.overrides.get(override.channelId) ?? []), override]);
    this.parents = parents;
  }

  role(id: string): Role | undefined {
    return this.byId.get(id);
  }

  /** Everyone who holds a role. */
  holders(): number[] {
    return [...this.memberRoles.keys()];
  }

  /** The roles someone holds, not counting everyone. */
  rolesOf(memberId: number): string[] {
    return (this.memberRoles.get(memberId) ?? []).filter((id) => this.byId.has(id) && id !== EVERYONE_ROLE);
  }

  isAdmin(memberId: number): boolean {
    return this.rolesOf(memberId).includes(ADMIN_ROLE);
  }

  server(memberId: number): string[] {
    let found = this.serverCache.get(memberId);
    if (!found) {
      const held = [EVERYONE_ROLE, ...this.rolesOf(memberId)].map((id) => this.byId.get(id)).filter((role): role is Role => Boolean(role));
      found = serverPermissions(held);
      this.serverCache.set(memberId, found);
    }
    return found;
  }

  /** The channel whose permissions apply: a thread's parent, or the channel itself. */
  base(channelId: string): string {
    return this.parents.get(channelId) ?? channelId;
  }

  channel(memberId: number, channelId: string): string[] {
    const base = this.base(channelId);
    const key = `${memberId}\0${base}`;
    let found = this.channelCache.get(key);
    if (!found) {
      const list = this.overrides.get(base) ?? [];
      const mine = new Set(this.rolesOf(memberId));
      found = channelPermissions(this.server(memberId), list.find((item) => item.target === EVERYONE_ROLE), list.filter((item) => mine.has(item.target)));
      this.channelCache.set(key, found);
    }
    return found;
  }

  can(memberId: number, channelId: string, key: ChannelKey): boolean {
    return has(this.channel(memberId, channelId), key);
  }

  overridesOf(channelId: string): Override[] {
    return this.overrides.get(channelId) ?? [];
  }

  /** The position of someone's highest role: Infinity for an Admin, 0 with no role. */
  highest(memberId: number): number {
    if (this.isAdmin(memberId)) return Number.POSITIVE_INFINITY;
    return Math.max(0, ...this.rolesOf(memberId).map((id) => this.byId.get(id)!.position));
  }
}
