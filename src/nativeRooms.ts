// Online membership is ephemeral. A new roster creates a fresh MLS group,
// with the relay closed until every device confirms the same exporter.
import { randomBytes } from "node:crypto";
import { b64 } from "./e2ee.ts";
import { refuse } from "./refusal.ts";

export interface Participant {
  session: string;
  device: string;
  sender: number;
  user: number;
  channelId: string;
  microphone: boolean;
  screenshare: boolean;
  bitrate: number;
  frameMs: number;
  signingKey: string;
}
interface Room {
  generation: string;
  members: Participant[];
  packages: Map<string, string>;
  welcome: boolean;
  confirmed: Set<string>;
  confirmation?: string;
  deadline: number;
  retry: boolean;
  failed?: boolean;
}

/**
 * How long people who stay in a voice channel keep the previous
 * generation's media while the next one is negotiated: two stages and slack.
 */
export const HOLD_MS = 20_000;

const same = (a: Participant, b: Participant) =>
  a.session === b.session && a.signingKey === b.signingKey && a.user === b.user && a.sender === b.sender && a.device === b.device;

export class NativeRooms {
  private readonly scope: "voice" | "text";
  private readonly rooms = new Map<string, Room>();
  private readonly grants = new Map<string, string>();
  /** Voice grants of the previous generation kept for people who stayed, until each deadline. */
  private readonly held = new Map<string, { deadline: number; generation: string }>();
  private readonly publish: (grant: object) => void;
  private readonly tell: (session: string, data: Record<string, unknown>) => void;
  /** The leader named a member whose key package failed validation. */
  private readonly reject: (channelId: string, offender: string, leader: string) => void;

  constructor(publish: NativeRooms["publish"], tell: NativeRooms["tell"], scope: "voice" | "text" = "voice",
    reject: NativeRooms["reject"] = () => {}) {
    this.scope = scope;
    this.publish = publish;
    this.tell = tell;
    this.reject = reject;
  }

  private grant(member: Participant, room?: Room, expired?: string): void {
    const { session, device, user, sender, microphone, screenshare, bitrate, frameMs } = member;
    const ready = room && room.confirmed.size === room.members.length;
    if (this.scope === "text") {
      if (ready && this.grants.get(session) !== room.generation) {
        this.grants.set(session, room.generation);
        this.tell(session, { event: "text.ready", channelId: member.channelId, generation: room.generation });
      } else if (expired) {
        this.grants.delete(session);
        this.tell(session, { event: "text.expired", generation: expired, channelId: member.channelId });
      }
      return;
    }
    // Tickets start closed. A permission refresh during negotiation must
    // not reset a client that is already preparing the new generation.
    if (!ready && !expired) return;
    const grant = { session, device, user, sender, room: ready ? room.generation : "", epoch: ready ? 1 : 0,
      microphone: !!ready && microphone, screenshare: !!ready && screenshare, bitrate, frameMs };
    const key = JSON.stringify(grant);
    if (ready) this.held.delete(session);
    if (this.grants.get(session) === key) return;
    this.grants.set(session, key);
    this.publish(grant);
    this.tell(session, { event: "voice.grant", expired, ...grant, session: undefined });
  }

  // Deadlines apply to the whole stage. Duplicate requests cannot extend them.
  // Members of a group that failed confirmation are added to `unattributed`
  // as well: a mismatch cannot say who was at fault.
  maintain(now = performance.now(), unattributed?: Set<string>): string[] {
    for (const [session, { deadline }] of this.held) if (deadline <= now) this.release(session);
    const stalled = new Set<string>();
    const renew = new Map<string, boolean>();
    for (const [id, room] of this.rooms) {
      if (room.deadline > now) continue;
      if (room.confirmed.size === room.members.length) renew.set(id, false);
      else if (!room.retry) renew.set(id, true);
      else {
        const missing = room.failed ? room.members : room.packages.size !== room.members.length
          ? room.members.filter(m => !room.packages.has(m.session))
          : !room.welcome ? room.members.slice(0, 1)
          : room.members.filter(m => !room.confirmed.has(m.session));
        for (const member of missing) {
          stalled.add(member.session);
          if (room.failed) unattributed?.add(member.session);
        }
      }
    }
    if (renew.size) this.sync([...this.rooms.values()].flatMap(room => room.members), renew);
    return [...stalled];
  }

  // A failed text negotiation retires just this channel. The next prepare
  // must include every authorised reader again, even those who timed out.
  failText(): void {
    if (this.scope !== "text") throw new Error("Expected a text group");
    for (const [channelId, room] of this.rooms) {
      for (const { session } of room.members) {
        this.tell(session, { event: "text.failed", channelId, generation: room.generation });
      }
    }
    this.sync([]);
  }

  sync(members: Participant[], renew = new Map<string, boolean>()): void {
    const channels = new Map<string, Participant[]>();
    for (const member of members) {
      const list = channels.get(member.channelId) ?? [];
      list.push(member);
      channels.set(member.channelId, list);
    }
    // Revoke the old roster in full before assigning any new room.
    for (const [id, room] of this.rooms) {
      const next = channels.get(id);
      if (!renew.has(id) && next && next.length === room.members.length && next.every((m, i) =>
        m.session === room.members[i].session && m.signingKey === room.members[i].signingKey &&
        m.user === room.members[i].user && m.sender === room.members[i].sender && m.device === room.members[i].device)) {
        room.members = next;
        for (const member of next) {
          // A held grant takes permission changes during negotiation too.
          if (this.held.has(member.session)) this.hold(member);
          this.grant(member, room);
        }
        channels.delete(id);
        continue;
      }
      for (const member of room.members) {
        const stays = next?.find((m) => same(m, member));
        if (this.scope === "voice" && stays && this.hold(stays)) continue;
        // Leaving with a held grant: name the generation whose media stops,
        // then the one being negotiated (which a 0.6.0 app is waiting on).
        if (this.held.has(member.session)) this.release(member.session, room.generation);
        this.grant(member, undefined, room.generation);
        this.grants.delete(member.session);
      }
      this.rooms.delete(id);
    }
    // Anyone held who is no longer in that channel loses the old media now.
    for (const session of [...this.held.keys()]) {
      if (!members.some((m) => m.session === session)) this.release(session);
    }
    for (const [channelId, list] of channels) {
      const generation = randomBytes(32).toString("base64url");
      this.rooms.set(channelId, { generation, members: list, retry: renew.get(channelId) ?? false,
        deadline: performance.now() + 8000, packages: new Map(), confirmed: new Set(), welcome: false });
      const roster = list.map(({ device, user, signingKey, sender }) => ({ device, user, signingKey, sender }));
      for (const member of list) {
        this.tell(member.session, { event: this.scope + ".roster", channelId, generation, roster });
      }
    }
  }

  /**
   * Make-before-break: someone staying in a voice channel keeps forwarding
   * the previous generation with the others who stayed until the next one is
   * confirmed or the hold ends. Anyone who left is revoked at once, and
   * joiners get nothing before confirmation. Permissions are applied now.
   * Returns false when there is no current grant to keep.
   */
  private hold(member: Participant): boolean {
    const key = this.grants.get(member.session);
    const current = key ? JSON.parse(key) as Record<string, unknown> : undefined;
    if (!current || current.epoch !== 1) return false;
    const held = this.held.get(member.session);
    if (!held) this.held.set(member.session, { deadline: performance.now() + HOLD_MS, generation: String(current.room) });
    const grant = { ...current, microphone: member.microphone, screenshare: member.screenshare,
      bitrate: member.bitrate, frameMs: member.frameMs };
    const next = JSON.stringify(grant);
    if (next !== key) {
      this.grants.set(member.session, next);
      this.publish(grant);
    }
    return true;
  }

  /** Ends a held grant of the previous generation; `also` names a newer one to expire too. */
  private release(session: string, also?: string): void {
    const held = this.held.get(session);
    this.held.delete(session);
    const key = this.grants.get(session);
    if (!held || !key) return;
    const current = JSON.parse(key) as Record<string, unknown>;
    if (current.room !== held.generation) return;
    const grant = { ...current, room: "", epoch: 0, microphone: false, screenshare: false };
    this.grants.set(session, JSON.stringify(grant));
    this.publish(grant);
    this.tell(session, { event: "voice.grant", expired: held.generation, ...grant, session: undefined });
    if (also && also !== held.generation) this.tell(session, { event: "voice.grant", expired: also, ...grant, session: undefined });
  }

  current(channelId: string, session: string) {
    const room = this.rooms.get(channelId);
    if (!room || !room.members.some((member) => member.session === session)) return;
    return { generation: room.generation, ready: room.confirmed.size === room.members.length };
  }

  handle(session: string, request: Record<string, unknown>): void {
    const room = this.rooms.get(String(request.channelId));
    if (!room || room.generation !== request.generation ||
        !room.members.some((m) => m.session === session)) return refuse("stale", "Group membership has changed.");
    if (room.failed) return refuse("stale", "The group is being replaced.");
    const [leader, ...rest] = room.members;
    const generation = room.generation;
    const channelId = leader.channelId;
    if (request.op === this.scope + ".package" && !room.welcome && !room.packages.has(session)) {
      room.packages.set(session, session === leader.session ? "" : b64(request.package, [1, 8192], "The MLS key package"));
      if (!rest.length) room.welcome = true;
      else if (room.packages.size === room.members.length) {
        room.deadline = performance.now() + 8000;
        const packages = rest.map((m) => room.packages.get(m.session));
        this.tell(leader.session, { event: this.scope + ".packages", channelId, generation, packages });
      }
      return;
    }
    if (request.op === this.scope + ".welcome" && session === leader.session && !room.welcome && room.packages.size === room.members.length) {
      const welcome = b64(request.welcome, [1, 700_000], "The MLS welcome");
      room.welcome = true;
      room.deadline = performance.now() + 8000;
      for (const member of rest) this.tell(member.session, { event: this.scope + ".welcome", channelId, generation, welcome });
      return;
    }
    if (request.op === this.scope + ".confirm" && room.welcome && !room.confirmed.has(session)) {
      const confirmation = b64(request.confirmation, 32, "The group confirmation");
      if (room.confirmation && room.confirmation !== confirmation) {
        // A mismatch cannot identify the dishonest party. Never use first
        // arrival as authority to expel all the other participants.
        room.deadline = performance.now();
        room.failed = true;
        return refuse("stale", "Group encryption could not be confirmed.");
      }
      room.confirmation = confirmation;
      room.confirmed.add(session);
      if (room.confirmed.size === room.members.length) {
        room.deadline = performance.now() + (this.scope === "voice" ? 30 : 60) * 60_000;
        room.packages.clear();
        room.confirmation = undefined;
        for (const member of room.members) this.grant(member, room);
      }
      return;
    }
    // Only the leader validates key packages. It names the device whose
    // package failed, so that member is released rather than the leader.
    if (request.op === this.scope + ".reject" && session === leader.session && !room.welcome &&
        room.packages.size === room.members.length) {
      const offender = rest.find((m) => m.device === request.device);
      if (!offender) return refuse("invalid", "That device isn't in this group.");
      room.failed = true;
      return this.reject(channelId, offender.session, leader.session);
    }
    refuse("invalid", "Unexpected group request.");
  }
}
