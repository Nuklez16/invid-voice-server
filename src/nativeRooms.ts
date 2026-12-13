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
}

export class NativeRooms {
  private readonly scope: "voice" | "text";
  private readonly rooms = new Map<string, Room>();
  private readonly grants = new Map<string, string>();
  private readonly publish: (grant: object) => void;
  private readonly tell: (session: string, data: Record<string, unknown>) => void;

  constructor(publish: NativeRooms["publish"], tell: NativeRooms["tell"], scope: "voice" | "text" = "voice") {
    this.scope = scope;
    this.publish = publish;
    this.tell = tell;
  }

  private grant(member: Participant, room?: Room): void {
    const { session, device, user, sender, microphone, screenshare, bitrate, frameMs } = member;
    const ready = room && room.confirmed.size === room.members.length;
    if (this.scope === "text") {
      if (ready && this.grants.get(session) !== room.generation) {
        this.grants.set(session, room.generation);
        this.tell(session, { event: "text.ready", channelId: member.channelId, generation: room.generation });
      } else if (!room) {
        this.grants.delete(session);
        this.tell(session, { event: "text.expired", channelId: member.channelId });
      }
      return;
    }
    const grant = { session, device, user, sender, room: ready ? room.generation : "", epoch: ready ? 1 : 0,
      microphone: !!ready && microphone, screenshare: !!ready && screenshare, bitrate, frameMs };
    const key = JSON.stringify(grant);
    if (this.grants.get(session) === key) return;
    this.grants.set(session, key);
    this.publish(grant);
    this.tell(session, { event: "voice.grant", ...grant, session: undefined });
  }

  sync(members: Participant[]): void {
    const channels = new Map<string, Participant[]>();
    for (const member of members) {
      const list = channels.get(member.channelId) ?? [];
      list.push(member);
      channels.set(member.channelId, list);
    }
    // Revoke the old roster in full before assigning any new room.
    for (const [id, room] of this.rooms) {
      const next = channels.get(id);
      if (next && next.length === room.members.length && next.every((m, i) =>
        m.session === room.members[i].session && m.signingKey === room.members[i].signingKey)) {
        room.members = next;
        for (const member of next) this.grant(member, room);
        channels.delete(id);
        continue;
      }
      for (const member of room.members) {
        this.grant(member);
        this.grants.delete(member.session);
      }
      this.rooms.delete(id);
    }
    for (const [channelId, list] of channels) {
      const generation = randomBytes(32).toString("base64url");
      this.rooms.set(channelId, { generation, members: list, packages: new Map(), confirmed: new Set(), welcome: false });
      const roster = list.map(({ device, user, signingKey, sender }) => ({ device, user, signingKey, sender }));
      for (const member of list) {
        this.grant(member);
        this.tell(member.session, { event: this.scope + ".roster", channelId, generation, roster });
      }
    }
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
    const [leader, ...rest] = room.members;
    const generation = room.generation;
    const channelId = leader.channelId;
    if (request.op === this.scope + ".package" && !room.packages.has(session)) {
      room.packages.set(session, session === leader.session ? "" : b64(request.package, [1, 8192], "The MLS key package"));
      if (!rest.length) room.welcome = true;
      else if (room.packages.size === room.members.length) {
        const packages = rest.map((m) => room.packages.get(m.session));
        this.tell(leader.session, { event: this.scope + ".packages", channelId, generation, packages });
      }
      return;
    }
    if (request.op === this.scope + ".welcome" && session === leader.session && !room.welcome && room.packages.size === room.members.length) {
      const welcome = b64(request.welcome, [1, 700_000], "The MLS welcome");
      room.welcome = true;
      for (const member of rest) this.tell(member.session, { event: this.scope + ".welcome", channelId, generation, welcome });
      return;
    }
    if (request.op === this.scope + ".confirm" && room.welcome && !room.confirmed.has(session)) {
      const confirmation = b64(request.confirmation, 32, "The group confirmation");
      if (room.confirmation && room.confirmation !== confirmation) return refuse("invalid", "Group encryption could not be confirmed.");
      room.confirmation = confirmation;
      room.confirmed.add(session);
      if (room.confirmed.size === room.members.length) {
        for (const member of room.members) this.grant(member, room);
      }
      return;
    }
    refuse("invalid", "Unexpected group request.");
  }
}
