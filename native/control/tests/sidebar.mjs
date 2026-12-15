import { Access, expandChannel } from "../../../src/permissions.ts";
import assert from "node:assert/strict";

export function seedSidebar(store) {
  const hidden = store.createCategory({name:"Private category",icon:"lock"});
  const secret = store.createChannel({name:"Private channel",categoryId:hidden.id});
  store.setOverride(secret.id, "everyone", [], ["channel.view"]);
  const visible = store.createCategory({name:"Public category",icon:"star"});
  const chat = store.createChannel({name:"Public",categoryId:visible.id,kind:"text",description:"Public topic"});
  store.setOverride(chat.id,"everyone",["text.manage"],["text.attach"]);
  const access = new Access(store.roles(),new Map(),store.overrides(),store.threadParents());
  const channels = store.channels().filter(c => access.can(7,c.id,"channel.view"));
  const sidebar = {channels, categories:store.categories().filter(c => channels.some(ch => ch.categoryId === c.id)),
    channelPermissions:Object.fromEntries(channels.map(c => [c.id,expandChannel(access.channel(7,c.id))]))};
  assert(!JSON.stringify(sidebar).includes("Private"));
  assert(sidebar.channelPermissions[chat.id].includes("text.manage"));
  assert(!sidebar.channelPermissions[chat.id].includes("text.attach"));
  return sidebar;
}
