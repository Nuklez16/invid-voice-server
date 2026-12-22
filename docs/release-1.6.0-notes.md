# Invid Voice Server 1.6.0

Works with Invid Desktop 1.8.0. Older desktop apps keep working as before.

- **AFK channel.** A voice channel can be made the AFK channel, from the desktop app (permission to manage channels) or the panel's Settings tab, with a time of 1 to 240 minutes (15 by default). Members who have been away that long are moved there. Nobody can talk or share in it. Only people on a desktop app that reports activity are ever moved; sharing a screen or watching together counts as active.
- **Server log.** The server tells desktop apps how someone left: disconnected, lost connection, left the server, kicked or banned (with who did it and why), or the server shutting down. Moves by an admin name the admin. The closing notice says whether the server is shutting down, restarting or updating.
- **Screen shares.** Viewers can ask the sharer for a fresh keyframe and report how the share arrives, so a lost frame recovers in about half a second and the sharer can lower quality when viewers can't keep up.
- **Voice.** Desktop apps say what they support, so they can send a second copy of each voice frame on a poor connection when everyone in the channel can read it.
- **Watch together.** While something plays, the server repeats the position every 10 seconds so players stay in step.
- **Link previews.** A channel message can carry one encrypted preview picture (up to 512 KB) beside its attachments. Removing the preview is an edit.
- **Panel.** A list that changed while the panel was open is read again.

The database stays on schema 13, so going back to 1.5.1 needs no restore. Messages with a link preview then show without it.
