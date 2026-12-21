# Invid Voice Server 1.4.0

Watch together. In a voice channel, people can play a YouTube video or a SoundCloud track together, in step, while they talk. Desktop 1.5.3 starts one with `/watch` and a link. Each person watches through YouTube's or SoundCloud's own embedded player; the server only keeps everyone in step.

- **The session.** One per voice channel. The server holds the current item, a queue of up to 50, whether it's playing, and where, with the server time that position applies to. Every change reaches the channel live, and someone joining the channel gets the current state. A chat notice ("*name* started watching *title*") goes to the channel and isn't stored.
- **Control.** The person who starts a session is in control: only they play, pause, seek, skip, add, remove or reorder. They can hand control to another viewer. When the person in control leaves the session or the channel, control passes to whoever has been watching longest, and the session ends when the last viewer leaves. Anyone who can mute others can take control. Refusals name who is in control.
- **Links.** The server takes YouTube links (`youtube.com/watch`, `youtu.be`, Shorts and live) and SoundCloud track and set links, and stores a canonical id. Titles are capped at 200 characters. Adding is limited to 8 links in 10 seconds per person.
- **Nothing is kept.** Sessions live in memory only and end when the server restarts. No link, title or position is written to the database or the logs.

A new channel permission, Watch together (`watch.start`), decides who may start a session and add links. The upgrade gives it to everyone, and it can be changed per role and per channel from the desktop app or the panel. Discovery lists the `watch` feature, so desktop apps hide Watch together on older servers.

The database moves to schema 13, which only adds the permission to the everyone role. An older server refuses a schema-13 database, so an upgrade that fails its health check restores the copy taken before it, as before.
