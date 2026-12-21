# Invid Voice Server 1.5.0

Stop Watch together for everyone. The person in control of a Watch together session can now end it for the whole channel at once: nothing plays, the queue is gone, and nobody is left watching. Anyone allowed to start Watch together can begin a new session afterwards.

- **Who can stop.** Only the person in control. Anyone else is refused and told who is in control. Someone who can mute others can take control first, then stop.
- **Desktop.** The next Invid Desktop release uses this for `/watch stop` and the **Stop** button. Desktop 1.6.0 doesn't know about it and keeps its own way: it clears the queue, skips what is playing and leaves, and the others stay on an empty session.
- **Discovery.** The server lists a `watch.stop` feature, so desktop apps know whether to ask for it.

Nothing else changes. The database stays on schema 13.
