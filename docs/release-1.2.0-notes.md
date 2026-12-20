# Invid Voice Server 1.2.0

Screen-share viewer counts. The server keeps track of who watches each screen share and tells everyone in the channel. Desktop 1.4.0 shows the count, and the names, on the share and in the channel list.

Channel passwords. Channel managers can set a password on any voice channel except the default one, from the desktop app or the panel. Joining needs the password, except for channel managers, people already inside, people reconnecting into their kept seat, and anyone moved in by someone who may move people. After five wrong passwords in a minute, that connection has to wait. Only a hash of the password is stored, and it is never sent to the app. Adding or changing a password removes nobody.

Voice comes before screen share. The relay no longer lets screen-share video fill a listener's queue: video waits once 256 KiB is queued, so speech isn't held up behind seconds of video on a slow connection.

The server now lists the optional features it supports. Desktop apps from before 1.4.0 will start showing channel user limits and descriptions that they hid on 1.1 servers.

Update the server before deploying desktop 1.4.0. Older desktop apps keep working, without viewer counts or password prompts; they can't join a passworded channel unless someone moves them in.
