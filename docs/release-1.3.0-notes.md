# Invid Voice Server 1.3.0

Polls, as in Discord. People can post a poll in any text or voice channel, or a thread. A poll has a question, 2 to 10 answers, one or several choices, and a length from 1 hour to 2 weeks. People can vote, change or remove their vote until the poll closes, and see who chose each answer. The author, or anyone who can manage messages, can end a poll early. Polls close on time by themselves, and every change reaches the channel live. Desktop 1.5.0 shows them.

Polls are not end-to-end encrypted. The server stores the question, the answers and the votes in plain text so that it can count them, and everyone who can see the channel can see who voted for what.

A new channel permission, Create polls (`poll.create`), decides who may post a poll. The upgrade gives it to everyone, and it can be changed per role and per channel from the desktop app or the panel. Posting a poll follows the same rules as sending a message: slow mode, timeouts and locked threads all apply.

The database moves to schema 12, which adds the poll tables. An older server refuses a schema-12 database, so an upgrade that fails its health check restores the copy taken before it, as before.

Desktop apps older than 1.5.0 show a poll as a line of text asking the reader to update. Update the server before deploying desktop 1.5.0, which hides Create poll on older servers.
