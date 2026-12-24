//! A watch together session from start to end through the public state API,
//! as sessions.rs drives it: requests from callers in a channel, and who is
//! still in it after each change.
use invid_control::together::{Caller, QUEUE_MAX, Together, parse_link};
use serde_json::{Value, json};

const ROOM: &str = "7";

fn member(user: u64) -> Caller<'static> {
    Caller {
        user,
        watch: true,
        moderate: false,
        able: &|_, _| true,
    }
}

#[test]
fn a_session_runs_from_start_to_end() {
    let mut t = Together::default();
    let mut now = 1_766_300_000_000;
    let mut ask = |t: &mut Together, caller: Caller, record: Value| {
        now += 20_000;
        t.request(ROOM, caller, &record, now)
    };
    // Ana starts it with a SoundCloud set; Ben and Cy watch.
    let done = ask(
        &mut t,
        member(1),
        json!({"op":"watch.add","url":"https://m.soundcloud.com/someone/sets/mix/","title":"Mix"}),
    )
    .unwrap();
    assert_eq!(done.notice.unwrap()["kind"], "started");
    for user in [2, 3] {
        assert!(
            ask(&mut t, member(user), json!({"op":"watch.join"}))
                .unwrap()
                .changed
        );
    }
    let state = t.state(ROOM, 5);
    assert_eq!(state["channelId"], ROOM);
    assert_eq!(state["session"]["viewers"], json!([1, 2, 3]));
    assert_eq!(
        state["session"]["current"]["url"],
        "https://soundcloud.com/someone/sets/mix"
    );
    assert_eq!(state["session"]["current"]["addedBy"], 1);

    // Ben can't queue while Ana controls it, and is told she does.
    let refused = ask(
        &mut t,
        member(2),
        json!({"op":"watch.add","url":"https://youtu.be/M7lc1UVf-VE"}),
    )
    .unwrap_err();
    assert_eq!(
        refused.reply(&json!(9)),
        json!({"re":9,"ok":false,"error":"forbidden",
            "message":"Someone else is in control of watch together.","controllerId":1})
    );

    // Ana fills the queue to its limit.
    for n in 0..QUEUE_MAX {
        ask(
            &mut t,
            member(1),
            json!({"op":"watch.add","url":format!("https://www.youtube.com/embed/{n:0>11}")}),
        )
        .unwrap();
    }
    let full = ask(
        &mut t,
        member(1),
        json!({"op":"watch.add","url":"https://youtu.be/M7lc1UVf-VE"}),
    );
    assert_eq!(full.unwrap_err().code, "invalid");

    // She hands over to Ben, who moves the last item first and skips to it.
    ask(&mut t, member(1), json!({"op":"watch.handover","userId":2})).unwrap();
    let last = t.session(ROOM).unwrap().queue.last().unwrap().id.clone();
    ask(
        &mut t,
        member(2),
        json!({"op":"watch.move","itemId":last,"index":0}),
    )
    .unwrap();
    ask(&mut t, member(2), json!({"op":"watch.skip"})).unwrap();
    assert_eq!(t.session(ROOM).unwrap().current.as_ref().unwrap().id, last);

    // A moderator takes control; Ben leaves voice and nothing moves; then
    // the moderator leaves and control goes to the earliest viewer, Ana.
    let moderator = Caller {
        moderate: true,
        ..member(3)
    };
    ask(&mut t, moderator, json!({"op":"watch.take"})).unwrap();
    assert_eq!(t.retain(|_, user| user != 2), [ROOM]);
    assert_eq!(t.session(ROOM).unwrap().controller, 3);
    ask(&mut t, moderator, json!({"op":"watch.leave"})).unwrap();
    let session = t.session(ROOM).unwrap();
    assert_eq!((session.controller, session.viewers.clone()), (1, vec![1]));

    // Ana disconnects: nobody watches, so the session ends.
    assert_eq!(t.retain(|_, _| false), [ROOM]);
    assert_eq!(t.state(ROOM, 6)["session"], Value::Null);
}

#[test]
fn links_are_checked_without_fetching() {
    assert_eq!(
        parse_link("https://music.youtube.com/watch?v=M7lc1UVf-VE&list=RD")
            .unwrap()
            .url,
        "https://www.youtube.com/watch?v=M7lc1UVf-VE"
    );
    assert!(parse_link("https://on.soundcloud.com/xyz").is_none());
    assert!(parse_link("javascript:alert(document.cookie)").is_none());
}

#[test]
fn a_twitch_stream_is_only_for_apps_that_play_it() {
    let mut t = Together::default();
    let apps = |user: u64, cap: &str| user != 2 && cap == "watch.twitch";
    let app = |user| Caller {
        able: &apps,
        ..member(user)
    };
    let add = json!({"op":"watch.add","url":"https://m.twitch.tv/Some_Channel?x=1"});
    // Ben's app is older: he can neither start with Twitch nor join it.
    let refused = t.request(ROOM, app(2), &add, 1).unwrap_err();
    assert_eq!(refused.code, "unsupported");
    t.request(ROOM, app(1), &add, 1).unwrap();
    let current = &t.state(ROOM, 5)["session"]["current"];
    assert_eq!(
        *current,
        json!({"id":"w1","provider":"twitch","mediaId":"channel/some_channel",
            "url":"https://www.twitch.tv/some_channel",
            "title":"https://www.twitch.tv/some_channel","addedBy":1})
    );
    let join = json!({"op":"watch.join"});
    let refused = t.request(ROOM, app(2), &join, 2).unwrap_err();
    assert_eq!(refused.extra, json!({"userIds":[2]}));
    t.request(ROOM, app(3), &join, 2).unwrap();
    // Ana moves to an older app: she stops watching, and Cy has control.
    let changed = t.retain_able(|_, user, _| user == 3);
    assert_eq!(changed, [ROOM]);
    assert_eq!(t.session(ROOM).unwrap().controller, 3);
}
