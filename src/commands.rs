//! Bot command parsing (protocol §3.3, §3.11).
//!
//! A slash command is an **ordinary chat message** whose content begins with
//! `/name` or `/name@handle`, with the bot's wallet in the envelope's
//! `mentions[]`. There is no command message type — which is what lets commands
//! reuse moderation, mute, rate limits and reports unchanged, and what makes
//! them indistinguishable from chat to a hostile relay.
//!
//! The consequence bot authors must understand: because a node cannot identify
//! command traffic, it cannot rate-limit invocations either. **Per-invoker
//! limiting is your job**, and it is also where it belongs — only your bot knows
//! what a given command costs it to answer.

/// A parsed command invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCommand {
    /// Command name, lowercased. Never includes the leading `/`.
    pub name: String,
    /// Arguments split on whitespace, **with original casing preserved**.
    ///
    /// `/c KLV` yields `["KLV"]` — see [`parse_command`] for why lowercasing
    /// these would be a bug.
    pub args: Vec<String>,
    /// The `@handle` the user typed, lowercased, or `None`.
    pub handle: Option<String>,
    /// Whether this invocation is addressed to the calling bot.
    pub addressed: bool,
    /// Everything after the command token, starting at the first argument
    /// character. Inner spacing is preserved, so a bot wanting the raw prompt
    /// should use this rather than re-joining `args`.
    pub rest: String,
}

/// Parse a chat message as a bot command invocation.
///
/// `content` must be the **plaintext** message — in an encrypted channel the
/// text arrives as ciphertext and the bot decrypts first. `mentions` stays
/// plaintext either way (protocol §3.3), which is how a bot learns it was
/// addressed without reading the text.
///
/// Returns `None` when the message is not a command.
///
/// `addressed` is true when:
///  - the typed `@handle` matches `my_handle` (case-insensitively) — this wins
///    outright; or
///  - NO `@handle` named a different bot, AND either `mentions` contains
///    `my_address` or the message named nobody at all.
///
/// A handle naming another bot is decisive over `mentions` too, not just over
/// the fallback. `mentions` is plaintext and set by whoever sent the message, so
/// otherwise a crafted message could name one bot by handle while listing every
/// bot's address, and all of them would answer — each reply spending that bot's
/// own wallet and rate budget. (This exact bug shipped in `@ogmara/sdk` 0.57.0
/// and was fixed in 0.57.1; it is not reproduced here.)
///
/// **A bare `/foo` with no handle and no mentions is addressed to EVERY bot in
/// the channel** — none of them can tell it was meant for another. Fall through
/// silently on a command you do not implement; replying "unknown command" makes
/// a three-bot channel answer every typo three times.
pub fn parse_command(
    content: &str,
    mentions: &[String],
    my_address: &str,
    my_handle: Option<&str>,
) -> Option<ParsedCommand> {
    let rest_of_line = content.strip_prefix('/')?;
    if rest_of_line.is_empty() {
        return None;
    }

    // Split the command token from the arguments at the first whitespace.
    let (token, rest) = match rest_of_line.find(char::is_whitespace) {
        Some(i) => (&rest_of_line[..i], rest_of_line[i..].trim_start()),
        None => (rest_of_line, ""),
    };

    // `name@handle` — both halves exclude `@`, so `/a@@b` and `/a@b@c` fail to
    // parse rather than yielding a handle that contains `@`.
    let (raw_name, raw_handle) = match token.split_once('@') {
        Some((n, h)) => {
            if h.is_empty() || h.contains('@') {
                return None;
            }
            (n, Some(h))
        }
        None => (token, None),
    };

    // LOWERCASE THE COMMAND TOKEN ONLY — never the arguments.
    //
    // Mobile keyboards autocapitalise the first character of an empty composer,
    // so `/C KLV` is what users actually send and must resolve to `c`. But
    // lowercasing the whole message turns `KLV` into `klv` and the bot looks up
    // a different asset. A test written with `/c btc` passes either way, which
    // is exactly why this is easy to ship broken.
    let name = raw_name.to_ascii_lowercase();
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return None;
    }

    let handle = raw_handle.map(str::to_ascii_lowercase);
    let handle_is_mine = match (&handle, my_handle) {
        (Some(h), Some(mine)) => *h == mine.to_ascii_lowercase(),
        _ => false,
    };
    let names_another_bot = handle.is_some() && !handle_is_mine;
    let mentioned_me = mentions.iter().any(|m| m == my_address);
    let unaddressed = handle.is_none() && mentions.is_empty();

    Some(ParsedCommand {
        name,
        args: rest.split_whitespace().map(str::to_string).collect(),
        handle,
        addressed: handle_is_mine || (!names_another_bot && (mentioned_me || unaddressed)),
        rest: rest.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: &str = "klv1me";
    const OTHER: &str = "klv1other";

    fn no_mentions() -> Vec<String> {
        vec![]
    }

    #[test]
    fn non_commands_return_none() {
        assert!(parse_command("hello", &no_mentions(), ME, None).is_none());
        assert!(parse_command("", &no_mentions(), ME, None).is_none());
        assert!(parse_command("/", &no_mentions(), ME, None).is_none());
        // A mid-message slash is a path, a date or an and/or — not a command.
        assert!(parse_command("see and/or this", &no_mentions(), ME, None).is_none());
    }

    #[test]
    fn lowercases_the_token_but_never_the_arguments() {
        let p = parse_command("/C KLV", &no_mentions(), ME, None).unwrap();
        assert_eq!(p.name, "c");
        assert_eq!(p.args, vec!["KLV"], "argument casing must survive");

        let p = parse_command("/Chart BTC-USD Weekly", &no_mentions(), ME, None).unwrap();
        assert_eq!(p.name, "chart");
        assert_eq!(p.args, vec!["BTC-USD", "Weekly"]);
    }

    #[test]
    fn rejects_a_malformed_name() {
        assert!(parse_command("/Fo-o", &no_mentions(), ME, None).is_none());
        assert!(parse_command("/über", &no_mentions(), ME, None).is_none());
    }

    #[test]
    fn rejects_a_handle_containing_at() {
        assert!(parse_command("/a@@b", &no_mentions(), ME, None).is_none());
        assert!(parse_command("/a@b@c", &no_mentions(), ME, None).is_none());
        assert!(parse_command("/a@", &no_mentions(), ME, None).is_none());
    }

    #[test]
    fn a_handle_naming_another_bot_beats_mentions() {
        // The sdk-js 0.57.0 bug, not reproduced here: `mentioned_me` must NOT
        // short-circuit ahead of the handle check. `mentions` is plaintext and
        // set by the sender, so otherwise one crafted message naming bot B by
        // handle while listing every bot's address makes ALL of them reply.
        let mentions = vec![ME.to_string(), "klv1otherbot".to_string()];
        let p = parse_command("/c@otherbot KLV", &mentions, ME, Some("mybothandle")).unwrap();
        assert_eq!(p.handle.as_deref(), Some("otherbot"));
        assert!(!p.addressed);
    }

    #[test]
    fn my_own_handle_wins_even_when_someone_else_is_mentioned() {
        let mentions = vec![OTHER.to_string()];
        let p = parse_command("/c@mine KLV", &mentions, ME, Some("MINE")).unwrap();
        assert!(p.addressed, "handle match is case-insensitive and decisive");
    }

    #[test]
    fn mention_of_me_addresses_me_when_no_handle_was_typed() {
        let p = parse_command("/c KLV", &[ME.to_string()], ME, None).unwrap();
        assert!(p.addressed);
    }

    #[test]
    fn mention_of_another_bot_does_not_address_me() {
        let p = parse_command("/c KLV", &[OTHER.to_string()], ME, None).unwrap();
        assert!(!p.addressed);
    }

    #[test]
    fn a_bare_command_addresses_every_bot() {
        // Deliberate — no bot can tell it was meant for another. This is why a
        // bot must fall through SILENTLY on a command it does not implement.
        let p = parse_command("/help", &no_mentions(), ME, None).unwrap();
        assert!(p.addressed);
        assert!(p.handle.is_none());
    }

    #[test]
    fn never_panics_on_adversarial_input() {
        // A panic here is a REMOTE CRASH in a bot's message loop: `find()` gives
        // a BYTE index and the code then slices with it, so a multi-byte
        // character straddling that index would panic on a non-char-boundary.
        let inputs = [
            "/", "//", "///", "/a@", "/a@@b", "/a@b@c", "/@", "/@a",
            "/c\u{00A0}KLV",          // non-breaking space (is_whitespace = true)
            "/描述 KLV",                // multi-byte immediately after the token
            "/c 描述",                  // multi-byte in the arguments
            "/c\u{1F469}\u{200D}\u{1F4BB}", // astral + ZWJ, no whitespace
            "/c\n\nmultiline\nbody",
            "/c\t\ttabs",
            "/c   ",                   // trailing whitespace only
            "/\u{1F600}",              // emoji as the whole token
            "/c@\u{1F600}",            // emoji handle
            "/_", "/0", "/___", "/000",
        ];
        for input in inputs {
            // Must return, never panic. The answer may be None.
            let _ = parse_command(input, &no_mentions(), ME, Some("mine"));
            let _ = parse_command(input, &[ME.to_string()], ME, None);
        }
        // Long input: linear, no unbounded blowup.
        let long = format!("/c {}", "x ".repeat(50_000));
        let p = parse_command(&long, &no_mentions(), ME, None).unwrap();
        assert_eq!(p.args.len(), 50_000);
        // A very long single token must not panic either.
        let long_token = format!("/{}", "a".repeat(100_000));
        assert!(parse_command(&long_token, &no_mentions(), ME, None).is_some());
    }

    #[test]
    fn no_arguments_and_inner_spacing() {
        let p = parse_command("/about", &no_mentions(), ME, None).unwrap();
        assert_eq!(p.args, Vec::<String>::new());
        assert_eq!(p.rest, "");

        let p = parse_command("/ask  what is  Klever?", &no_mentions(), ME, None).unwrap();
        assert_eq!(p.args, vec!["what", "is", "Klever?"]);
        assert_eq!(p.rest, "what is  Klever?", "inner spacing is preserved");
    }
}
