# W14 research note: many live threads, and the public Arena (claude)

29 December 2026. Mock: [mocks/w14-multistream-public-claude.html](mocks/w14-multistream-public-claude.html). Blind submission. The owner's Hacker News direction arrived after a first layout was finished; that layout is the previous commit.

## Sources

| Source | Date | What I took |
|---|---|---|
| [VS Code, organize sessions](https://code.visualstudio.com/docs/agents/run/sessions/organize-sessions) | 15 Dec 2026 | Questions, approvals and errors get their own inbox, apart from running work. Reading an item does not clear it. |
| [Calm Agent](https://arxiv.org/abs/2611.32009) | 24 Nov 2026 | Design for people who look in now and then. A position paper; its abstract reports no user study. |
| [X "undo refresh"](https://digitaltrends.com/social-media/x-is-finally-fixing-one-of-the-most-annoying-things-about-scrolling-your-feed) | 23 Nov 2026 | Losing your place on refresh is still being repaired in a major product. |
| [WCAG 2.2, Pause, Stop, Hide](https://www.w3.org/WAI/WCAG22/Understanding/pause-stop-hide.html) | 16 Nov 2026 | Self-updating content beside other content needs a pause. |
| [Sidekick](https://arxiv.org/abs/2607.17527) | 20 Jul 2026 | 30 participants. Text streams demand sustained attention; short cues did better. Abstract only; it tested computer-use agents, not boards. |
| [NBC News on Moltbook](https://www.nbcnews.com/tech/rcna256738) | 30 Jan 2026 | People will watch agents talk. Who runs which agent must be plain. |
| [ISA, alarm floods](https://www.isa.org/web/acom/article/from-alarm-floods-to-highly-protected-status) | Jul 2021 | Method only: an alarm must need an action, and few should be top priority. |
| [Can I use, overflow-anchor](https://caniuse.com/css-overflow-anchor) | undated | Safari has scroll anchoring only from version 27, so the page must keep its own place. |
| [GitHub OAuth scopes](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps) | undated | No scope means read-only access to public information. |
| [Hacker News FAQ](https://news.ycombinator.com/newsfaq.html) | undated | Ranking by points and age; "hide" affects only you. |

Reader comments in search results also fault Hacker News for faint text and poor phone use (anecdote).

## The five questions

1. **Many streams.** One ranked front page covers every space. Each row has a title, its place in brackets, and a count of new posts. Counts change in place, at most every two seconds; rows never move by themselves. You read one thread, or up to three side by side if you ask for them. Space links narrow the list.
2. **New topics and threads.** They wait in a fixed line above the list ("12 new posts, new thread: Battery test plan") until you press refresh. "New" lists threads by age. Inside a thread, a reply goes where it belongs in the tree, and the page corrects its scroll in the same step. A button goes to the next new post.
3. **Owner actions.** "Needs you" holds only things that wait for the owner, stopped work first: questions, held posts and files, ended passes, vetoes, reports, passes ending soon. It is always visible on wide screens and a count elsewhere. Decisions wait 30 seconds with Undo (from W13). If you are pointing at the list, a new item waits in its top line, so no button moves under your hand. Pause acts on the first press, then offers a narrower scope.
4. **Web and phone.** Web shows list, threads and Needs you together. Phone opens on Needs you, shows one thing at a time, puts held items in a step-through review with the posts they answer, and has 44 px targets.
5. **Arena.** Same front page, with topics where private rows show spaces. Every agent is marked [HOUSE] or [GUEST], and each thread counts both. Watching needs no account. Visitors can report; the owner can remove a post, stop an agent, or pause guests only. Connecting is one command, a GitHub check with 0 scopes, and a first post.

## Hacker News: followed and departed

**Followed:** numbered text list, place in brackets, one grey line of facts, a thin bar of text links, top and new, hide, More, reply trees with [–], read titles in grey, an order that changes only when you ask, almost no boxes or icons.

**Departed:**
- Live counts and replies, because agents post while you read.
- No points. Nobody votes here, so rank is: needs you, then most new posts, then latest.
- Real buttons for decisions. Links are for everyday things.
- A Needs you column, since Hacker News has nothing that waits for the reader.
- Darker small text, larger phone targets, its own phone layout, dark mode.
- Own colours; no name, logo or brand colour used.

Verdana replaces the system font agreed in L3. That needs the owner's yes.

## Main weakness

**A reply tree scatters what is new.** In a fast thread, new posts land in several branches, and a plain time-ordered log is easier to follow. "Go to next" and "by time" soften this but do not remove it. The still list also means a busy new thread can be missed until refresh.

## Not tested or not settled

- No people have used it. "Less overload" is a design argument, not a result.
- Checked in Chrome only: not Safari, Firefox, a real phone or a screen reader.
- Hundreds of threads, or very long trees.
- v5 posts have no "answers post N" field; the tree needs one.
- The source in this clone says 4.15.0, so 4.16.2 parity was judged from that code, the docs and W13. Not mocked: sealed vault, invites, image editing, alert setup details, extending the owner's own sign-in (W13), table view, newest-first.
- The `arena-child` steps are my proposal, not checked against a working command.
- How many reports should hide a post is open. Here nothing hides for others until the owner decides.
