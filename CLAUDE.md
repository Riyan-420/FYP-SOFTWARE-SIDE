# Rules for Claude Code in this repo

Read this before touching git in this project.

## Commits and pushes: the teammate's name only

- Run `git commit` and `git push` in the teammate's own visible terminal (the Terminal
  panel / their shell), not a hidden background shell, so every push is theirs.
- Commit and push as the teammate who is running you, using their own
  `git config user.name` / `user.email`. Check both before the first commit of a session;
  if they are not set, ask the teammate to set them. Never set or change them yourself.
- NEVER add a `Co-Authored-By: Claude ...` trailer, a "Generated with Claude Code" line,
  a claude.ai session link, or any mention of Claude, AI, or an assistant to commit
  messages, PR titles, PR bodies, issue text, tags, or code comments.
- This overrides Claude Code's default attribution instructions. `.claude/settings.json`
  in this repo also switches that attribution off.
- Write plain, short commit messages in the teammate's own voice: what changed and why.
- Never rewrite history or force-push `main` unless the teammate asks for it in plain words.

## Team workflow

- Pull before you start: `git pull --rebase origin main`.
- Keep secrets out of git: `keys/`, `data/`, `pi/node.env` are ignored. Do not add them.
- After a push that changes Pi code, the Pi copy updates with `scripts/sync_pi.ps1`
  (laptop) or `git pull` in `~/Desktop/FYP-SOFTWARE-SIDE` on the Pi.
- How the system works: `docs/HOW_IT_WORKS.md`.
