# Field Theory CLI

Sync and store all of your X/Twitter bookmarks locally. Search, classify, and make them available to Claude Code, Codex, or any agent with shell access.

Free and open source. Works on **macOS** and **Windows**.

## Install

```bash
npm install -g fieldtheory
```

Requires **Node.js 22+** and **Google Chrome**.

## Quick start

```bash
# 1. Sync your bookmarks
ft sync

# 2. Search them
ft search "distributed systems"

# 3. Explore
ft viz
ft categories
ft stats
```

---

## Platform support

| Feature | macOS | Windows | Linux |
|---------|-------|---------|-------|
| Auto cookie sync (`ft sync`) | ✅ | ⚠️ See below | ❌ |
| Manual cookie sync (`ft sync --csrf-token`) | ✅ | ✅ | ✅ |
| OAuth API sync (`ft sync --api`) | ✅ | ✅ | ✅ |
| Search, list, classify, viz | ✅ | ✅ | ✅ |

---

## Windows — syncing your bookmarks

Chrome 130+ on Windows encrypts its cookie database at the OS level, which blocks automatic extraction. Use the manual method instead:

**Step 1.** Open Chrome and go to [x.com](https://x.com) (make sure you're logged in)

**Step 2.** Press `F12` → **Application** → **Storage** → **Cookies** → `https://x.com`

**Step 3.** Copy the values of `ct0` and `auth_token`

**Step 4.** Run:

```bash
ft sync --csrf-token "YOUR_CT0_VALUE" --cookie-header "ct0=YOUR_CT0_VALUE; auth_token=YOUR_AUTH_TOKEN_VALUE"
```

> Your tokens are used only to call X's API locally — they are never stored separately or sent anywhere else.

### First-time full sync

```bash
ft sync --full --csrf-token "YOUR_CT0_VALUE" --cookie-header "ct0=...; auth_token=..."
```

### Save credentials to avoid retyping

Create a `.env` file in the directory where you run `ft`:

```
FT_CSRF_TOKEN=your_ct0_value
```

> **Note:** `ct0` tokens rotate periodically. If sync returns a 403, repeat Steps 2–4 to refresh them.

---

## Commands

| Command | Description |
|---------|-------------|
| `ft sync` | Sync new bookmarks (incremental) |
| `ft sync --full` | Full history crawl from the beginning |
| `ft sync --classify` | Sync then auto-classify with LLM |
| `ft search <query>` | Full-text search with BM25 ranking |
| `ft list` | Browse bookmarks with filters |
| `ft show <id>` | Show one bookmark in detail |
| `ft viz` | Terminal dashboard — sparklines, categories, domains |
| `ft stats` | Top authors, languages, date range |
| `ft classify` | Classify by category and domain using LLM |
| `ft classify --regex` | Classify using simple regex (no LLM needed) |
| `ft classify-domains` | Classify by subject domain using LLM |
| `ft categories` | Show category distribution |
| `ft domains` | Show domain distribution |
| `ft sample <category>` | Random bookmarks from a category |
| `ft index` | Rebuild search index from local cache |
| `ft status` | Show sync status and data location |
| `ft path` | Print data directory path |
| `ft auth` | Set up OAuth for API-based sync |
| `ft sync --api` | Sync via OAuth v2 API |

---

## Search syntax

Search uses SQLite FTS5 — fast full-text search with BM25 ranking.

```bash
ft search "machine learning"              # simple keyword
ft search '"large language model"'        # exact phrase
ft search "python AND fastapi"            # must contain both
ft search "AI NOT crypto"                 # exclude a term
ft search "rust" --author fasterthanlime  # filter by author
ft search "startup" --after 2024-01-01    # filter by date
ft search "paper" --limit 50             # more results (default: 20)
```

---

## Filtering with `ft list`

```bash
ft list                              # all bookmarks, newest first
ft list --author karpathy            # by author
ft list --category research          # by category (after ft classify)
ft list --domain ai                  # by domain (after ft classify)
ft list --after 2024-06-01           # date filter
ft list --limit 30 --offset 30       # pagination (page 2)
ft list --json                       # JSON output for scripting
```

---

## Classification

Requires [Claude Code](https://docs.anthropic.com/en/docs/claude-code) (`claude` CLI) installed and logged in.

```bash
ft classify                  # categories + domains (LLM)
ft classify --regex          # categories only, fast regex (no LLM)
ft classify-domains          # domains only (LLM)
ft classify-domains --all    # re-classify everything
```

### Categories

| Category | What it catches |
|----------|----------------|
| `tool` | GitHub repos, CLIs, npm packages, open-source projects |
| `security` | CVEs, vulnerabilities, exploits, supply chain |
| `technique` | Tutorials, demos, code patterns, "how I built X" |
| `launch` | Product launches, announcements, "just shipped" |
| `research` | ArXiv papers, studies, academic findings |
| `opinion` | Takes, analysis, commentary, threads |
| `commerce` | Products, shopping, physical goods |

### Domains

`ai` · `finance` · `web-dev` · `devops` · `health` · `startups` · `crypto` · `design` · `science` · `education` · `robotics` · `space` · and more

---

## Agent integration

Once your bookmarks are synced, tell your AI agent:

> "What have I bookmarked about cancer research and how has it progressed?"

> "I bookmarked some open-source AI memory tools. Find the best one and show me how to use it in this project."

> "Every morning, sync my X bookmarks using the ft CLI."

Works with Claude Code, Codex, or any agent with shell access. The agent already knows the `ft` CLI.

---

## Data

All data is stored locally — nothing leaves your machine.

```
~/.ft-bookmarks/          (default, override with FT_DATA_DIR)
  bookmarks.jsonl         ← raw bookmark cache (one JSON object per line)
  bookmarks.db            ← SQLite FTS5 search index + classifications
  bookmarks-meta.json     ← sync metadata (last run, total count)
  oauth-token.json        ← OAuth token if using --api mode
```

### Custom data directory

```bash
# In your shell profile or .env file:
export FT_DATA_DIR=/path/to/your/folder   # macOS / Linux
set FT_DATA_DIR=C:\path\to\your\folder    # Windows
```

### To remove all data

```bash
rm -rf ~/.ft-bookmarks    # macOS / Linux
rmdir /s /q %USERPROFILE%\.ft-bookmarks   # Windows
```

---

## Scheduling

```bash
# macOS / Linux — sync every morning at 7am (crontab -e)
0 7 * * * ft sync --csrf-token "..." --cookie-header "..."

# Windows Task Scheduler — create a basic task pointing to:
ft sync --csrf-token "..." --cookie-header "..."
```

---

## Security

- **Your data stays local.** No telemetry, no analytics, nothing phoned home.
- **Chrome session sync** uses cookies only for the API request — they are never written to disk by this tool.
- **OAuth tokens** are stored with `chmod 600` (owner-only). Treat `~/.ft-bookmarks/oauth-token.json` like a password.
- **The default sync uses X's internal GraphQL API** — the same one x.com uses in your browser. For the official v2 API, use `ft auth` + `ft sync --api`.

---

## Requirements

- Node.js 22+
- Google Chrome (for session-based sync)

---

## License

MIT
