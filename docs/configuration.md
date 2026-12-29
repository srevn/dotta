# Configuration

Dotta is configured through `~/.config/dotta/config.toml`. A fully annotated sample is available at [`etc/config.example.toml`](../etc/config.example.toml).

A missing file means the defaults. A file that cannot be read, does not parse, or holds a key or value dotta refuses stops every command, and the error names the file and the reason. Every value is read in its key's type — `strict_ownership = "yes"` is refused, not read as the default — and the error names the key as `[section] key`.

## Environment Variables

```bash
DOTTA_REPO_DIR       # Override repository location
DOTTA_CONFIG_FILE    # Use a different config file
DOTTA_EDITOR         # Editor for bootstrap/ignore (fallback: VISUAL → EDITOR → vi);
                     # a command line such as "code --wait" runs through /bin/sh, as git runs one
```

## Config Sections

### [core]

```toml
[core]
repo_dir = "~/.local/share/dotta/repo"   # Repository location
strict_ownership = false                 # Abort apply on an unresolvable owner or group, vs warn
auto_detect_new_files = true             # Detect new files in tracked dirs during status and update
```

### [security]

```toml
[security]
confirm_destructive = true    # Prompt before apply removes a file or directory, and before any remove or revert
confirm_new_files = true      # Prompt before adding detected new files
```

### [encryption]

```toml
[encryption]
enabled = false               # Enable encryption (opt-in)
session_timeout = 3600        # Key cache timeout in seconds (0=always prompt, -1=never expire)
auto_encrypt = [              # Patterns for automatic encryption
    ".ssh/id_*",
    "*.key",
]
```

The list is a *selector*: the last rule that reaches a file decides, where a rule reaches a file when it matches the file itself or any directory above it. A `!` rule stands wherever it is put — nothing here is final, unlike `.dottaignore`.

See [Encryption](encryption.md) for the full encryption guide.

### [ignore]

```toml
[ignore]
patterns = [                  # Personal ignore patterns (not shared)
    ".DS_Store",
    "*.personal",
]
respect_gitignore = true      # Read Git's ignore rules where a path stands
```

### [output]

```toml
[output]
verbosity = "normal"   # quiet, normal, verbose
color = "auto"         # auto, always, never
```

Under `auto`, `NO_COLOR` turns colors off and `FORCE_COLOR` on, through a pipe too.

### [commit]

Custom commit message templates with variable substitution:

```toml
[commit]
title = "{host}: {action} {profile}"
body = """
Date: {datetime}
User: {user}
Paths: {count}
Target: {target_commit}

{paths}
"""
```

**Available variables:** `{host}`, `{user}`, `{profile}`, `{action}`, `{action_past}`, `{count}`, `{paths}`, `{date}`, `{datetime}`, `{target_commit}`

A commit names what it changed: each file, and each directory the profile
tracks, whose claim it adds, updates or removes, under its change's heading
(`Added:`, `Updated:`, `Removed:`, or `Deleted:` for an update's or a revert's
removals), as storage paths (`home/.bashrc`, `root/etc/hosts`) — and `{count}`
counts them. Beneath them, under `Internal:`, stand the internal files the commit
changed, such as the `.dottaignore` a profile's first commit creates; `{count}`
leaves them out. A commit that changed only the directories dotta derives above
them says so in one line.

A body line holding variables, every one of which renders empty, is left out
with its newline, so `Target: {target_commit}` shows on a revert alone.
The title always stands.

### [hooks]

```toml
[hooks]
hooks_dir = "~/.config/dotta/hooks"   # Hook script directory
timeout = 30                          # Max execution time (seconds)
```

## Hooks

Hook scripts run before/after operations. Place executable scripts in the hooks directory: the file is the switch — a hook runs where it is executable, and one that is there but cannot run (no execute bit, no regular file) is ignored with a warning naming why.

**Available hooks:** `pre-apply`, `post-apply`, `pre-add`, `post-add`, `pre-remove`, `post-remove`, `pre-update`, `post-update`, `pre-sync`, `post-sync`, `pre-revert`, `post-revert`

**Behavior:**
- A pre-hook fires over a decided run: after the command's preview, before its question, under `-n` too; a run refused, or with nothing to do, fires none
- Pre-hooks can abort operations by exiting with a non-zero status
- A post-hook fires last, once the command has said what it did; a non-zero exit is warned, with the hook's output, and does not affect the operation
- A hook's output is shown beside its failure, and nowhere on success; under `-v` it is shown live, as the hook writes it

**Environment variables passed to hooks:**
- `DOTTA_REPO_DIR` -- repository path
- `DOTTA_CONFIG_FILE` -- the configuration file the run read
- `DOTTA_COMMAND` -- operation name (`apply`, `add`, `remove`, `update`, `sync`, `revert`)
- `DOTTA_PROFILE` -- the profile for add, remove and revert; the space-separated list of profiles for apply, update and sync
- `DOTTA_REMOTE` -- the remote's name (sync hooks)
- `DOTTA_DRY_RUN` -- `"1"` if dry-run, `"0"` otherwise (a post-hook never runs on a dry run)
- `DOTTA_PATH_COUNT` -- number of paths, each a file or a directory: add's arguments as given, the paths an update names, every path a removal takes a claim at, every path a revert's commit changes a claim at, every path an apply changes on disk; `0` for sync
- `DOTTA_PATH_0`, `DOTTA_PATH_1`, ... -- each path

See [`etc/hooks/README.md`](../etc/hooks/README.md) for hook samples and detailed documentation.

## Ignore Patterns

Dotta uses a multi-layered ignore system (in precedence order):

1. **CLI** -- `--exclude` flags (highest priority, per-operation)
2. **Config patterns** -- `[ignore] patterns` in config.toml (user-specific)
3. **Profile `.dottaignore`** -- per-profile overrides, can negate with `!`
4. **Baseline `.dottaignore`** -- repository-wide, machine-local, version-controlled
5. **Git's ignore rules** -- each `.gitignore`, `.git/info/exclude` and `core.excludesFile`, read where each path physically stands (lowest priority)

The layers decide what is new: what `dotta add` picks up while it walks a directory, and what `status` offers beneath a tracked one. A path a profile already holds is not new to it, and the patterns never reach it: `dotta add` leaves it as it stands — `--force` re-captures it — and `dotta update` captures a change to it, whatever the patterns say; only the command's own `--exclude` leaves it out, as it does for `apply` and `update`.

Where Git's rules cannot be read — a `.gitignore` that is a directory, a repository whose configuration does not parse — nothing is taken to be admitted: `dotta add` refuses the path and says what it could not read, `status` and `update` list what the scan could not judge and never offer it, and `dotta ignore --test` says it could not tell; `respect_gitignore = false` turns Git's rules off.

A pattern is matched against the path **as seen from the directory it deploys under** — exactly what a `.gitignore` sitting at `~` (for `home/` files), at `/` (for `root/` files) or at the profile's target (for `custom/` files) would see. So write `.config/Code/Cache/` for `~/.config/Code/Cache` and `etc/ssh/*_key` for `/etc/ssh/ssh_host_*_key`. The leading `home/`, `root/` and `custom/` never appear in a pattern, and nothing above that directory takes part in a match: a `$HOME` that happens to live under `/srv/build` is not caught by `build/`.

`--exclude` on `add`, `apply` and `update` takes the same patterns with the same meaning, and a path as the shell completes it: `-e ~/.config/app/cache` or `-e ./cache` leaves that one out, with everything in it. Quote a pattern, or the shell expands it first: `-e '~/.config/app/*.key'`. `dotta ignore --add` and `--remove` take a path the same way, and write the pattern that names it: `dotta ignore darwin --add ~/.config/app/cache/` adds `/.config/app/cache/`.

Every entry of a pattern list — an `--exclude`, an entry of `[ignore] patterns` or of `auto_encrypt` — is one pattern, read as the line it would be in a `.dottaignore`; an entry that would make no rule there (a comment, a blank, two lines) is refused. The two config lists refuse one spelled from home as well: `~/.cache/` would name a directory called `~`, so write `/.cache/` (or `\~/` for that directory). Both are compiled when the file is loaded, `auto_encrypt` whether or not encryption is enabled, so a bad entry stops every command and the error names its line and column. `dotta ignore` opens a `.dottaignore` in the configured editor exactly as it stands, so a broken one can be mended.

```bash
# Edit the baseline ignore file
dotta ignore

# Edit a profile's ignore file
dotta ignore darwin

# Add a pattern programmatically
dotta ignore --add '*.tmp'                # to baseline
dotta ignore darwin --add '*.tmp'         # to the darwin profile

# See the compiled safety defaults
dotta ignore --list-defaults

# Test if a path would be ignored (any form add accepts; a trailing / tests it as a directory)
dotta ignore --test ~/.config/nvim/node_modules
dotta ignore --test home/.cache/x/
```

**Pattern syntax** follows `.gitignore` conventions: `*` (wildcard), `?` (single char), `[abc]` (class), `!` (negate), a trailing `/` for directories, a leading `/` to anchor at the top of that directory (`/.cache/` is `~/.cache` alone; `.cache/` is every `.cache` directory).

Profile `.dottaignore` files start empty and inherit all baseline patterns. Use `!pattern` in a profile to override a baseline ignore — a *pattern*, not a directory an earlier layer excluded. As in git, an excluded directory is final: with a baseline `.cache/`, `!.cache/keep.conf` does nothing and `!.cache/` is what re-opens it. The same holds for `--exclude`: `-e 'build/' -e '!build/keep'` keeps nothing, while `-e 'build/*' -e '!build/keep'` keeps the file, because a pattern that matches no directory builds no barrier. It holds across Git's ignore rules too: they are read directory by directory beneath the four, so a `!` re-opens the directory it names against them and no more — over a `.gitignore` holding `gen/` and `.env`, `-e '!gen/'` takes `gen/keep.txt` and still leaves `gen/.env` out. `dotta ignore --test` names the rule that excluded a path — for Git's, its file and line — which is the one to clear.

## Bootstrap

Per-profile setup scripts that automate system configuration:

```bash
# Run the enabled profiles' scripts
dotta bootstrap

# Run for specific profiles
dotta bootstrap darwin

# Create/edit a bootstrap script
dotta bootstrap darwin --edit

# List the enabled profiles' scripts, or every profile's
dotta bootstrap --list
dotta bootstrap --list --all

# Preview without executing
dotta bootstrap --dry-run
```

Bootstrap scripts are stored as `.bootstrap` in each profile branch and receive:
- `DOTTA_REPO_DIR`, `DOTTA_CONFIG_FILE`, `DOTTA_PROFILE`, `DOTTA_PROFILES`, `HOME`, `DOTTA_DRY_RUN`

They run as the invoker, never as root. `HOME`, `USER` and `LOGNAME` name the user who typed the command, even when the run obtained root through `sudo`, and `HOME` is the same home directory dotta resolved the `home/` paths against.

Scripts execute in the enabled profiles' layering order, bottom layer first (on a fresh clone: global, then the OS, then the host); `--all` runs every profile's script in the layering convention's order, and named profiles run in the order given. After cloning, dotta prompts to run detected bootstrap scripts (override with `--bootstrap` or `--no-bootstrap`).

## Targets

A profile can be pointed at a directory of its own -- a container, a jail, a chroot -- so that files inside it deploy there on each machine. There is nothing to configure here: a target belongs to the machine, and `dotta profile enable --target` sets it. See [Targets](profiles.md#targets).
