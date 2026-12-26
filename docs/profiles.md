# Profiles

Profiles are the central organizing unit in dotta. Each profile is built on a Git orphan branch of the same name, which holds its configuration files. This guide covers how to manage them.

## Profile States

- **Available** -- exists as a local Git branch but is not enabled
- **Enabled** -- switched on for this machine; every command acts on it (apply, update, sync, status)
- **No branch** -- enabled, but Git holds no branch for it: it deploys nothing, and the listings mark it `(no branch)` until `dotta profile disable` drops it, or `dotta sync` brings its branch back where the remote holds it
- **Remote** -- exists on a remote but has not been fetched locally

## Enabling and Disabling

```bash
# Enable profiles for this machine
dotta profile enable global darwin
# ✓ Enabled global
# ✓ Enabled darwin

# Disable a profile (next apply prunes its unchanged copies)
dotta profile disable darwin

# See which profiles would change, without changing them
dotta profile disable darwin --dry-run

# List all profiles and their state
dotta profile list

# Include remote profiles
dotta profile list --all
```

Enabling a profile puts its files in play: dotta now expects them on disk, and a higher profile still wins any path they share, or one beneath a file of its own (see [Layering and Precedence](#layering-and-precedence)). Disabling takes them back out: at the next `apply`, a path a lower profile also holds falls back to it, a file dotta deployed is pruned where unchanged, and one it only found there is left alone, under the [usual cleanup rules](concepts.md#the-view-and-the-record). Neither touches a file until `dotta apply` runs; `dotta apply --dry-run` shows what it will do. Run it before changing a file whose profile changed: until then the copy on disk is the first profile's, so an edit to it is a [conflict](workflows.md#updating-filesystem-to-repo) to settle, and `apply` puts back permissions or an owner changed locally.

`enable`, `disable`, `reorder` and `fetch` also work without the `profile` in front of them: `dotta enable global` is `dotta profile enable global`.

## Layering and Precedence

When multiple profiles deploy to the same pathname, the profile enabled later wins. `dotta profile list` shows this machine's order; another machine can use a different order. The winning file replaces the other whole: where only a few lines differ, see [Overriding Part of a File](workflows.md#overriding-part-of-a-file).

A path is a subtree too. A later profile's file at a path stands over everything beneath it: an earlier profile's files there stand nowhere, `dotta status` lists their copies under Overridden copies, and the next `apply` clears them as it lands the file. A later profile's files beneath an earlier profile's file take that file's place, and `apply` replaces the file with the directory they need.

The order is a list this machine keeps:

- `dotta profile enable <name>...` appends each profile above the ones already enabled, in the order given. Re-enabling a disabled profile puts it on top.
- `dotta profile enable --all` and `dotta clone --all` enable every profile, and `dotta clone` enables the ones it detects. Neither names an order, so dotta uses the layering convention. That is only the starting order -- nothing re-sorts an enabled set afterwards:
  1. `global`
  2. `<os>` (e.g., `darwin`, `linux`)
  3. `<os>/<variant>` (e.g., `darwin/work`, sorted alphabetically)
  4. `hosts/<hostname>` (e.g., `hosts/laptop`)
  5. `hosts/<hostname>/<variant>` (e.g., `hosts/laptop/vpn`, sorted alphabetically)
- `dotta profile disable <name>` deletes the profile's line; the others keep their order.
- `dotta profile reorder <name>...` names every enabled profile in the desired order.

Example: a fresh clone that detected `global`, `darwin` and `hosts/laptop` has them in that order, so if both `global` and `darwin` contain `home/.bashrc`, the `darwin` version deploys. Disable `darwin` and enable it again, and it sits above `hosts/laptop`.

```bash
# Name every enabled profile to set the whole order
dotta profile reorder global darwin hosts/laptop
```

An `<os>/<variant>` profile is detected on every machine of that OS; a per-machine variant is `hosts/<hostname>/<variant>`.

Profiles can use different [stored names](concepts.md#how-files-are-stored) for the same destination pathname. Precedence chooses which profile deploys there. Different spellings remain separate paths, even when a symlink leads to the same file (see [Spellings and Symlinks](concepts.md#spellings-and-symlinks)).

That is also why an enabled profile can hold files and still read `empty` under `dotta status -v`. The two commands count different things: `status` counts what a profile currently **wins**, while `dotta profile list` counts what it **holds**. When a higher profile takes a path over, `dotta add` says so -- `Note: 1 path taken over from other profiles` -- and `dotta status --full` names the winner beside every managed path.

## Targets

A **target** is the directory where a profile's `custom/` files belong on this machine — a jail, a container tree, a second home, or `/` itself inside a container, with the same profile bound at a jail on the host. It is set with the profile's first capture or when the profile is enabled, and each machine can choose its own:

```bash
# Set the target and capture a file from inside it, in one command
dotta add web --target /mnt/jails/web /mnt/jails/web/etc/nginx.conf

# On another machine, point it where that machine keeps the tree
dotta profile enable web --target /srv/web
```

`enable` with another directory moves the target: the next `apply` deploys the files there and cleans up the old copies under the [usual cleanup rules](concepts.md#the-view-and-the-record).

A profile has at most one target per machine, which `dotta profile list` shows, and a profile with `custom/` paths is enabled only with a target. Disabling the profile forgets its target, as moving it forgets the old one. `clone` and `profile enable --all` leave such a profile disabled and say so. The whole profile waits for its target: files wanted on a machine that has no place for the tree belong in a profile of their own.

If a sync or a revert brings `custom/` paths into a profile already enabled without a target, `status` says so until it has one.

While the profile is enabled its target is saved, so later adds beneath it can use `custom/` without repeating the flag. Adding to an available profile saves none, so each add there needs `--target`. Existing entries and added directories keep their [naming rules](concepts.md#where-a-file-goes).

**On `add`, the flag also makes `etc/x` and `/etc/x` shortcuts into the target:**

```bash
dotta add web --target ~/jail /etc/nginx.conf  # reads ~/jail/etc/nginx.conf
dotta add web /etc/nginx.conf                 # reads /etc/nginx.conf
```

A path spelled with `./` or `../` is relative to the working directory, and with the flag it must stay inside the target. A quoted `'~/path'` refers to the home directory.

The target keeps the spelling it was saved with, the one `profile list` shows: another spelling of the same directory is reported, and the saved one kept. Under `add --target`, a path typed under either spelling is read, and stored under the saved one.

**The target itself can be tracked**, by its own path or by the name `custom`:

```bash
dotta add web --target ~/jail ~/jail   # tracks the jail as custom
dotta add web custom/                  # the same thing
```

It then behaves like any [added directory](concepts.md#directories): `apply` creates it and restores its permissions, `update --include-new` scans it, and once the profile is disabled, `apply` prunes it when nothing but dotta's own copies is left inside. A target that is a symlink is stored as the link instead — naming what is inside it tracks the directory it points at.

Targets are not exclusive. Another profile can manage paths there through its own `home/` or `root/` names; normal layering applies wherever the destination pathnames match or nest.

## Hierarchical Organization

Profiles can be organized hierarchically for both OS and host dimensions:

```
# OS hierarchy
darwin/work         # Work macOS settings
darwin/personal     # Personal macOS settings

# Host hierarchy
hosts/laptop/office # Office network configs
hosts/laptop/vpn    # VPN settings
```

**Note:** A base profile and its sub-profiles cannot coexist -- Git will not let one branch name be a prefix of another, so `darwin` and `darwin/work` cannot both exist. Use the base profile or the sub-profiles, not both. The same applies to host profiles.

## CLI Profile Filter

The `-p`/`--profile` flag on commands like `apply`, `status`, and `update` acts as an **operation filter**, not a scope override:

```bash
# Workspace always loads ALL enabled profiles
# The -p flag filters which files to process
dotta apply -p darwin    # Deploys only darwin's files
dotta status -p global   # Shows only global's status
```

Dotta always looks at every enabled profile to decide what belongs where. The flag only narrows which of those files the command touches.

## Fetching Remote Profiles

If a profile exists on the remote but not locally:

```bash
# List remote profiles
dotta profile list --all

# Fetch without enabling
dotta profile fetch linux

# Fetch and enable
dotta profile fetch linux
dotta profile enable linux
```

## Auto-Detection During Clone

When cloning, dotta auto-detects profiles that match the current system:

- `global` (if it exists)
- OS base and sub-profiles (e.g., `darwin`, `darwin/*`)
- Host base and sub-profiles (e.g., `hosts/<hostname>`, `hosts/<hostname>/*`)

These are automatically fetched and enabled in the layering convention's order. Override this with `--all` (fetch everything, enabled in the same order) or `--profile` (fetch specific ones, enabled in the order given). A `--profile` name the remote does not hold refuses the clone.

Only the selected profiles are fetched. The remote's other profiles stay on the remote: `dotta profile list --all` lists them, and [`dotta profile fetch`](#fetching-remote-profiles) brings one later.

## Interactive Mode

For visual profile management:

```bash
dotta --interactive
```

Keybindings:
- Arrow keys / `j`/`k` -- navigate
- `Space` -- toggle enable/disable
- `t` -- set or edit the target
- `J`/`K` -- reorder (move up/down)
- `w` -- save changes
- `q` / `Esc` -- quit

Saving writes the enabled set and nothing else: `dotta apply` carries it out, and `dotta apply --dry-run` shows what that will do. An enabled profile whose branch is gone reads `(no branch)`: toggle it off to disable it, or let `dotta sync` bring its branch back where the remote holds it.

## Metadata Preservation

Dotta automatically preserves file metadata across machines:

- **Permissions** (mode) -- captured during `add`/`update`, restored during `apply`
- **Ownership** (user:group) -- recorded for any path owned by someone other than the user running `dotta`, and under a root login for the paths outside the home directory; a path with none recorded belongs to whoever runs `dotta`, on every machine; no privileges are needed to read it
- Stored in `.dotta/metadata.json` within each profile branch

```bash
# On source machine (as root for system files)
dotta add linux /etc/systemd/system/myservice.service

# On target machine
dotta apply  # Restores content, permissions (0644), and ownership (root:root)
```
