# Workflows

Common day-to-day workflows with dotta.

## The Core Cycle: Add, Apply, Update

### Adding Files and Directories

```bash
# Add files or directories to a profile (first arg is profile name)
dotta add global ~/.bashrc
dotta add darwin ~/.config/fish

# Add a directory (recursively)
dotta add global ~/.config/nvim

# Exclude certain files
dotta add global ~/.config/nvim --exclude '*.log' --exclude 'node_modules/'

# Custom commit message
dotta add global ~/.bashrc -m "Add shell config"

# Preview: what would be added, and where each path would be stored
dotta add --dry-run -v global ~/.config/nvim

# Point a profile at a directory of its own and capture from inside it
dotta add web --target /mnt/jails/web /mnt/jails/web/etc/nginx.conf
```

Where each path lands inside the profile is covered in [How Files Are Stored](concepts.md#how-files-are-stored) and [Targets](profiles.md#targets).

### Deploying

```bash
# Deploy all enabled profiles
dotta apply

# Preview without making changes
dotta apply --dry-run

# Deploy only a specific profile's files
dotta apply -p darwin

# Deploy specific files
dotta apply ~/.bashrc ~/.zshrc

# Deploy one profile's path as a past commit held it
dotta apply darwin:~/.config/nvim@HEAD~1

# Keep the local side of an edited file where its profile changed the same lines
dotta apply --conflicts ours ~/.zshrc

# Force overwrite modified files
dotta apply --force

# Keep orphaned files (prune none, a disabled profile's included)
dotta apply --keep-orphans
```

`apply` performs full synchronization: it deploys new and updated files, and prunes dotta's own unchanged copies of orphaned files — those of disabled profiles, and those deleted from their profiles. It asks before it removes anything; a run that only creates or updates files goes ahead. An edited file whose profile changed too keeps the edit: `apply` merges the profile's change into it, and the next `dotta update` commits the edit. Where the two changed the same lines, `apply` leaves the file as it is and lists it as skipped, until a flag settles it: see [Updating](#updating-filesystem-to-repo). Permissions and owners go back to what the profile records, and `dotta apply -v` names each one it changes.

A profile, or one profile's path, ending in `@<commit>` deploys its files as that commit held them, and commits nothing. `dotta status` then lists them as changes to deploy, `dotta apply` brings the latest version back, and `dotta revert darwin:~/.config/nvim@HEAD~1` makes the old version the profile's.

### A Machine That Already Has Its Own Files

After a clone or a `dotta profile enable`, a file already on the machine that matches the profile is simply taken over, and one holding an older version of the profile's is brought up to date by `dotta apply`. A file whose contents the profile has never had waits for a decision: `dotta status` lists it under Unconfirmed paths, and `dotta apply` leaves it alone until then.

```bash
dotta diff ~/.bashrc                     # Compare the two versions
dotta apply --force ~/.bashrc            # Take the profile's version (this machine's is lost)
dotta update --force ~/.bashrc           # Make this machine's version the profile's, for every machine
dotta add hosts/$(hostname) ~/.bashrc    # Keep this machine's version on this machine only
```

The last creates a profile of this machine's own, [layered](profiles.md#layering-and-precedence) above the others, the first time it runs. Only this machine uses it, but `dotta sync` sends it to the remote like any other profile. Such a copy no longer receives the other profile's changes: where only a few lines are this machine's own, copy those to [a second file](#overriding-part-of-a-file) and take the profile's version instead. Name the files to commit: with no path, `dotta update --force` takes every file `dotta status` lists this way — right after a clone, all of the machine's own — and commits each into the profile `dotta status` shows it from, which every machine using that profile then gets. To stop managing the file instead, `dotta remove <profile> <path>` stops tracking it on every machine and leaves it on disk.

### Overriding Part of a File

A machine's own copy of a shared file replaces it whole, so later changes to the shared file no longer reach that machine. Where only a few lines differ, they can go in a second file instead: the shared file reads it, and only that machine's profile holds it.

| Shared file | Line that reads the second file | Where |
|-------------|---------------------------------|-------|
| `~/.bashrc` | `if [ -f ~/.bashrc.local ]; then . ~/.bashrc.local; fi` | last |
| `~/.zshrc` | `if [ -f ~/.zshrc.local ]; then . ~/.zshrc.local; fi` | last |
| `~/.gitconfig` | `[include] path = ~/.gitconfig.local` | last |
| `~/.tmux.conf` | `source-file -q ~/.tmux.conf.local` | last |
| `~/.ssh/config` | `Include ~/.ssh/config.local` | first, above every `Host` |

In that place the second file wins where both set the same thing: ssh keeps the first value it reads, the others the last. A machine without the second file reads the shared one alone.

```bash
# Where this machine's profile already holds a copy, take the shared file back first.
# A line the diff marks + is this machine's own, to copy to ~/.bashrc.local, or an
# older version of a shared one, to leave behind
dotta git diff global hosts/$(hostname) -- home/.bashrc
dotta remove hosts/$(hostname) ~/.bashrc
dotta apply ~/.bashrc

# Add the line to the shared file, and commit it for every machine
dotta update ~/.bashrc

# Keep the second file on this machine only
dotta add hosts/$(hostname) ~/.bashrc.local
```

Two profiles that both add lines take a second file each, under its own name and with its own line in the shared file: under one name, the higher profile's replaces the other's. Where a program reads no second file, the copy stays, and the `dotta git diff` above marks with `-` what the shared file has and the copy lacks.

### Updating (Filesystem to Repo)

After editing deployed files in place:

```bash
# Commit every modified path back to its profile
dotta update

# Update a specific file
dotta update ~/.bashrc

# Preview changes
dotta update --dry-run

# Also pick up new files in tracked directories
dotta update --include-new

# Keep the local version of an edited file, whatever its profile holds
dotta update --force ~/.bashrc

# Custom commit message
dotta update -m "Update shell config"
```

A plain `update` leaves alone an edited file whose profile changed too since the last `dotta apply`. Where the two changed different lines, `dotta status` lists it under Undeployed changes: `dotta apply` merges them, and the next `dotta update` commits the edit. Where they changed the same lines, or another profile took the file over, it is a conflict; and a file dotta has not confirmed, such as one this machine already had, waits too: `dotta status` lists them under Conflicts and Unconfirmed paths. `dotta apply --force <path>` takes the profile's version; `dotta update --force <path>` keeps the local one, its permissions and owner with it, in the profile `dotta status` names. It never commits a file only the profile changed -- `dotta apply` brings that one to disk -- nor one that became a directory or the other way round. An edited file that already holds the profile's change is `dotta update`'s to commit, and one whose edit the profile already holds is `dotta apply`'s to bring up to date. Permissions and owners the profile changed are set beside the edit, unless the same one was changed locally too. `dotta update --force <path>`, typed before the `apply`, commits the local version whole, over the profile's changes.

Where a file was edited and its profile changed the same line, permission or owner, `dotta diff <path>` shows both changes, and one of four settles them:

| | what the file holds |
|---|---|
| `dotta apply --conflicts ours <path>` | the local side where both changed, and what else each changed in it |
| `dotta apply --conflicts theirs <path>` | the profile's side where both changed, and what else each changed in it |
| `dotta update --force <path>` | the file as it is on disk, whole, and the profile with it |
| `dotta apply --force <path>` | the file as the profile has it, whole |

With no path, `--conflicts` settles every such file, and either `--force` takes every edited one. A binary file, a link and a file another profile took over are left as they are by `--conflicts`: only a `--force` settles those, whole. After `dotta apply --conflicts`, the next `dotta update` commits what the file kept of the local edit.

To delete a file everywhere, delete it and run `dotta update`: see [Removing Files](#removing-files).

### Naming Paths

A path names itself and everything in it. One holding `*`, `?` or `[` is also a pattern, matched as git does: `*` reaches into directories. A `\` before each `\`, `*`, `?` and `[` names that one path, and a leading `!` leaves a path out:

```bash
dotta update ~/.config '!~/.config/secret'   # all of ~/.config but the secret
dotta update '!~/.config/secret'             # everything but the secret
dotta diff '~/.config/*.lua'                 # every .lua file in ~/.config, however deep
```

## Checking Status

```bash
# Full status (local filesystem + remote sync state)
dotta status

# Only filesystem status
dotta status --local

# Only remote sync state
dotta status --remote

# Specific profile
dotta status -p global

# Verbose output
dotta status -v
```

`dotta status` groups paths by what to do about them and tags each one -- `[undeployed]`, `[clean]`, `[modified]`, `[deleted]`, `[orphaned]` and more. A path can carry several tags at once (`[orphaned] [relocated]`), and where a tag needs explaining, status prints a short legend under the group. `dotta status --full` lists every managed path with its state and the profile it comes from.

`dotta status --raw` prints the same items for a program. Each item is eight fields a TAB apart, and ends in a NUL rather than a newline, since a file name can hold a newline; a field with nothing to say holds `-`. To read it in a terminal, run `dotta status --raw | tr '\0' '\n'`.

| # | Field | What it holds |
|---|-------|---------------|
| 1 | tags | the item's tags as status shows them, without brackets, comma-joined: `orphaned,relocated` |
| 2 | section | the group status lists it under: `conflicts`, `unconfirmed`, `squatted`, `displaced`, `unverifiable`, `uncommitted`, `reassigned`, `undeployed`, `new`, `overridden`, `orphaned`, `released` -- or `-` for an unchanged path, which `--full` lists |
| 3 | `active`, `orphan` or `scan` | `active`: an enabled profile claims the path; `orphan`: dotta remembers it, but no enabled profile claims it any more (a disabled profile's, say); `scan`: the search for new files found it -- a new file in a tracked directory, or a directory it could not read |
| 4 | `file` or `directory` | a symlink is a `file` |
| 5 | profile | the profile the path belongs to |
| 6 | other profile | the second profile status names beside the path: the one it is reassigned from, or the one whose file stands above an overridden copy |
| 7 | reason | the reason status gives beside an orphan: `deleted`, `removed`, `not-in-history`, `no-branch`, `never-deployed` |
| 8 | path | the full path, byte for byte, a directory's without a trailing `/` |

Items come in the order status lists them, group by group, with the unchanged paths last. One path can be listed twice, under two values of field 3 -- a tracked directory that cannot be read, for one -- so a script tells items apart by field 3 and the path together. The remote's state is not included, and a program that stops reading early (`head`, `fzf`) is no failure.

A script hands a path back escaped as [Naming Paths](#naming-paths) says:

```bash
# Diff exactly the files status lists under Uncommitted changes
paths=()
while IFS=$'\t' read -r -d '' _ section _ kind _ _ _ path; do
    [[ $section == uncommitted && $kind == file ]] || continue
    path=${path//\\/\\\\} path=${path//\*/\\*} path=${path//\?/\\?} path=${path//\[/\\[}   # just this path
    paths+=("$path")
done < <(dotta status --raw)
(( ${#paths[@]} )) && dotta diff "${paths[@]}"
```

**Remote state** -- `dotta status` and `dotta list --remote` say where each profile stands against its remote, a glyph beside the words: `= up-to-date`, `↑ 2 commits ahead`, `↓ 1 commit behind`, `↕ diverged (1 ahead, 2 behind)`, `• no remote branch` (never pushed there), `− deleted on the remote` (another machine deleted the profile; `− deleted on the remote, 2 commits ahead` where commits made here never reached it), `↻ recreated on the remote` (another machine deleted the profile and created it again; `, 2 commits ahead` likewise). `dotta status` asks the remote first. `dotta list --remote` and `dotta status --no-fetch` ask it nothing, and neither does a `dotta status` that cannot reach it: their section is then titled `Remote sync status (origin, as last seen)`, and shows each profile as it stood at the last fetch, so a profile deleted or recreated on the remote since shows there as it last stood. What `dotta sync` does with each is in [Syncing with Remote](#syncing-with-remote).

## Viewing Differences

```bash
# Full workspace diff (what apply would change, or skip)
dotta diff

# What apply would deploy or skip (repo → filesystem)
dotta diff --upstream

# What update would commit or skip (filesystem → repo)
dotta diff --downstream

# Both directions
dotta diff --all

# Diff for a specific path: a file, or a directory and what it holds
dotta diff home/.bashrc

# Compare two commits
dotta diff b3e1f9a a4f2c8e

# Only show the paths
dotta diff --name-only

# Only the patch, as git prints it, for a pager or a program
dotta diff --raw --downstream | delta
```

Each listed path opens with a status line: what differs, then what the previewed verb does about it, the flag that settles it where the verb leaves the choice open, or why it skips the path -- `modified locally (would be committed by update)`, `changed in Git (would be deployed by apply)`, `changed in Git and on disk (update --force <path> keeps disk's)`, `a different kind stands on disk (update skips it)`. A directory is listed as a file is, for its mode, its ownership or its kind. Beneath the line, differing bytes draw a hunk, and a differing kind names both kinds. Where the profile changed an edited file too and `apply` would keep the edit, each direction shows one side's change alone: the profile's, or the edit. A conflict shows both in either direction, *In Git* and *Locally*, each from the version the two started from, with any permission or owner it changed named beside it. `dotta diff` compares the paths the enabled profiles claim: new files in tracked directories are listed by `dotta update --dry-run`, and the copies apply would remove by `dotta apply --dry-run`.

`dotta diff --raw` prints the patch alone, one for each path -- a conflict's is the whole difference between its two sides; anything else dotta says goes to stderr, a path it has no patch for among it. Compared with the file on disk, a patch shows an encrypted file's plaintext, names each file mode `100644`, and names an encrypted one by its plaintext's hash; between two commits, an encrypted file reads as binary.

## Listing Files and History

`dotta list` has three levels depending on arguments:

```bash
# Level 1: List profiles
dotta list
dotta list -v                    # With stats (file count, size, last commit)
dotta list --remote              # Include sync status

# Level 2: List files in a profile
dotta list global
dotta list global -v             # With sizes and per-file commits

# Level 3: A path's commit history
dotta list global home/.bashrc
dotta list global home/.bashrc -v  # Each commit's full id, date and title
dotta list global ~/.config/nvim   # A directory: each commit that changed anything beneath it
```

Through a merge, a path's history — and a file's last commit at level 2 — follows the side the merge took the path from, as `git log -- <path>` does: the merge is listed only where it composed the path anew, and a side whose version the merge discarded is no part of it.

## Showing File Content

```bash
# Show file from enabled profiles
dotta show home/.bashrc

# From a specific profile
dotta show -p global home/.bashrc

# At a specific commit
dotta show -p global home/.bashrc@a4f2c8e

# Refspec syntax
dotta show global:home/.bashrc@a4f2c8e

# Show a commit with diff
dotta show a4f2c8e

# Byte-faithful content to stdout (scripting; show is a terminal display)
dotta export global:home/.bashrc -
```

A merge's header names its parents, as `git show` does, and its diff is against the first — what the merge brought into that line, its stat line reading "changed from" that parent.

## Reverting Files

```bash
# See a path's history first
dotta list global ~/.bashrc

# Revert a file to a past commit
dotta revert ~/.bashrc@HEAD~1
dotta revert darwin ~/.bashrc a4f2c8e

# A directory, or a whole profile
dotta revert ~/.config/nvim@HEAD~3
dotta revert darwin@a4f2c8e

# Preview the revert
dotta revert --dry-run ~/.config/nvim@HEAD~3

# Revert commits to its profile; nothing on disk changes
# Run apply to deploy the reverted version
dotta apply
```

A revert makes the path, or the whole profile, exactly as the commit held it: what the commit held comes back, and a file it did not hold is removed from the profile — every machine's next apply deletes its unchanged copy. A word that names no path is a profile: `dotta revert src/config@a4f2c8e` reverts the profile `src/config`, and `dotta revert ./src/config@a4f2c8e` the path.

## Syncing with Remote

```bash
# Sync all enabled profiles (fetch + push/pull)
dotta sync

# Sync specific profiles
dotta sync global darwin

# Preview what would happen, conflicts included
dotta sync --dry-run

# Pull and merge, push nothing
dotta sync --no-push

# Where both machines changed the same thing, keep the remote's side
dotta sync --conflicts theirs

# One file as this machine has it, another as the remote has it
dotta sync --ours ~/.zshrc --theirs ~/.vimrc
```

**Typical workflow:**

```bash
dotta update    # Commit local changes
dotta sync      # Push/pull with remote
```

`sync` moves commits and nothing else: it neither reads nor changes the files on this machine, so an edit not yet committed with `dotta update` stays here. An edited file that a pull also changed is merged by the next `dotta apply`, which keeps the edit for `dotta update`. Where both changed the same lines, it is left as it is until a flag settles it: [Updating](#updating-filesystem-to-repo) lists the four. One that already holds the pulled change is `dotta update`'s to commit. Where the pull changed only its permissions or owner, `dotta apply` sets them and keeps the edit. Committed first, the two edits are merged by the sync instead.

Where both machines committed to a profile, `dotta sync` merges the two and pushes the merge: it combines what each changed wherever they changed different files, lines or permissions. Where both changed the same thing differently, the profile is not merged: the sync lists each conflict beneath it -- `home/.config/f (mode: 0640 ours, 0600 theirs)`, `home/.config/r (content)`, or `home/.config/r (content: file ours, none theirs)` where the remote deleted a file this machine changed -- until a flag names the side to keep:

| | what the merge keeps |
|---|---|
| `--conflicts ours` | this machine's side where both changed, and what else each machine changed in the file |
| `--conflicts theirs` | the remote's side where both changed, and what else each machine changed in the file |
| `--ours <path>` | the file as this machine has it, whole |
| `--theirs <path>` | the file as the remote has it, whole |

`<path>` is a file, a directory or a quoted pattern, and can be repeated. Beside `--conflicts`, a path is its exception: `dotta sync --conflicts theirs --ours ~/.zshrc` keeps this machine's `.zshrc` whole and the remote's side of the rest. Where there is nothing to combine, any of them keeps one side's file whole: an encrypted or a binary file, a link, a file one side deleted, or one each machine added on its own. A permission only one machine changed stays either way, and the side not kept stays in the profile's history.

To settle a file by hand, edit it until it reads as it should and run `dotta update`, then `dotta sync --ours <path>`: `--conflicts ours` would bring back the remote's other changes, the ones the edit left out among them.

A profile another machine deleted is deleted locally too, and one it recreated replaces the local one — unless this machine holds commits the remote never had: then the profile is kept as it stands, and the sync says how to keep those commits or let them go. An enabled profile with no local branch gets it back from the remote at the next sync; where the remote has none either, the sync says so until `dotta profile disable` drops it.

`dotta remote set-url origin <url>` points the remote at another URL, and the next sync pushes every profile the new URL lacks. Sync before changing it: a profile another machine deleted or recreated since this machine's last sync would otherwise be pushed back, or merged with its old history.

After a pull, `sync` lists what it did to each profile's files — added, updated, reassigned to another profile, overridden by another profile's file, removed or deleted (see [Removing Files](#removing-files)); `dotta apply` lands what it brought.

## Removing Files

```bash
# Stop tracking a file; it stays on disk
dotta remove global ~/.bashrc

# Stop tracking a directory; its files stay on disk
dotta remove global ~/.config/nvim

# Delete a file and every machine's unchanged copy
rm ~/.bashrc
dotta update

# Delete an entire profile; no file is deleted from disk
dotta remove test --delete-profile

# Preview removal
dotta remove global ~/.bashrc --dry-run
```

`dotta remove` stops tracking a path: it stays on disk, on every machine. To delete a file instead, delete it and run `dotta update`: every machine's next `dotta apply` deletes its unchanged copy, or lands another enabled profile's file where one claims the path. A machine where the file was changed keeps it until `dotta apply --force <path>`.

That works when the deleted copy was the profile's latest version. If the profile has moved on since this machine's last `dotta apply`, or dotta never saw the copy match it, the deletion doesn't count: `update` leaves the profile as it is, and `dotta apply` brings the file back.

A file removed from a directory the profile tracks shows up again as a new file; `dotta ignore <profile> --add <path|pattern>` keeps it out.

`dotta remove <profile> --delete-profile` deletes the whole profile, locally and on the remote; no file is deleted from disk. If another machine pushed to the profile since this machine last fetched it, the deletion is refused and nothing changes: run `dotta profile fetch <profile>`, then delete again. If the remote can't be reached, the profile is deleted locally and dotta prints the command that deletes it on the remote once it can.
