/**
 * completion.h - Shell completion: the script, the candidates and their sources
 *
 * Two commands with opposite contracts, and the library of sources every command's
 * `complete` hook draws on:
 *
 *   dotta completion <shell> Prints the completion script for <shell> — fish is
 *       the one supported — generated from this binary's command registry: the
 *       flag and subcommand rules, the condition helpers and the wrapper that
 *       asks `dotta __complete`. Build-time, no repository; a registry name the
 *       script cannot carry as a shell word is an error, reported. `make
 *       completions` writes it to build/completions/dotta.fish.
 *
 *   dotta __complete [--current=<token>] -- <tokens>... Hidden. What can stand
 *       at the cursor of a command line: <tokens> are the complete ones after
 *       `dotta`, <token> the one being typed, each as the shell reads it. The
 *       line is consumed as the parser would consume it and the command's hook
 *       answers (`args_complete_candidates`). The script's wrapper is the caller,
 *       and it reads silence as "no candidates": never an error message, nothing
 *       on failure, exit 0 outside a repository — where every source prints
 *       nothing, and only native path requests (ARGS_WANT_FILES / ARGS_WANT_DIRS),
 *       which need none, come back.
 *
 * The sources print newline-separated candidates to a stream, one authority each:
 * a source reads the enabled set, the view, Git, the names the remote's last
 * contact listed (sys/remote.h remote_last_branches), or the filesystem, never
 * a blend — a hook composes sources, the library names them. A verb whose own
 * argument rule decides which of a profile's claims its names reach offers those
 * beside the library's sources, under that rule (cmds/remove.c remove_complete).
 * One state read or one view build, never a workspace load. The filesystem source
 * asks the enabled set for the root it lists under — the one the command reads
 * its arguments under — and never for the paths, which are the disk's alone
 * (completion_paths_under). A path's own changes are Git's alone, and this
 * machine's table is asked only for the name a profile gives a path typed as
 * one (completion_path_history).
 */

#ifndef DOTTA_CMD_COMPLETION_H
#define DOTTA_CMD_COMPLETION_H

#include <runtime.h>
#include <stdio.h>
#include <types.h>

/**
 * Which profiles a slot admits.
 */
typedef enum {
    COMPLETION_ENABLED,   /* The enabled set, in precedence order */
    COMPLETION_LOCAL,     /* Every local profile, the enabled ones marked */
    COMPLETION_ALL        /* Local profiles, then the remote's last listed branches not yet local */
} completion_profiles_t;

/**
 * Profile names.
 *
 * ENABLED is the filter a workspace verb takes; LOCAL is what a verb that names
 * a profile reads or writes; ALL adds what `profile fetch` would download, as
 * the remote's last contact listed it — offline, so true of that contact alone
 * (sys/remote.h remote_last_branches). Branch order is the ref iteration's, the
 * remote's the listing's; the shell sorts.
 */
void completion_profiles(
    const dotta_ctx_t *ctx, FILE *out, completion_profiles_t set
);

/**
 * The view's files and its directory claims: one row per active path, the winning
 * profile beside it.
 *
 * A winner filter keeps the rows those profiles win — exactly the rows a workspace
 * verb with that filter acts on; a path a filtered profile holds but does not
 * win is not offered because the verb would skip it. Directory rows ride along
 * slash-marked: a directory claim is a subtree filter with prefix semantics for
 * the verbs that act on it (apply, update, diff) and for the paths sync settles
 * a conflict by, and a path whose history list shows, its every change beneath.
 *
 * @param winners Optional winner filter (NULL/0 for every row)
 */
void completion_files(
    const dotta_ctx_t *ctx, FILE *out, char *const *winners, size_t winner_count
);

/**
 * A profile's directory claims, as its walk decodes them rather than as the view
 * places them — the companion of completion_refspecs wherever a verb reads a
 * profile's directory: export, which materializes its claims, list, which shows
 * a path's history, revert, which restores one, and apply after a profile's ':',
 * a subtree filter; never show, which prints one file. Slash-marked, which no
 * shell follows with a space, so a deeper path or the directory's commit
 * (`p:dir/@C`) may follow. The walk reads the sheet, where the files need none
 * (completion_refspecs): an empty tracked directory (no tree entry) is exactly
 * as offerable as the rest; a claim a blob contradicts at its own name or above
 * it is none (core/profiles.h profile_walk), and is not offered.
 *
 * @param pinned NULL: every local profile, as `<profile>:<path>/`, as
 *               completion_refspecs offers their files. Else that profile only,
 *               as bare `<path>/`, the profile as description.
 */
void completion_directories(
    const dotta_ctx_t *ctx, FILE *out, const char *pinned
);

/**
 * A profile's files, from Git rather than the view, so the verbs that name a
 * profile — remove, list, show, revert, export, and apply after a profile's ':'
 * — reach every file the profile holds, however many: one another claim stands
 * over here, or one in a profile not enabled here. Its tree alone names them,
 * so no sheet is read: a slot offering files alone, show's or remove's, pays
 * for none, where the directory claims need one (completion_directories).
 *
 * @param pinned NULL: every local profile, as `<profile>:<path>` — one whose
 *               name opens like a path among them, though it has no refspec
 *               spelling (infra/input.h input_refspec). Else that profile only,
 *               as bare `<path>` (the profile is pinned).
 */
void completion_refspecs(
    const dotta_ctx_t *ctx, FILE *out, const char *pinned
);

/**
 * The profile a token names: its part before ':' when it is a refspec, the token
 * itself otherwise (its commit part, `profile@commit`, dropped) — what a first
 * positional pins for the verbs that read `[profile:]path` shapes. The refspec's
 * reading draws the line (infra/input.h input_refspec), as the commands do, so
 * a path holding a ':' is no profile's. Arena-owned or the token itself; never
 * NULL.
 */
const char *completion_profile_of(const dotta_ctx_t *ctx, const char *token);

/**
 * Commits: the reference forms, valid against any branch, then the recent history
 * of the branches named — one that names no branch contributes nothing — or,
 * when none is named or none is a branch, of the enabled set in precedence order,
 * where show and diff resolve a bare reference. Interleaved histories are labelled
 * by branch. A history's recent commits are those `git log` lists first from
 * its head; the shell shows every candidate in its own order.
 */
void completion_commits(
    const dotta_ctx_t *ctx, FILE *out,
    char *const *profiles, size_t profile_count
);

/**
 * The history of one pinned profile — the same candidates as `completion_commits`
 * for that branch alone; NULL, or a name that is no branch (a path handed in as
 * a guess), falls through to the enabled histories.
 */
void completion_history(
    const dotta_ctx_t *ctx, FILE *out, const char *pinned
);

/**
 * The commits that changed the path a word names, for the commit slot after it
 *
 * The word read as the commands read it (infra/input.h input_refspec),
 * `[profile:]<path>`: its profile the word's own, else `pinned` — the one the
 * line names for it, -p or the profile word before it, or for a path revert's
 * own search finds holding it (cmds/revert.c revert_complete) — as a refspec's
 * profile wins over -p in each command's grammar. The path is the profile's name
 * for it at its head (core/scope.h scope_resolve_name), and its changes are the
 * walk's from that head (sys/stats.h stats_path_history): a file's, or each commit
 * that changed anything beneath a directory, newest first, each a commit as
 * completion_history prints one, and no reference form — HEAD's steps are the
 * profile's, never the path's.
 *
 * A word no profile names is the caller's: a path typed alone, whose profile
 * the line does not know, keeps the profile's list or the enabled histories
 * (completion_history). A word the grammar refuses, or one that names its commit
 * already, leaves no commit slot and offers nothing; so does a name that is no
 * branch, an argument that will not read, or a walk that fails. Show's three-word
 * form reads the path word as typed, never as a refspec: the two readings part
 * only on a line show refuses.
 *
 * @param pinned The profile the line names for the word, or NULL
 * @param token  The word naming the path
 * @return true where a profile is known and the slot was answered, whatever it
 *         offered; false where none is, and the caller's rules apply
 */
bool completion_path_history(
    const dotta_ctx_t *ctx, FILE *out, const char *pinned, const char *token
);

/**
 * The commit part of a `<prefix>@<commit>` token being typed, each candidate as
 * `<prefix>@<candidate>`: the prefix read as completion_path_history reads its
 * word. A profile and a path: the path's own changes. A prefix that announces
 * no path (infra/input.h input_announces_path) is a profile alone: the reference
 * forms, then its history alone, never the enabled histories in its place, so a
 * name that is no branch offers nothing. A path no profile names offers nothing:
 * show refuses a file at a commit with no profile, and revert finds one by its
 * own search first (cmds/revert.c revert_complete).
 *
 * @param pinned The profile the line names for the token, or NULL
 * @return true when `current` carried an `@` and was answered; false when it
 *         did not, and the caller's positional rules apply.
 */
bool completion_commits_at(
    const dotta_ctx_t *ctx, FILE *out, const char *current, const char *pinned
);

/**
 * Configured git remotes, the URL as description.
 */
void completion_remotes(const dotta_ctx_t *ctx, FILE *out);

/**
 * Filesystem paths under a relocatable root, as `add --target` reads them
 * (`add_spell`, cmds/add.c): `etc/x` and `/etc/x` both mean `<root>/etc/x`, so
 * the candidates are listed under the root and printed in the style the token
 * was typed in. Dotfiles are offered only when the name being typed starts with
 * '.', as the shell does.
 *
 * The root is the one the command reads its arguments under: the flag as the
 * command reads it — relative to the working directory when not absolute — or,
 * where `profile` is bound at the flag's directory, the row's own spelling, which
 * cmd_add takes before it reads an argument and says so in a line
 * (mount_same_target, infra/mount.h). Bound elsewhere the command refuses the
 * add and the root is the flag's; bound nowhere, the flag is the binding. A token
 * typed under the flag's own spelling of the row's directory is read as typed
 * too, and keyed under the row's (`add_inside`, cmds/add.c), so it is the shell's.
 *
 * @param profile The profile the paths would be added to, whose row is asked
 *                for the binding — as the line spells it, -p's or the first
 *                positional
 * @param target  `--target` as typed, or NULL: a saved binding alone re-roots
 *                nothing, so without the flag there is no root here either
 * @return true when the root applies and the candidates were printed; false when
 *         the path is what the shell sees — no root, a tilde token (HOME's
 *         namespace, never re-rooted), a token spelled from here (`./x`, `../x`,
 *         `.x`: the working directory's), a token at or beneath the root or the
 *         flag's own spelling of it, by string — and native completion is the
 *         answer.
 */
bool completion_paths_under(
    const dotta_ctx_t *ctx, FILE *out, const char *profile, const char *target,
    const char *current
);

/**
 * `dotta __complete` options: the line, as the shell's wrapper passes it.
 */
typedef struct {
    const char *current;      /* The token being typed, as the shell reads it
                               * (--current=); NULL when none */

    /* The complete tokens after the program, after `--`. */
    char **positional_args;
    size_t positional_count;
} cmd_complete_options_t;

/**
 * Print what can stand at the cursor of the line in `opts` to stdout.
 *
 * Returns NULL whatever happens — even nothing to offer is an answer, and the
 * shell's wrapper must never see an error.
 *
 * @param ctx Dispatch context (ctx->run.repo is NULL outside a repository)
 * @param opts Command options (must not be NULL)
 */
error_t cmd_complete(const dotta_ctx_t *ctx, const cmd_complete_options_t *opts);

/**
 * Spec-engine command specification for `dotta __complete`.
 *
 * Hidden from top-level help and from the completion export; silent on failure.
 * Registered in main.c's static `dotta_commands[]`; defined in completion.c beside
 * the dispatch wrapper.
 */
extern const args_command_t spec_complete;

/**
 * `dotta completion` options.
 */
typedef struct {
    const char *shell;        /* The shell to print the script for: fish */
} cmd_completion_options_t;

/**
 * Print the completion script for `opts->shell` to stdout.
 *
 * @param ctx Dispatch context (must not be NULL)
 * @param opts Command options (must not be NULL; the shell admitted by post_parse)
 * @return Error when the registry holds a name the script cannot carry, or NULL
 */
error_t cmd_completion(const dotta_ctx_t *ctx, const cmd_completion_options_t *opts);

/**
 * Spec-engine command specification for `dotta completion`.
 *
 * Registered in main.c's static `dotta_commands[]`; defined in completion.c beside
 * the post_parse and dispatch wrappers.
 */
extern const args_command_t spec_completion;

#endif /* DOTTA_CMD_COMPLETION_H */
