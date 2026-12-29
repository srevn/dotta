/**
 * scope.h - What a command works on
 *
 * A run works on the enabled set, narrowed by its line. For a command that holds
 * the view, a scope is that set, the filter the line's words make over it
 * (infra/pathspec.h), and the -e patterns, which withhold from what the filter
 * takes. It narrows what a command touches, never what it loads: the view is
 * built over every enabled row, and the workspace joins it whole.
 *
 * What the filter does not take is outside the run, whether a '!' leaves it out
 * or no word names it. What -e withholds is the run's, left alone, and named at
 * verbose. So a path is asked about in that order: scope_accepts_path, then
 * scope_excludes.
 *
 * The enabled set is each enabled row whose branch is here, in precedence order.
 * The view lends it (core/manifest.h manifest_profiles); a command with no view
 * asks Git for it (scope_resolve_enabled). The questions asked of it take it as
 * a value and no scope, so either serves: the profiles a line names in it, the
 * refusal an empty one earns, and which of it holds a commit or a range. A file
 * argument is asked of the view, or of the one profile its line names.
 *
 * An empty set is an answer, here and at scope_resolve_enabled, and what it means
 * is each command's own: apply converges to it, every record an orphan, and status
 * reads it as any other. A command that refuses it, or warns and goes on, takes
 * its words from scope_require_enabled, which says which of two facts it is.
 */

#ifndef DOTTA_SCOPE_H
#define DOTTA_SCOPE_H

#include <git2.h>
#include <stdbool.h>
#include <types.h>

#include "infra/input.h"

/* The rules', the view's, the table's, the filter's, the profile's and the state's
 * full APIs live in base/gitignore.h, core/manifest.h, infra/mount.h,
 * infra/pathspec.h, core/profiles.h and core/state.h: this header names their
 * types and stays free of those dependencies. C11 §6.7p3 permits typedef-name
 * redeclaration. */
typedef struct gitignore_ruleset gitignore_ruleset_t;
typedef struct manifest manifest_t;
typedef struct mount_table mount_table_t;
typedef struct pathspec pathspec_t;
typedef struct pathspec_coverage pathspec_coverage_t;
typedef struct profile profile_t;
typedef struct state state_t;

/**
 * What a run works on: a value of the arena scope_build is handed, immutable
 * once built, its profiles' names the view's, which outlives it
 */
typedef struct scope scope_t;

/**
 * A line, as a command was given it: four lists, each an array and its count.
 * The array may be NULL where the count is zero.
 */
typedef struct scope_inputs {
    char *const *profiles;       /* The profiles named on their own: -p's, or bare names */
    size_t profile_count;
    char *const *paths;          /* The paths named on their own, a '!' before one or not */
    size_t path_count;
    char *const *refspecs;       /* The profile:path arguments, each naming its profile */
    size_t refspec_count;
    char *const *exclude_words;  /* -e's words, each a pattern or a path */
    size_t exclude_count;
} scope_inputs_t;

/**
 * The scope a line makes over the view
 *
 * Refused, in this order: a profile:path that names no file or no profile
 * (infra/input.h input_refspec); a profile not in the enabled set, whichever
 * word names it, a '!' behind it or not; a word no path is read from
 * (infra/pathspec.h pathspec_create); a path a '!' leaves out, written out as
 * on disk, that stands neither in the view nor on this disk; a word of -e's
 * (scope_resolve_excludes).
 *
 * @param repo   Repository: a profile the line names that is not enabled is asked
 *               of it, to tell a disabled profile from none here (must not be NULL)
 * @param view   The run's view, ctx->run.manifest, whose enabled set the line
 *               narrows (must not be NULL)
 * @param in     The line (must not be NULL; copied: its arrays may go once this
 *               returns)
 * @param arena  Arena the scope lives in, and everything it makes (must not be
 *               NULL)
 * @param out    Scope (must not be NULL; left as it was on a refusal)
 * @return Error or NULL on success
 */
error_t scope_build(
    git_repository *repo,
    const manifest_t *view,
    const scope_inputs_t *in,
    arena_t *arena,
    scope_t **out
);

/* -------------------------------------------------------------------- */
/* What it holds                                                        */
/* -------------------------------------------------------------------- */

/**
 * The enabled profiles the filter may take a path of, in the set's order whatever
 * order the line named them in. Never NULL.
 */
const string_array_t *scope_profiles(const scope_t *s);

/**
 * The paths the line names, as typed (infra/pathspec.h pathspec_paths): not every
 * path typed, since a '!' names none. Never NULL.
 */
const string_array_t *scope_paths(const scope_t *s);

/**
 * The coverage of the paths the line names, none answered yet (infra/pathspec.h
 * pathspec_coverage_t)
 *
 * @param arena Arena its misses live in (must not be NULL)
 */
pathspec_coverage_t scope_coverage(const scope_t *s, arena_t *arena);

/**
 * The line's filter, never NULL, for one reader below the scope: update hands
 * it to the draft, which asks it of each rung it climbs above a leaf the scope
 * accepted (core/profiles.h profile_derive_ancestors). No -e stands in a rung's
 * way there: an excluded directory excludes everything beneath it, the leaf among
 * it.
 */
const pathspec_t *scope_filter(const scope_t *s);

/* -------------------------------------------------------------------- */
/* What it takes                                                        */
/* -------------------------------------------------------------------- */

/**
 * May the filter take a path of the profile's (infra/pathspec.h
 * pathspec_matches_profile)?
 *
 * For a subject with no path, a profile with no branch (cmds/apply.c
 * apply_print_health), and for a line that can hold none (cmds/status.c), which
 * takes a profile whole or not at all.
 */
bool scope_accepts_profile(const scope_t *s, const char *profile);

/**
 * Does the filter take the profile's path (infra/pathspec.h pathspec_matches)?
 * A name the path lacks is NULL.
 */
bool scope_accepts_path(
    const scope_t *s,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path
);

/**
 * May the filter take a path of the profile's at or beneath a place no look reached
 * (infra/pathspec.h pathspec_matches_beneath)? Such a place answers for every
 * path beneath it, none of them having been looked at.
 */
bool scope_accepts_beneath(
    const scope_t *s,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path
);

/**
 * Does a '!' of the line leave the profile's path out (infra/pathspec.h
 * pathspec_negates)?
 *
 * Such a path is outside the run, as one no word names is, and one reader tells
 * the two apart: where a row the run lands needs the place, dotta's copy there
 * goes with the landing if no word names it, and stays if a '!' leaves it out
 * (core/deploy.c deploy_plan_build).
 */
bool scope_negates(
    const scope_t *s,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path
);

/**
 * Does an -e pattern withhold the path?
 *
 * Uses gitignore semantics via base/gitignore: `!`-negation, directory walk-up
 * (so `-e 'build/'` matches files under `build/`), anchoring, and `**` recursive
 * globs, evaluated on the mount-relative path (infra/label.h `label_tail`): `-e
 * '.cache/x/'` names `~/.cache/x`, as it would in `.dottaignore`. A directory-only
 * pattern (`build/`) matches the directory itself only for PATH_KIND_DIRECTORY
 * — the kind is what makes `-e 'dir/'` mean "leave that directory alone" for
 * the directory as well as its contents. The name must stand under a label
 * (label_tail); where the line gives no -e, false.
 *
 * It is exclusion, not selection, and an excluded directory is final: `-e 'build/'
 * -e '!build/keep'` does not keep the file, because nothing beneath an excluded
 * directory can be re-included (base/gitignore.h). The escape is git's own idiom:
 * name the contents rather than the directory — `build/` with a star after the
 * slash — and the `!` beneath it stands, because a pattern that matches no
 * directory builds no barrier. One flag, one layer (scope_resolve_excludes),
 * one program — exclusion, as add's walk reads it — and two roles. Here the rules
 * are asked alone, of paths the command already holds, which `.dottaignore` has
 * no say over: a `!` answers only the -e rules before it. On `add`, whose walk
 * discovers paths, the same rules are the top layer of `.dottaignore`'s ruleset,
 * and a `!` also re-admits what a lower layer excluded. update's discovery scan
 * reads no -e (core/workspace), so on update a new file a lower layer excluded
 * is never nominated, whatever -e says.
 */
bool scope_excludes(
    const scope_t *s, const char *storage_path, path_kind_t kind
);

/* -------------------------------------------------------------------- */
/* The enabled set, and the questions asked of it                       */
/* -------------------------------------------------------------------- */

/**
 * The enabled set without a view: each enabled profile whose branch is here
 *
 * Lightweight name-only resolution: reads the enabled rows the handle holds
 * (core/state.h state_profiles), keeps each whose branch is here, and returns
 * their names in the rows' order. One whose branch is gone is dropped unsaid:
 * the health commands say it, off the view (core/manifest.h manifest_missing).
 * None enabled, or none of them here, is an empty answer and not an error: every
 * reader decides what an empty set means to it, and words it through
 * scope_require_enabled, which tells the two apart.
 *
 * Readers: show's commit search (cmds/show.c cmd_show), cmds/bootstrap.c
 * cmd_bootstrap, cmds/ignore.c ignore_test, for either key it takes, and cmds/key.c
 * key_status, the profiles whose encrypted files it counts. A command that holds
 * the view reads the same set off it (core/manifest.h manifest_profiles): the
 * scope it builds borrows it (scope_build), and show's file arm and list's history
 * arm ask it there.
 *
 * Asks every enabled branch at once whether it is here (sys/gitops.h
 * gitops_branches_exist), as the view's build does, and loads no tree.
 *
 * @param repo Repository (must not be NULL)
 * @param state State handle (must not be NULL; borrowed, not freed). Nothing is
 *              executed on it — the rows are the handle's own — so a handle in
 *              any shape serves.
 * @param arena Arena the answer lives in (must not be NULL)
 * @param out Validated profile names, possibly none (must not be NULL; left as
 *            it was on a failure)
 * @return Error or NULL on success
 */
error_t scope_resolve_enabled(
    git_repository *repo,
    const state_t *state,
    arena_t *arena,
    string_array_t *out
);

/**
 * The profiles a line names in the set a command reads, each once, in the order
 * first given
 *
 * One the set lacks is refused, whether it names a profile not enabled ("is not
 * enabled") or none here at all (core/profiles.h profile_require's refusal): a
 * line never narrows in silence. No name is an empty answer.
 *
 * Reader: cmds/sync.c cmd_sync, over every enabled row, its branch here or not.
 * A scope refuses the same way and keeps no such list (scope_build): what the
 * profiles its line names narrow is the filter's to say.
 *
 * @param repo Repository: a name the set lacks is asked of it, to tell a profile
 *             not enabled from none here (must not be NULL)
 * @param enabled The set the command reads (must not be NULL)
 * @param names The names, raw (must not be NULL where count > 0)
 * @param count How many
 * @param arena Arena the answer lives in (must not be NULL)
 * @param out The profiles (must not be NULL; left as it was on a refusal)
 * @return Error or NULL on success
 */
error_t scope_resolve_profiles(
    git_repository *repo,
    const string_array_t *enabled,
    char *const *names,
    size_t count,
    arena_t *arena,
    string_array_t *out
);

/**
 * The -e layer a line makes over a view: each word spelled as the patterns it
 * is, and those compiled (core/ignore.h ignore_excludes_compile)
 *
 * A word is the pattern it would be in a .dottaignore, unless it spells a path
 * (infra/input.h input_spells_path). A path is left out by the rule that names
 * it beneath each root it lies under, '/', home and every target of the view's,
 * and so by whichever name a profile holds it. A rule says no root (core/ignore.h,
 * "The subject"), so what another root holds by that tail goes with it: `-e ~/.ssh`
 * names a target's own .ssh as well (stated); and it reaches nothing of a root
 * beneath the path, `-e /srv` over a target at /srv/jail (stated). `/x` is a
 * path where something stands at /x, and a target's own x where one stands there
 * alone. Where neither does it is the anchored rule it spells, unless home or a
 * target holds it.
 *
 * Behind a '!' a path is one rule, the nearest root's, and `/x` the rule as typed.
 * It misses a profile that holds the path by another root's name (stated): add's
 * refusal offers the rule that does not (cmds/add.c add_refuse_excluded).
 *
 * Refused: a path left out that stands nowhere, neither in the view nor on this
 * disk, unless it holds a wildcard, which finds nothing unsaid; a root, which
 * no rule reaches; what the grammar refuses.
 *
 * Readers: scope_build, over the run's view; cmds/add.c cmd_add, over its
 * profile's.
 *
 * @param words  The -e arguments (may be NULL when count is 0)
 * @param count  How many
 * @param view   The view, whose profiles' roots name a path and whose rows say it
 *               stands (must not be NULL)
 * @param target --target as the line spells it, which the view's table may hold
 *               by another string (cmds/add.c cmd_add); NULL where the line gives
 *               none
 * @param arena  Arena the layer lives in, which must outlive every ruleset composed
 *               from it (must not be NULL)
 * @param out    The layer; NULL when count is 0 (must not be NULL)
 * @return Error or NULL on success
 */
error_t scope_resolve_excludes(
    char *const *words,
    size_t count,
    const manifest_t *view,
    const char *target,
    arena_t *arena,
    const gitignore_ruleset_t **out
);

/**
 * The refusal an empty enabled set earns, or NULL where it holds a profile
 *
 * `enabled` is the set a command reads: the enabled rows whose branch is here —
 * the view's (core/manifest.h manifest_profiles) or the resolver's
 * (scope_resolve_enabled). Empty, it is one of two facts, and the rows say which:
 * none is enabled, or each one is and Git holds no branch for it — a row whose
 * branch is here is in the set, since both producers drop a row only on a proven
 * absence and fail on every other answer. A set of every enabled row, its branch
 * here or not, is empty only where none is enabled, and so earns the first fact
 * alone.
 *
 * Readers: cmds/update.c cmd_update, cmds/show.c cmd_show — its commit search
 * and its file search — and cmds/list.c list_path_history refuse with it, each
 * the set it searches or acts on, and cmds/sync.c cmd_sync over every enabled
 * row, its branch here or not; cmds/diff.c cmd_diff, cmds/bootstrap.c cmd_bootstrap
 * and cmds/ignore.c ignore_test warn it and go on.
 *
 * @param state State handle (must not be NULL): its enabled rows
 * @param enabled The set the command reads (must not be NULL)
 * @param arena Arena the names are joined in (must not be NULL)
 * @return The refusal (ERR_NOT_FOUND), or NULL where `enabled` holds one
 */
error_t scope_require_enabled(
    const state_t *state,
    const string_array_t *enabled,
    arena_t *arena
);

/**
 * The enabled profile that holds a commit, and the commit
 *
 * The revision is read once, before any profile is asked (sys/revision.h
 * revision_resolve): a spelling that names no commit refuses there, and no profile
 * is passed over for it. Then the enabled set is asked from its highest precedence
 * down — the last enabled first, the profile that wins every path it shares —
 * so `HEAD` is the head of the profile the view reads, and a history too short
 * for `HEAD~N`, or holding no commit `HEAD^{/pattern}` matches, is passed for
 * the next one down. Each profile's head is read once and the revision asked of
 * it (revision_find), and the first profile holding it is the answer: the head
 * itself or a commit its history reaches, or for HEAD's steps a history that
 * takes them. A profile behind that one is never asked: the order has already
 * decided.
 *
 * `searched` narrows the search to the profiles it names — the ones -p named,
 * each an enabled profile (scope_build refuses any other) — still asked in the
 * enabled set's order; NULL asks every enabled profile.
 *
 * Answered for every profile ahead of the answer, or an error. A profile whose
 * history does not hold the revision is an answer, and the search moves on; a
 * head or a history that will not read is a failure, naming the branch, and it
 * ends the search where it stands, whatever a later profile would have said.
 * The asymmetry is the whole of the rule: what comes back is the first holder
 * *in precedence order*, which is a claim about every profile ahead of it, and
 * a branch that would not read is one the claim cannot be made over — where a
 * profile after the holder was never part of the answer. This is the first-match
 * shape of what the complete searches promise (cmds/revert.c revert_select_profile:
 * a falsely unique answer is one a verb acts on).
 *
 * Absence is every searched profile's: ERR_NOT_FOUND naming the commit and what
 * was searched — any enabled profile, or the profiles searched — with no cause
 * under it, because one profile's sentence is not this one's. An empty set is
 * that same absence; both readers refuse an empty enabled set in their own words
 * before they ask.
 *
 * Readers: cmds/diff.c diff_commit_to_workspace (searched: -p's), cmds/show.c
 * cmd_show (a commit named with no profile: every one). A range's two ends are
 * searched for together (scope_resolve_range). A caller that names one profile
 * resolves in it directly (sys/revision.h revision_load) — the question there
 * is not which profile.
 *
 * @param repo Repository (must not be NULL)
 * @param enabled The enabled set, in precedence order (must not be NULL)
 * @param searched The profiles the search may ask, or NULL for all of `enabled`
 * @param commit_ref Commit reference (must not be NULL)
 * @param out_commit The resolved commit (must not be NULL, caller must free with
 *                   git_commit_free); its OID is git_commit_id's
 * @param out_profile The profile that holds it (must not be NULL; borrowed from
 *                    `enabled`, valid for as long as it is)
 * @return Error (ERR_NOT_FOUND when no profile searched holds it) or NULL on
 *         success
 */
error_t scope_resolve_commit(
    git_repository *repo,
    const string_array_t *enabled,
    const string_array_t *searched,
    const char *commit_ref,
    git_commit **out_commit,
    const char **out_profile
);

/**
 * The enabled profile that holds both ends of a range, and the two commits
 *
 * A range is one profile's history, so its ends are searched for together: both
 * read once, before any profile is asked, then scope_resolve_commit's order and
 * failure rule — from the highest precedence down, among what `searched` names,
 * a head or a history that will not read ending the search — with each head read
 * once and both ends asked of it. The answer is the first profile holding both:
 * `HEAD~1 HEAD` the first history long enough for both, `<id> HEAD` the id's
 * own profile, whatever either end alone would have answered.
 *
 * An end no profile searched holds is that end's absence, in scope_resolve_commit's
 * words; ends held only apart are refused naming the first profile holding each,
 * in the ends' order, a range across two orphan branches being no range.
 *
 * Readers: cmds/diff.c diff_commits.
 *
 * @param repo Repository (must not be NULL)
 * @param enabled The enabled set, in precedence order (must not be NULL)
 * @param searched The profiles the search may ask, or NULL for all of `enabled`
 * @param commit1_ref The first end, as typed (must not be NULL)
 * @param commit2_ref The second end, as typed (must not be NULL)
 * @param out_commit1 The first end's commit (must not be NULL; git_commit_free)
 * @param out_commit2 The second end's commit (must not be NULL; git_commit_free)
 * @param out_profile The profile holding both (must not be NULL; borrowed from
 *                    `enabled`)
 * @return Error or NULL on success; nothing is written on a failure
 */
error_t scope_resolve_range(
    git_repository *repo,
    const string_array_t *enabled,
    const string_array_t *searched,
    const char *commit1_ref,
    const char *commit2_ref,
    git_commit **out_commit1,
    git_commit **out_commit2,
    const char **out_profile
);

/**
 * The claim a file argument names in the enabled set: whose it is, and its name
 *
 * Asked first of the set's view (core/manifest.h manifest_build) — every enabled
 * profile at its head, precedence resolved — in the key the argument names
 * (infra/input.h): a path is the row standing there, whatever its name and whoever
 * holds it, the layer's rung among them, a directory no document holds
 * (core/manifest.c manifest_layer); a name keys within one profile, so the view
 * holds it once — under home/ or root/, or one binding — or once per binding
 * under custom/, and then no profile is the answer: the refusal names each holder
 * with the path that tells them apart (core/manifest.h manifest_holder), returned
 * as it is.
 *
 * A name no row stands under is then asked of each enabled profile, in precedence
 * order: a file or a directory either of its two documents holds at the name
 * (core/profiles.h profile_holds), a gitlink being no claim — one this machine
 * cannot place, one its profile did not keep, one another profile's claim stands
 * over. The one holder is the answer, under the name as typed; several are refused
 * naming each, no path beside a name that stands nowhere. So a name a row stands
 * under is answered as it always was, and only an absence turns into an answer
 * or that refusal. Complete or an error, as the commit search is
 * (scope_resolve_commit): a profile that will not read ends the search in its
 * own words. Each head is read after the view read it: a writer landing between
 * the two lends the later one, a window stated and not closed, as each reader
 * states its own.
 *
 * Absence: ERR_NOT_FOUND, "'<x>' not found in any enabled profile", <x> the
 * argument in its key — the path, or the name with its directory spelling shed
 * — the set's half of the sentence one profile's absence says (core/profiles.h
 * profile_held_kind_t). A name's is every enabled profile's, each one's documents
 * asked. A path's is the view's, what stands: a claim placed nowhere has no path,
 * which the sentence says where the view places any — "; some of their paths
 * have no target on this machine, and only their storage paths name them" — and
 * a claim beneath another profile's blob stands at none (stated): its name finds
 * it, as -p does. An empty set is that same absence; both readers refuse an empty
 * enabled set in their own words before they ask.
 *
 * Readers: cmds/show.c cmd_show and cmds/list.c list_path_history, each without
 * a profile. With one, the profile names the argument (scope_resolve_name).
 *
 * @param repo The repository, whose enabled profiles a name no row stands under
 *             is asked of (must not be NULL)
 * @param view The enabled set's view (must not be NULL)
 * @param arg The argument, read (must not be NULL; infra/input.h input_resolve)
 * @param arena Arena a refusal's holders are joined in (must not be NULL)
 * @param out_profile Whose claim it is: the view's name for the profile, or a
 *                    copy in `arena` (must not be NULL; left as it was on a
 *                    failure)
 * @param out_name Its name: the row's, or the argument's as typed (must not be
 *                 NULL; left as it was on a failure)
 * @return Error or NULL on success
 */
error_t scope_resolve_claim(
    git_repository *repo,
    const manifest_t *view,
    const input_path_t *arg,
    arena_t *arena,
    const char **out_profile,
    const char **out_name
);

/**
 * The name a profile gives a file argument
 *
 * scope_resolve_claim's twin, for a verb whose argument names its profile: no
 * set is read and no precedence asked, so the profile need not be enabled. In
 * the key the argument names (infra/input.h): a name is Git's key already and
 * is the answer as typed — whether the profile holds it is the reader's own
 * question (core/profiles.h profile_holds), so nothing is built and no sheet is
 * read; a path is the profile's to name, asked of its own view at the tree the
 * handle is open at (core/manifest.h manifest_build_profile, strict about its
 * sheet): the claim it holds there, else the name a claim there would take
 * (manifest_claim_name). So a name that changed since a commit is found as of
 * that commit, where the reader opened the profile there.
 *
 * A path costs that view — one tree walk, and the sheet loaded at its first
 * question — and is refused where the sheet will not load, where a name proceeds.
 * The view is lent to a reader that asks for it, for the one thing it says that
 * the name does not: why a path reaches nothing, where it does — a claim this
 * machine places nowhere stands at no path, and its name alone reaches it
 * (core/manifest.h manifest_unbound). A name is that key already, and no view
 * names it.
 *
 * Readers: cmds/show.c cmd_show and cmds/list.c list_path_history, each with a
 * profile named, each taking the view; and cmds/completion.c changes_emit, the
 * commit slot after a path, which takes none.
 *
 * @param profile The profile, at the tree its reader selected (must not be NULL;
 *                for a path, its sheet is read through it)
 * @param mounts This machine's table, which places the profile's claims (must
 *               not be NULL)
 * @param arg The argument, read (must not be NULL; infra/input.h input_resolve)
 * @param arena Arena a path's view and its name live in (must not be NULL)
 * @param out_name The name: the argument's own for a name, the arena's for a
 *                 path (must not be NULL; left as it was on a failure)
 * @param out_view The view that named a path, the arena's; NULL for a name (NULL:
 *                 none is lent; left as it was on a failure)
 * @return Error or NULL on success
 */
error_t scope_resolve_name(
    profile_t *profile,
    const mount_table_t *mounts,
    const input_path_t *arg,
    arena_t *arena,
    const char **out_name,
    const manifest_t **out_view
);

#endif /* DOTTA_SCOPE_H */
