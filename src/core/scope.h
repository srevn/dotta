/**
 * scope.h - What a command works on
 *
 * The enabled set — the enabled rows whose branch is here, in precedence order
 * — and the filters a command narrows it by. The set is read one of two ways:
 *
 *   - off the view, which lends the set it was built from (core/manifest.h
 *     manifest_profiles): a scope borrows it (scope_build) and lends it on
 *     (scope_enabled), and a command that holds the view and no scope reads it
 *     there;
 *   - without it: scope_resolve_enabled reads the state's rows and asks Git which
 *     branches stand.
 *
 * The questions asked of the set take what they read, whichever way the set was
 * read: the filter a line's profile names make over it (scope_filter), the refusal
 * an empty set earns (scope_require_enabled) and which of the set holds a commit
 * (scope_resolve_commit, scope_resolve_range) take the set as a value, and the
 * claim a file argument names (scope_resolve_claim) takes the set's view,
 * precedence resolved, and the repository its profiles are asked of where the
 * view stands no row under a name. Where the argument names its profile, no set
 * is asked: the name that profile gives it (scope_resolve_name) takes the profile,
 * at the tree its reader selected. The commands that build no scope would give
 * one nothing but the set to carry: sync narrows a set of its own, every enabled
 * row whether its branch is here or not, by the same filter (scope_filter), and
 * the paths its line names narrow nothing, a side's answer to a merge's conflicts
 * (core/profiles.h profile_sides_t); and every other one's -p names any local
 * profile, enabled or not, and never reads the set.
 *
 * A scope answers, for a command that holds the view, "what subset of the view
 * — every enabled profile, each at the revision the run reads it at, precedence
 * resolved — does this invocation touch?". It bundles the set with the four
 * dimensions a line names it by:
 *
 *   1. Profile filter     — the profiles named on their own: -p <names>, or a
 *                           bare name (optional)
 *   2. Path filter        — the positional path arguments (optional)
 *   3. profile:path       — a profile's files at a path, each profile's paths
 *                           one matcher of its own (optional)
 *   4. Exclude patterns   — -e <patterns> (optional)
 *
 * The profiles and the paths named on their own narrow each other, as they always
 * have; a profile:path names that profile's files at that path; the run takes
 * everything the line names, and a line naming nothing takes everything. -e
 * withholds from all of it. Each word selects on its own: a negation named on
 * its own leaves nothing out of a profile:path's paths — bound to the profile
 * (p:'!x') it does, and -e leaves a path out of every word.
 *
 * Constructed once per command via scope_build; consulted many times via predicates
 * at filter sites — the profile and the path asked as one (scope_accepts_path),
 * then -e (scope_is_excluded); and asked, entry by entry, what the paths the
 * line names reached among the subjects a verb hands it (scope_coverage_t).
 *
 * Vocabulary
 * ----------
 *   enabled  — persistent enabled profile names, always non-NULL, may be empty:
 *              the view's own set (manifest_profiles), borrowed — the enabled
 *              rows whose branch the build found, one list, so the scope and
 *              the view answer one instant's question once — the set the CLI
 *              filter is checked against. The workspace reads the same names
 *              off the view itself.
 *   profiles — display/hook face of the scope: the enabled profiles the line
 *              names, in precedence order — every one where a word on its own
 *              reaches every one. "What the user asked for, not the underlying
 *              world."
 *   paths    — the paths named on their own (NULL when none were), one matcher
 *              over the two keys a managed path has: its filesystem path and
 *              its storage path (infra/pathspec). Exposed for diff, which selects
 *              a commit range delta by delta and compares a commit's view under
 *              it, and for update's named re-derivation, which asks it of each
 *              rung of the chains it climbs (core/profiles.h
 *              profile_derive_ancestors); none of them has a profile or exclude
 *              semantics to honor — the rungs above a leaf the scope accepted
 *              are in no -e's way, an excluded directory excluding everything
 *              beneath it — and neither verb names a profile:path. In-workspace
 *              sites should prefer scope_accepts_path, and what each entry reached
 *              is the coverage's to answer, each word's profiles read beside it
 *              (scope_coverage_t).
 *   refspecs — the profile:path arguments, each read whole: its profile checked
 *              as -p's names are, its paths gathered into one matcher a profile,
 *              its commit the view's (core/manifest.h manifest_build) and never
 *              read here.
 *
 * The CRITICAL invariant — load the enabled set, never the filter — is enforced
 * by construction: the workspace never takes a profile list — the view it joins
 * is built over the state's rows, and its profile set is the view's. A CLI filter
 * narrows what a command touches, never what it loads.
 *
 * Lifetime and ownership
 * ----------------------
 * scope_t is a value of the arena scope_build is handed — the struct, the names
 * it lists and the filters it compiles — immutable once built, and nothing frees
 * one. Every CLI-derived input is copied there, so the caller's inputs may go
 * once scope_build returns. The enabled set is the view's, borrowed, so the view
 * outlives the scope: both are the command arena's, as every caller builds them.
 *
 * Empty-enabled policy
 * --------------------
 * Neither way of reading the set translates "no enabled profiles" into an error:
 * an empty set is an answer of scope_build and scope_resolve_enabled alike, and
 * what it means is each command's own. apply converges to it (an empty view,
 * orphan cleanup running) and status reads it as a degraded mode (everything an
 * orphan), neither with special handling; a command that speaks of it — refusing
 * it, or warning it and going on — takes its words from scope_require_enabled,
 * which says which of two facts the empty set is.
 */

#ifndef DOTTA_SCOPE_H
#define DOTTA_SCOPE_H

#include <git2.h>
#include <stdbool.h>
#include <types.h>

#include "infra/input.h"
#include "infra/pathspec.h"

/* Forward decls: the view's, the profile's, the table's and the state's full
 * APIs live in core/manifest.h, core/profiles.h, infra/mount.h and core/state.h.
 * scope reads the view — its set, and the claim an argument names in it — a named
 * profile's own view of an argument, placed by the table, and the state's enabled
 * rows alone, so the header names the four types and stays free of those
 * dependencies. C11 §6.7p3 permits typedef-name redeclaration. */
typedef struct manifest manifest_t;
typedef struct mount_table mount_table_t;
typedef struct profile profile_t;
typedef struct state state_t;

/**
 * Opaque scope handle.
 *
 * Definition lives in scope.c; consumers interact only via the accessors and
 * predicates below.
 */
typedef struct scope scope_t;

/**
 * Aggregated build inputs.
 *
 * A command-agnostic view of the four CLI-derived dimensions, one raw array and
 * its count each. All array fields may be NULL when the corresponding count is
 * zero.
 *
 * Ownership: borrowed. scope_build deep-copies everything it needs; the caller
 * may free the backing arrays immediately after scope_build returns.
 */
typedef struct scope_inputs {
    char *const *profiles;          /* Profile names on their own: -p, or a bare name (raw CLI) */
    size_t profile_count;
    char *const *paths;             /* Positional path arguments (raw CLI) */
    size_t path_count;
    char *const *refspecs;          /* Positional profile:path arguments, each naming its profile (raw CLI) */
    size_t refspec_count;
    char *const *exclude_patterns;  /* -e exclude patterns (raw CLI) */
    size_t exclude_count;
} scope_inputs_t;

/**
 * Build a scope from the view and raw CLI inputs.
 *
 * Steps performed (in order):
 *   1. Borrow the enabled set off the view — the enabled rows whose branch the
 *      build found (core/manifest.h manifest_profiles) — which may be none (see
 *      "Empty-enabled policy" above).
 *   2. Read each profile:path argument whole (infra/input.h input_refspec): its
 *      profile and its path. Its commit is the view's (core/manifest.h
 *      manifest_build) and never read here, and the token is never cut at its
 *      '@' first, which would read another commit. One that names no profile is
 *      its caller's bug.
 *   3. Check every profile the line names against the enabled set (scope_filter):
 *      -p's names into the filter, the profile:path arguments' into theirs; one
 *      not in the set is refused, and a name given twice is one profile.
 *   4. Compile the paths: the positional arguments into the path filter
 *      (infra/pathspec) — one matcher over the two keys a managed path has, each
 *      input read in the key its own shape names, and none, every path in, where
 *      none was given — and each profile:path profile's paths, in the order given,
 *      into a matcher of its own.
 *   5. Compile the -e layer into `arena` (ignore_excludes_compile): a pattern
 *      the grammar refuses refuses the build, under the flag's name.
 *   6. List the scope's face (scope_profiles): each enabled profile the line
 *      names, in precedence order.
 *
 * @param repo   Repository: a profile the line names that is not enabled is asked
 *               of it, to tell a disabled profile from none here (must not be NULL)
 * @param view   The run's view, ctx->run.manifest (must not be NULL; borrowed
 *               for the scope's life, whose enabled set is the view's)
 * @param in     Inputs (must not be NULL)
 * @param arena  Arena the scope lives in, and everything it holds (must not be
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
 * The filter a line's profile names make over the set a command reads: each name
 * the set holds, once
 *
 * Every name checked against `enabled`: one the set lacks is refused, whether
 * it names a profile not enabled ("is not enabled") or none here at all
 * (core/profiles.h profile_require's refusal) — a filter never narrows in silence.
 * A name given twice is one profile, kept where it was first given. No name is
 * no filter: an empty one, which narrows nothing.
 *
 * Readers: scope_build, over the view's set — -p's names, and the profiles the
 * profile:path arguments name; cmds/sync.c cmd_sync, over every enabled row,
 * its branch here or not.
 *
 * @param repo Repository: a name the set lacks is asked of it, to tell a profile
 *             not enabled from none here (must not be NULL)
 * @param enabled The set the command reads (must not be NULL)
 * @param names The names, raw: -p's, or the profile:path arguments' profiles
 *              (must not be NULL where count > 0)
 * @param count How many
 * @param arena Arena the filter lives in (must not be NULL)
 * @param out The filter, in the order its names were first given (must not be
 *            NULL; left as it was on a refusal)
 * @return Error or NULL on success
 */
error_t scope_filter(
    git_repository *repo,
    const string_array_t *enabled,
    char *const *names,
    size_t count,
    arena_t *arena,
    string_array_t *out
);

/**
 * The refusal an empty enabled set earns, or NULL where it holds a profile
 *
 * `enabled` is the set a command reads: the enabled rows whose branch is here —
 * the view's (core/manifest.h manifest_profiles, asked there or through
 * scope_enabled) or the resolver's (scope_resolve_enabled). Empty, it is one of
 * two facts, and the rows say which: none is enabled, or each one is and Git
 * holds no branch for it — a row whose branch is here is in the set, since both
 * producers drop a row only on a proven absence and fail on every other answer.
 * A set of every enabled row, its branch here or not, is empty only where none
 * is enabled, and so earns the first fact alone.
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
 * `filter` narrows the search to the profiles it names — the ones -p named, each
 * an enabled profile (scope_build refuses any other) — still asked in the enabled
 * set's order; NULL asks every enabled profile.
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
 * was searched — any enabled profile, or the profiles the filter names — with
 * no cause under it, because one profile's sentence is not this one's. An empty
 * set is that same absence; both readers refuse an empty enabled set in their
 * own words before they ask.
 *
 * Readers: cmds/diff.c diff_commit_to_workspace (the filter -p's), cmds/show.c
 * cmd_show (a commit named with no profile, no filter). A range's two ends are
 * searched for together (scope_resolve_range). A caller that names one profile
 * resolves in it directly (sys/revision.h revision_load) — the question there
 * is not which profile.
 *
 * @param repo Repository (must not be NULL)
 * @param enabled The enabled set, in precedence order (must not be NULL)
 * @param filter The profiles the search may ask, or NULL for all of `enabled`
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
    const string_array_t *filter,
    const char *commit_ref,
    git_commit **out_commit,
    const char **out_profile
);

/**
 * The enabled profile that holds both ends of a range, and the two commits
 *
 * A range is one profile's history, so its ends are searched for together: both
 * read once, before any profile is asked, then scope_resolve_commit's order and
 * failure rule — from the highest precedence down, among what `filter` names, a
 * head or a history that will not read ending the search — with each head read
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
 * @param filter The profiles the search may ask, or NULL for all of `enabled`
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
    const string_array_t *filter,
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

/* -------------------------------------------------------------------- */
/* Definitional accessors                                               */
/* -------------------------------------------------------------------- */

/**
 * Persistent enabled set — the view's scope.
 *
 * The enabled profiles, validated against the branches, in precedence order.
 * Never the filter. Always non-NULL; the array may be empty (an empty view is a
 * valid state). The view's own (core/manifest.h manifest_profiles), lent on by
 * the scope: valid for as long as the view is.
 */
const string_array_t *scope_enabled(const scope_t *s);

/**
 * The scope's profiles — its display and hook face.
 *
 * The enabled profiles the line names, each once, in precedence order — the set's
 * own (scope_enabled), whatever order the line named them in: those it names on
 * their own and by a profile:path, and every one where a word on its own reaches
 * every one — a path named on its own, or a line naming nothing. Use this for
 * hook context strings ("what the user asked for") and for verbose output.
 *
 * Always non-NULL. Borrowed from the scope.
 */
const string_array_t *scope_profiles(const scope_t *s);

/* -------------------------------------------------------------------- */
/* Raw-dimension accessors                                              */
/* -------------------------------------------------------------------- */

/**
 * The paths named on their own, raw: the positional arguments' filter (NULL when
 * none were given), never a profile:path's.
 *
 * Consumers that read the filter itself — diff (a commit range selected delta
 * by delta, a commit's view compared under it: cmds/diff.c diff_select_delta_cb,
 * diff_print_view, diff_write_view) and update's named re-derivation, which hands
 * it to the draft, which asks it of each rung of the chains it climbs
 * (cmds/update.c cmd_update, core/profiles.h profile_derive_ancestors). Neither
 * verb names a profile:path; one that does reads its paths through the per-item
 * questions and the coverage, never here. Per-iteration checks of a path itself
 * should use scope_accepts_path instead, and of a place no look reached
 * scope_accepts_beneath; how many paths the line names is scope_path_count's
 * answer, and what each entry reached the coverage's (scope_coverage_t).
 *
 * Borrowed from the scope.
 */
const pathspec_t *scope_paths(const scope_t *s);

/* -------------------------------------------------------------------- */
/* The build's shape                                                    */
/* -------------------------------------------------------------------- */

/** True if the line names a profile: -p, a bare name, or a profile:path. */
bool scope_filters_profiles(const scope_t *s);

/** True if the line names a path: a positional path, or a profile:path. */
bool scope_filters_paths(const scope_t *s);

/**
 * How many paths the line names: the entries of the paths named on their own,
 * then of each profile:path profile's, each spelling of one path once
 * (infra/pathspec.h pathspec_count) — more than scope_paths holds where the line
 * names a profile:path.
 *
 * Readers: cmds/apply.c cmd_apply's -v count, cmds/diff.c diff_print_coverage,
 * and the coverage, whose entries these are (scope_coverage_create).
 */
size_t scope_path_count(const scope_t *s);

/* -------------------------------------------------------------------- */
/* Per-iteration predicates                                             */
/* -------------------------------------------------------------------- */

/**
 * Profile dimension check: the profiles the words named on their own reach.
 *
 * The CLI filter's names where it holds any; else every profile where a word on
 * its own reaches every one — a path named on its own, or a line naming nothing
 * — and none beside profile:path arguments alone, each of which names its own
 * profile, asked through scope_accepts_path. The profile must not be NULL: every
 * subject a reader asks about has one.
 *
 * Asked alone by cmds/status.c — status_print_profiles, status_print_manifest,
 * status_partition, status_write, status_print_summary — whose scope names no
 * path and no profile:path, so every profile matches there where no CLI filter
 * was given; by cmds/apply.c apply_print_health, of a profile with no branch,
 * the one subject there that carries no path; and by the scope's own questions:
 * scope_accepts_path, scope_accepts_beneath, the coverage (scope_coverage_add)
 * and the face. A site that holds a subject's path asks the two as one.
 */
bool scope_accepts_profile(const scope_t *s, const char *profile);

/**
 * Profile and path dimension check, asked as one: does the line take this profile's
 * path?
 *
 * The run takes what each word selects: a profile:path argument its profile's
 * paths there, asked of that profile's own matcher; the words named on their
 * own the paths of the profiles they reach (scope_accepts_profile) in the path
 * filter, the profiles and the paths narrowing each other — every path of those
 * profiles where no path filter was built. Both names of the subject: a filter
 * entry reads the one in its own vocabulary — a filesystem shape the filesystem
 * path, a storage shape or a bare pattern the name (pathspec_matches). A name
 * the caller does not have is NULL and is read by no entry of that vocabulary;
 * a subject with neither name matches nothing under a filter.
 *
 * `kind` is the manifest's kind of the path — PATH_KIND_DIRECTORY for a tracked
 * directory even when a file currently squats it on disk. State file rows are
 * always PATH_KIND_FILE; workspace items carry item_kind.
 */
bool scope_accepts_path(
    const scope_t *s,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path,
    path_kind_t kind
);

/**
 * Profile and path dimension check, for a place no look reached.
 *
 * scope_accepts_path's twin: may a path of the profile at or beneath the place
 * be accepted? A place the scan could not look answers for every path beneath
 * it, so it is in scope wherever such a path could be: within the reach of the
 * profile's own profile:path matcher, or of the path filter where the words named
 * on their own reach the profile (scope_accepts_profile) — each matcher asked
 * of the place (infra/pathspec.h pathspec_matches_beneath), and every place of
 * such a profile where no path filter was built.
 *
 * Reader: cmds/update.c update_partition, a place the scan could not look. A
 * reader not on this list is a bug.
 */
bool scope_accepts_beneath(
    const scope_t *s,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path
);

/**
 * Exclude dimension check.
 *
 * Returns true when storage_path IS excluded by a CLI -e pattern (asymmetric
 * with scope_accepts_* by design — reads naturally at call sites: `if
 * (scope_is_excluded(s, p, k)) { ... }`).
 *
 * Uses gitignore semantics via base/gitignore: `!`-negation, directory walk-up
 * (so `-e 'build/'` matches files under `build/`), anchoring, and `**` recursive
 * globs, evaluated on the mount-relative path (infra/label.h `label_tail`): `-e
 * '.cache/x/'` names `~/.cache/x`, as it would in `.dottaignore`. A directory-only
 * pattern (`build/`) matches the directory itself only for PATH_KIND_DIRECTORY
 * — the kind is what makes `-e 'dir/'` mean "leave that directory alone" for
 * the directory as well as its contents. NULL storage_path or no exclude patterns
 * returns false.
 *
 * It is exclusion, not selection, and an excluded directory is final: `-e 'build/'
 * -e '!build/keep'` does not keep the file, because nothing beneath an excluded
 * directory can be re-included (base/gitignore.h). The escape is git's own idiom:
 * name the contents rather than the directory — `build/` with a star after the
 * slash — and the `!` beneath it stands, because a pattern that matches no
 * directory builds no barrier. One flag, one compile (ignore_excludes_compile),
 * one program — exclusion, as add's walk reads it — and two roles. Here the rules
 * are asked alone, of paths the command already holds, which `.dottaignore` has
 * no say over: a `!` answers only the -e rules before it. On `add`, whose walk
 * discovers paths, the same rules are the top layer of `.dottaignore`'s ruleset,
 * and a `!` also re-admits what a lower layer excluded. update's discovery scan
 * reads no -e (core/workspace), so on update a new file a lower layer excluded
 * is never nominated, whatever -e says.
 */
bool scope_is_excluded(
    const scope_t *s, const char *storage_path, path_kind_t kind
);

/**
 * Combined per-iteration check.
 *
 * Equivalent to:
 *     scope_accepts_path(s, profile, filesystem_path, storage_path, kind) &&
 *         !scope_is_excluded(s, storage_path, kind)
 *
 * Use at sites that do not need by-reason granularity. Sites that count or report
 * exclusion reasons separately should ask the two granular predicates apart.
 */
bool scope_accepts_entry(
    const scope_t *s,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path,
    path_kind_t kind
);

/* -------------------------------------------------------------------- */
/* The coverage of the paths a line names                               */
/* -------------------------------------------------------------------- */

/**
 * The coverage of the paths a line names: what each of their entries reached
 * among the subjects a verb hands it
 *
 * One question per entry: did it reach a subject of the verb's universe? The
 * entries are the paths named on their own, then each profile:path profile's,
 * and each is asked alone — an exact one by equality or ancestry, a rule at any
 * rung, either polarity (infra/pathspec.h pathspec_entry_matches) — so no entry's
 * negation folds into another's answer, and a negation that left a subject out
 * has reached it. An entry is reached by a subject of a profile its word names
 * — one the words named on their own reach (scope_accepts_profile), or the
 * profile:path's own — or by any subject the run takes, by its own word or
 * another's (scope_accepts_path): so a profile:path's entry, a negation's too,
 * is reached by another profile's path the line takes by another word. Any other
 * subject it matches is hidden, and the first such is kept, so an entry whose
 * subjects were all hidden says whose the first was. -e plays no part: what a
 * flag withholds counts as reached.
 *
 * Each verb names its universe, hands its subjects in one at a time, in the one
 * shape every subject has whatever the verb holds it as — a profile, two names
 * and a kind (scope_coverage_add) — and words the misses itself. Readers:
 * cmds/diff.c diff_validate_filter, over a view's rows, and diff_commits, over
 * the names a commit range's two trees hold; cmds/apply.c cmd_apply, over the
 * workspace's items, active and orphaned, and the claims no row stands for that
 * its health lists (apply_print_health); cmds/update.c cmd_update, over the active
 * items and the scan's. A reader not on this list is a bug.
 *
 * A value of the arena it was made in, the misses with it; nothing frees one.
 */
typedef struct scope_coverage scope_coverage_t;

/**
 * An entry no subject reached: none of a profile its word names, and none the
 * run takes
 */
typedef struct {
    pathspec_entry_t entry;          /* The entry as its word typed it, a profile:path's with its profile */
    const char *profile;             /* The profile its word names, a profile:path's; NULL: a path named on its own */
    const char *hidden;              /* The first profile whose subject it matched, its word leaving it out; NULL: none */
} scope_miss_t;

/**
 * The misses, in the coverage's order: the paths named on their own, then each
 * profile:path profile's
 */
typedef struct {
    const scope_miss_t *entries;
    size_t count;
} scope_misses_t;

/**
 * A coverage of the paths the line names, no entry reached yet
 *
 * Where the line names no path there is nothing to reach: scope_coverage_add
 * answers false at once, and the misses are none.
 *
 * @param s     The scope whose filters every subject is asked under (must not
 *              be NULL; borrowed for the coverage's life)
 * @param arena Arena the coverage and its misses live in (must not be NULL)
 * @return The coverage; never NULL
 */
scope_coverage_t *scope_coverage_create(const scope_t *s, arena_t *arena);

/**
 * Hand the coverage one subject of the verb's universe
 *
 * The subject in the shape scope_accepts_entry reads one: each entry no subject
 * reached yet is asked of its names and kind, and one that matches is reached
 * where the profile is one its word names or the run takes the subject, else
 * keeps the profile where it kept none before.
 *
 * @param c               The coverage (must not be NULL)
 * @param profile         The subject's profile (borrowed: a miss lends it on)
 * @param filesystem_path Where the subject stands (NULL: no filesystem entry
 *                        reads it)
 * @param storage_path    The subject's name (NULL: no storage entry reads it)
 * @param kind            What the subject is, as scope_accepts_path reads it
 * @return Whether an entry is left to reach — false once every one is, and at
 *         once where the line names no path, so a verb may stop handing subjects in
 */
bool scope_coverage_add(
    scope_coverage_t *c,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path,
    path_kind_t kind
);

/**
 * The entries no subject reached, in the coverage's order, each as its word typed
 * it
 *
 * @param c The coverage (must not be NULL)
 * @return The misses, in the coverage's arena; none where the line names no path
 */
scope_misses_t scope_coverage_misses(const scope_coverage_t *c);

#endif /* DOTTA_SCOPE_H */
