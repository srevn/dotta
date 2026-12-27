/**
 * scope.c - What a command works on: implementation
 */

#include "core/scope.h"

#include <string.h>

#include "base/arena.h"
#include "base/array.h"
#include "base/error.h"
#include "base/gitignore.h"
#include "core/ignore.h"
#include "core/manifest.h"
#include "core/profiles.h"
#include "core/state.h"
#include "infra/input.h"
#include "infra/label.h"
#include "infra/pathspec.h"
#include "sys/gitops.h"
#include "sys/revision.h"

/**
 * Internal scope representation.
 *
 * A value of the arena scope_build is handed, as everything it holds is but the
 * enabled set, which is the view's own, borrowed: the names it lists and the
 * filters it compiles. One field a dimension, a profile:path's two paired with
 * the words named on their own — its profiles beside the filter, and beside the
 * path filter one matcher a profile, aligned with them by index. The excludes
 * are the -e layer core/ignore compiles (ignore_excludes_compile) — the rules
 * add's builder takes as its top layer, asked alone here (scope_excludes).
 */
struct scope {
    const string_array_t *enabled;               /* Persistent enabled set, the view's; may be empty */
    string_array_t filter;                       /* Profiles named on their own, each enabled; empty: none named */
    string_array_t refspec_profiles;             /* Each profile a profile:path names, once, each enabled */
    pathspec_t *paths;                           /* Paths named on their own; NULL: none named */
    pathspec_t **refspec_paths;                  /* refspec_profiles.entries[i]'s paths: one matcher a profile */
    const gitignore_ruleset_t *excludes_ruleset; /* The -e layer; NULL when no excludes */
    string_array_t profiles;                     /* The face: the enabled profiles the line names, in precedence order */
};

/* -------------------------------------------------------------------- */
/* Construction                                                         */
/* -------------------------------------------------------------------- */

error_t scope_build(
    git_repository *repo, const manifest_t *view, const scope_inputs_t *in,
    arena_t *arena, scope_t **out
) {
    CHECK_NULL(repo);
    CHECK_NULL(view);
    CHECK_NULL(in);
    CHECK_NULL(arena);
    CHECK_NULL(out);

    /* The scope and everything it holds are the arena's: nothing frees one, and
     * a refusal below leaves only the arena's bytes behind */
    scope_t *s = arena_calloc(arena, 1, sizeof(*s));

    /* 1. The enabled set: the view's own — the enabled rows whose branch the
     *    build found (core/manifest.h manifest_profiles) — borrowed, so the scope
     *    and the view answer one instant's question with one list. May be empty:
     *    an empty scope is not an error ("Empty-enabled policy", scope.h). */
    s->enabled = manifest_profiles(view);

    /* 2. The profile:path arguments, each read whole (infra/input.h input_refspec):
     *    its profile and its path. Its commit is the view's (core/manifest.h
     *    manifest_build) and never read here, and the token is never cut at its
     *    '@' first, which would read another commit. One that names no profile
     *    is its caller's bug. */
    input_refspec_t *refspecs = arena_calloc(arena, in->refspec_count, sizeof(*refspecs));
    string_array_t names;
    string_array_init(&names, arena, in->refspec_count);
    for (size_t i = 0; i < in->refspec_count; i++) {
        error_t err = input_refspec(in->refspecs[i], arena, &refspecs[i]);
        if (err) return err;
        CHECK_ARG(refspecs[i].profile != NULL, "a profile:path argument names its profile");
        string_array_push(&names, refspecs[i].profile);
    }

    /* 3. The profiles the line names, every one checked against that set
     *    (scope_resolve_profiles): the view read the branches on the way in, so
     *    a name in it is a branch. -p's names into the filter, the profile:path
     *    arguments' into theirs. */
    error_t err = scope_resolve_profiles(
        repo, s->enabled, in->profiles, in->profile_count, arena, &s->filter
    );
    if (err) return err;
    err = scope_resolve_profiles(
        repo, s->enabled, names.entries, names.count, arena, &s->refspec_profiles
    );
    if (err) return err;

    /* 4. The paths. The positional ones into the path filter: one matcher over
     *    both keys a managed path has, each input read in the key its own shape
     *    names (infra/pathspec) — and none, every path in, where no positional
     *    was given. Then each profile:path profile's, in the order given, into
     *    a matcher of its own: a matcher is one ordered program, so no profile's
     *    negation runs against another's paths. Each profile has a path at least
     *    — the reading refuses one naming no file — so none has the matcher that
     *    takes every path. */
    err = pathspec_create(in->paths, in->path_count, arena, &s->paths);
    if (err) return err;

    s->refspec_paths = arena_calloc(arena, s->refspec_profiles.count, sizeof(*s->refspec_paths));
    string_array_t inputs;
    string_array_init(&inputs, arena, in->refspec_count);
    for (size_t i = 0; i < s->refspec_profiles.count; i++) {
        string_array_clear(&inputs);
        for (size_t j = 0; j < in->refspec_count; j++) {
            if (strcmp(refspecs[j].profile, s->refspec_profiles.entries[i]) == 0) {
                string_array_push(&inputs, refspecs[j].path);
            }
        }

        err = pathspec_create(inputs.entries, inputs.count, arena, &s->refspec_paths[i]);
        if (err) return err;
    }

    /* 5. The -e layer, compiled once (core/ignore): a pattern the grammar refuses
     *    refuses the scope, under the flag's name. */
    err = ignore_excludes_compile(
        in->exclude_patterns, in->exclude_count, arena, &s->excludes_ruleset
    );
    if (err) return err;

    /* 6. The face, once every word is read — scope_profiles' answer: each enabled
     *    profile the line names, on its own or by a profile:path, in the set's
     *    order whatever order the line named it in, so every screen that lists
     *    the scope's profiles lists them as the view layers them. A list of the
     *    scope's own, whatever the line named. */
    string_array_init(&s->profiles, arena, s->enabled->count);
    for (size_t i = 0; i < s->enabled->count; i++) {
        if (scope_accepts_profile(s, s->enabled->entries[i]) ||
            string_array_contains(&s->refspec_profiles, s->enabled->entries[i])) {
            string_array_push(&s->profiles, s->enabled->entries[i]);
        }
    }

    *out = s;
    return NULL;
}

/* -------------------------------------------------------------------- */
/* The enabled set, and the questions asked of it                       */
/* -------------------------------------------------------------------- */

error_t scope_resolve_enabled(
    git_repository *repo, const state_t *state, arena_t *arena, string_array_t *out
) {
    CHECK_NULL(repo);
    CHECK_NULL(state);
    CHECK_NULL(arena);
    CHECK_NULL(out);

    /* The enabled rows, where the handle holds them: nothing below moves them
     * (core/state.h state_profiles) */
    state_profiles_t enabled_profiles = state_profiles(state);

    /* Every enabled branch asked at once whether it is here (sys/gitops.h
     * gitops_branches_exist): however many are gone, the store's packed refs
     * are read once, and where every one is here, never */
    const char **names = arena_calloc(arena, enabled_profiles.count, sizeof(*names));
    bool *stands = arena_calloc(arena, enabled_profiles.count, sizeof(*stands));
    for (size_t i = 0; i < enabled_profiles.count; i++) {
        names[i] = enabled_profiles.entries[i].name;
    }
    error_t err = gitops_branches_exist(repo, names, enabled_profiles.count, stands);
    if (err) return err;

    /* The answer, the arena's: each profile whose branch is here. One that is
     * gone is dropped unsaid — the health commands say it, off the view
     * (core/manifest.h manifest_missing). */
    string_array_t valid_profiles;
    string_array_init(&valid_profiles, arena, 0);
    for (size_t i = 0; i < enabled_profiles.count; i++) {
        if (stands[i]) string_array_push(&valid_profiles, names[i]);
    }

    *out = valid_profiles;
    return NULL;
}

error_t scope_resolve_profiles(
    git_repository *repo, const string_array_t *enabled, char *const *names,
    size_t count, arena_t *arena, string_array_t *out
) {
    CHECK_NULL(repo);
    CHECK_NULL(enabled);
    CHECK_NULL(arena);
    CHECK_NULL(out);

    /* Every name must be in the set. That is the one question: a name not in it
     * is refused whether it is a profile not enabled or a typo — a line that
     * narrowed to nothing would touch nothing and say nothing. The refusal tells
     * the two apart by asking the refusing verb, one lookup paid only here: when
     * it does not refuse, the branch is here and the fact is that it is not
     * enabled. A name given twice, by -p or as a positional, is one profile,
     * kept where it was first given: every reader of the answer acts on each
     * profile once. */
    string_array_t profiles;
    string_array_init(&profiles, arena, count);
    for (size_t i = 0; i < count; i++) {
        if (string_array_contains(&profiles, names[i])) continue;
        if (!string_array_contains(enabled, names[i])) {
            error_t err = profile_require(repo, names[i]);
            if (err) return err;
            return error_create(ERR_INVALID_ARG, "Profile '%s' is not enabled", names[i]);
        }
        string_array_push(&profiles, names[i]);
    }

    *out = profiles;
    return NULL;
}

error_t scope_require_enabled(
    const state_t *state, const string_array_t *enabled, arena_t *arena
) {
    CHECK_NULL(state);
    CHECK_NULL(enabled);
    CHECK_NULL(arena);

    if (enabled->count > 0) return NULL;

    /* Empty: the rows say which of the two facts it is. None at all is a set
     * nothing enabled. */
    state_profiles_t enabled_profiles = state_profiles(state);
    if (enabled_profiles.count == 0) {
        return error_create(ERR_NOT_FOUND, "No profile is enabled");
    }

    /* Every row's branch is gone — the set holds each row whose branch is here
     * (the header) — named in apply's words for the same fact (cmds/apply.c
     * apply_print_health's Profiles with no branch), in the arena the caller
     * lent */
    string_array_t names;
    string_array_init(&names, arena, enabled_profiles.count);
    for (size_t i = 0; i < enabled_profiles.count; i++) {
        string_array_push(&names, enabled_profiles.entries[i].name);
    }
    return error_create(
        ERR_NOT_FOUND, "%s '%s' %s enabled, and Git holds no branch for %s",
        enabled_profiles.count == 1 ? "Profile" : "Profiles",
        string_array_join(arena, &names, "', '"),
        enabled_profiles.count == 1 ? "is" : "are",
        enabled_profiles.count == 1 ? "it" : "any of them"
    );
}

/*
 * The search's absence, said of what it searched: every enabled profile, or the
 * ones -p names — a search that left the holder out has not made the commit "any
 * enabled profile"'s absence. No cause under it: one profile's sentence is not
 * this one's.
 */
static error_t scope_unheld(const char *commit_ref, const string_array_t *searched) {
    if (!searched) {
        return error_create(
            ERR_NOT_FOUND, "Commit '%s' not found in any enabled profile",
            commit_ref
        );
    }

    /* Joined in the arena the names are kept in: an array remembers its arena
     * (base/array.h) */
    return error_create(
        ERR_NOT_FOUND, "Commit '%s' not found in profile%s '%s'", commit_ref,
        searched->count == 1 ? "" : "s", string_array_join(searched->arena, searched, "', '")
    );
}

error_t scope_resolve_commit(
    git_repository *repo, const string_array_t *enabled, const string_array_t *searched,
    const char *commit_ref, git_commit **out_commit, const char **out_profile
) {
    CHECK_NULL(repo);
    CHECK_NULL(enabled);
    CHECK_NULL(commit_ref);
    CHECK_NULL(out_commit);
    CHECK_NULL(out_profile);

    /* The revision once, whatever the set: a spelling that names nothing is its
     * own failure, before any profile could be passed over for it. */
    revision_t rev;
    error_t err = revision_resolve(repo, commit_ref, &rev);
    if (err) return err;

    /* From the highest precedence down: the last enabled wins every path it shares,
     * so its head is the HEAD the view reads. */
    for (size_t i = enabled->count; i-- > 0;) {
        const char *profile = enabled->entries[i];
        if (searched && !string_array_contains(searched, profile)) continue;

        /* The profile's head, read once, and the revision asked of it. A head
         * or a history that will not read ends the search where it stands, whatever
         * a later profile would have said: what comes back is the first holder
         * in precedence order, a claim about every profile ahead of it, and a
         * branch that would not read is one the claim cannot be made over. */
        git_commit *head = NULL;
        err = gitops_load_branch_commit(repo, profile, &head);
        if (err) return err;

        git_commit *commit = NULL;
        err = revision_find(repo, &rev, profile, head, &commit);
        git_commit_free(head);
        if (err) return err;

        /* Nothing is published until a profile answers. */
        if (commit) {
            *out_commit = commit;
            *out_profile = profile;
            return NULL;
        }
    }

    /* Every profile searched was asked, and each said the commit is not its. */
    return scope_unheld(commit_ref, searched);
}

error_t scope_resolve_range(
    git_repository *repo, const string_array_t *enabled, const string_array_t *searched,
    const char *commit1_ref, const char *commit2_ref, git_commit **out_commit1,
    git_commit **out_commit2, const char **out_profile
) {
    CHECK_NULL(repo);
    CHECK_NULL(enabled);
    CHECK_NULL(commit1_ref);
    CHECK_NULL(commit2_ref);
    CHECK_NULL(out_commit1);
    CHECK_NULL(out_commit2);
    CHECK_NULL(out_profile);

    /* Both ends once, before any profile is asked: a spelling that names nothing
     * is its own failure, at either end. */
    revision_t rev1;
    revision_t rev2;
    error_t err = revision_resolve(repo, commit1_ref, &rev1);
    if (err) return err;
    err = revision_resolve(repo, commit2_ref, &rev2);
    if (err) return err;

    /* Each end's first holder alone, for the refusal */
    const char *holder1 = NULL;
    const char *holder2 = NULL;

    /* The single search's order: from the highest precedence down, among what
     * is searched. */
    for (size_t i = enabled->count; i-- > 0;) {
        const char *profile = enabled->entries[i];
        if (searched && !string_array_contains(searched, profile)) continue;

        /* The head read once and both ends asked of it, so a range is one head's
         * history. A head or a history that will not read ends the search, as
         * the single search's does. */
        git_commit *head = NULL;
        err = gitops_load_branch_commit(repo, profile, &head);
        if (err) return err;

        git_commit *commit1 = NULL;
        git_commit *commit2 = NULL;
        err = revision_find(repo, &rev1, profile, head, &commit1);
        if (!err) err = revision_find(repo, &rev2, profile, head, &commit2);
        git_commit_free(head);

        /* Nothing is published until a profile holds both. */
        if (commit1 && commit2) {
            *out_commit1 = commit1;
            *out_commit2 = commit2;
            *out_profile = profile;
            return NULL;
        }

        if (commit1 && !holder1) holder1 = profile;
        if (commit2 && !holder2) holder2 = profile;
        git_commit_free(commit1);
        git_commit_free(commit2);
        if (err) return err;
    }

    /* Every profile searched was asked: an end none holds is its absence, and
     * ends held only apart are no one profile's history. */
    if (!holder1) return scope_unheld(commit1_ref, searched);
    if (!holder2) return scope_unheld(commit2_ref, searched);
    return error_create(
        ERR_VALIDATION, "Commits belong to different profiles ('%s' and '%s')",
        holder1, holder2
    );
}

error_t scope_resolve_claim(
    git_repository *repo, const manifest_t *view, const input_path_t *arg,
    arena_t *arena, const char **out_profile, const char **out_name
) {
    CHECK_NULL(repo);
    CHECK_NULL(view);
    CHECK_NULL(arg);
    CHECK_NULL(arena);
    CHECK_NULL(out_profile);
    CHECK_NULL(out_name);

    /* Asked of the view first, in the key the argument names: a path is the row
     * standing there, a name its one holder — or, held once per binding, the
     * refusal naming each */
    const manifest_row_t *row = NULL;
    error_t err = NULL;
    switch (arg->key) {
        case INPUT_KEY_FILESYSTEM:
            row = manifest_lookup(view, arg->filesystem_path);
            break;

        case INPUT_KEY_STORAGE:
            err = manifest_holder(arena, view, arg->storage_path, &row);
            break;
    }
    if (err) return err;
    if (row) {
        *out_profile = row->profile;
        *out_name = row->storage_path;
        return NULL;
    }

    /* A path no row stands at is the view's absence, and why where the view places
     * claims nowhere: those stand at no path, and their names are the key that
     * reaches them */
    if (arg->key == INPUT_KEY_FILESYSTEM) {
        if (manifest_unbound(view).count > 0) {
            return error_create(
                ERR_NOT_FOUND, "'%s' not found in any enabled profile; some of their "
                "paths have no target on this machine, and only their storage paths "
                "name them", arg->filesystem_path
            );
        }
        return error_create(
            ERR_NOT_FOUND, "'%s' not found in any enabled profile", arg->filesystem_path
        );
    }

    /* A name no row stands under: each enabled profile asked what its two documents
     * hold there, in precedence order (core/profiles.h profile_holds) — a file
     * or a directory, a gitlink being no claim. A profile that will not read
     * ends the search, whatever a later one would have said: the answer is a
     * claim about every profile. */
    const string_array_t *enabled = manifest_profiles(view);
    string_array_t holders;
    string_array_init(&holders, arena, 0);
    for (size_t i = 0; i < enabled->count; i++) {
        profile_t *profile = NULL;
        profile_held_t held;
        err = profile_load(repo, enabled->entries[i], &profile);
        if (!err) err = profile_holds(profile, arg->storage_path, &held);
        profile_free(profile);
        if (err) return err;

        if (held.kind == PROFILE_HELD_FILE || held.kind == PROFILE_HELD_DIRECTORY) {
            string_array_push(&holders, enabled->entries[i]);
        }
    }

    /* Several, each named, and no path beside a name that stands nowhere; else
     * the one under the name as typed; else the absence, every enabled profile's */
    if (holders.count > 1) {
        return error_create(
            ERR_INVALID_ARG, "'%s' is held by %zu profiles: %s", arg->storage_path,
            holders.count, string_array_join(arena, &holders, ", ")
        );
    }
    if (holders.count == 1) {
        *out_profile = holders.entries[0];
        *out_name = arg->storage_path;
        return NULL;
    }

    return error_create(
        ERR_NOT_FOUND, "'%s' not found in any enabled profile", arg->storage_path
    );
}

error_t scope_resolve_name(
    profile_t *profile, const mount_table_t *mounts, const input_path_t *arg,
    arena_t *arena, const char **out_name, const manifest_t **out_view
) {
    CHECK_NULL(profile);
    CHECK_NULL(mounts);
    CHECK_NULL(arg);
    CHECK_NULL(arena);
    CHECK_NULL(out_name);

    /* Asked in the key the argument names: a name is Git's key as typed, and a
     * path the profile's own view names — the claim it holds there, else the
     * name a claim there would take, naming being total */
    error_t err = NULL;
    manifest_t *view = NULL;
    switch (arg->key) {
        case INPUT_KEY_FILESYSTEM:
            err = manifest_build_profile(profile, mounts, arena, &view);
            if (!err) {
                *out_name = manifest_claim_name(
                    arena, view, profile_name(profile), arg->filesystem_path
                );
            }
            break;

        case INPUT_KEY_STORAGE:
            *out_name = arg->storage_path;
            break;
    }

    /* The view that named a path, to a reader that asks for it: what it places
     * nowhere is why a path that reaches nothing does. A name lends none. */
    if (!err && out_view) *out_view = view;

    return err;
}

/* -------------------------------------------------------------------- */
/* Definitional accessors                                               */
/* -------------------------------------------------------------------- */

const string_array_t *scope_enabled(const scope_t *s) {
    return s->enabled;
}

const string_array_t *scope_profiles(const scope_t *s) {
    return &s->profiles;
}

const pathspec_t *scope_paths(const scope_t *s) {
    return s->paths;
}

/* -------------------------------------------------------------------- */
/* The build's shape                                                    */
/* -------------------------------------------------------------------- */

bool scope_filters_profiles(const scope_t *s) {
    return s->filter.count > 0 || s->refspec_profiles.count > 0;
}

bool scope_filters_paths(const scope_t *s) {
    return s->paths != NULL || s->refspec_profiles.count > 0;
}

size_t scope_path_count(const scope_t *s) {
    size_t count = pathspec_count(s->paths);
    for (size_t i = 0; i < s->refspec_profiles.count; i++) {
        count += pathspec_count(s->refspec_paths[i]);
    }

    return count;
}

/* -------------------------------------------------------------------- */
/* Per-iteration predicates                                             */
/* -------------------------------------------------------------------- */

bool scope_accepts_profile(const scope_t *s, const char *profile) {
    /* The CLI filter's names where it holds any; else every profile where a word
     * on its own reaches every one — a path, or a line naming nothing — and none
     * beside profile:path arguments alone, each of which names its own */
    if (s->filter.count > 0) return string_array_contains(&s->filter, profile);
    return s->paths != NULL || s->refspec_profiles.count == 0;
}

bool scope_accepts_path(
    const scope_t *s, const char *profile, const char *filesystem_path,
    const char *storage_path, path_kind_t kind
) {
    /* A profile:path: its profile's paths there, by that profile's own matcher */
    for (size_t i = 0; i < s->refspec_profiles.count; i++) {
        if (strcmp(s->refspec_profiles.entries[i], profile) == 0 &&
            pathspec_matches(s->refspec_paths[i], filesystem_path, storage_path, kind)) {
            return true;
        }
    }

    /* The words named on their own: the profiles and the paths narrow each other */
    return scope_accepts_profile(s, profile)
           && pathspec_matches(s->paths, filesystem_path, storage_path, kind);
}

bool scope_accepts_beneath(
    const scope_t *s, const char *profile, const char *filesystem_path,
    const char *storage_path
) {
    /* A profile:path: a path of its profile there may lie beneath the place */
    for (size_t i = 0; i < s->refspec_profiles.count; i++) {
        if (strcmp(s->refspec_profiles.entries[i], profile) == 0 &&
            pathspec_matches_beneath(s->refspec_paths[i], filesystem_path, storage_path)) {
            return true;
        }
    }

    /* The words named on their own: one the path filter may select there */
    return scope_accepts_profile(s, profile)
           && pathspec_matches_beneath(s->paths, filesystem_path, storage_path);
}

bool scope_excludes(
    const scope_t *s, const char *storage_path, path_kind_t kind
) {
    return gitignore_is_ignored(
        s->excludes_ruleset, label_tail(storage_path),
        kind == PATH_KIND_DIRECTORY
    );
}

bool scope_accepts_entry(
    const scope_t *s, const char *profile, const char *filesystem_path,
    const char *storage_path, path_kind_t kind
) {
    return scope_accepts_path(s, profile, filesystem_path, storage_path, kind)
           && !scope_excludes(s, storage_path, kind);
}

/* -------------------------------------------------------------------- */
/* The coverage of the paths a line names                               */
/* -------------------------------------------------------------------- */

/**
 * Internal coverage representation.
 *
 * Two answers per entry of the paths the line names, in the coverage's order —
 * the paths named on their own, then each profile:path profile's — two arrays
 * as long as the entries are, none where the line names no path: whether a subject
 * reached the entry, and else the first profile whose subject it matched, its
 * word leaving that profile out. A value of the arena it was made in, the misses
 * made there too.
 */
struct scope_coverage {
    const scope_t *scope;               /* The filters every subject is asked under */
    arena_t *arena;                     /* Where the misses are made */
    bool *reached;                      /* Per entry: a subject of a profile its word names, or one the run takes, reached it */
    const char **hidden;                /* Per entry: else the first profile whose subject it matched */
    size_t remaining;                   /* How many no subject reached yet: at birth, every one (scope_path_count) */
};

scope_coverage_t *scope_coverage_create(const scope_t *s, arena_t *arena) {
    CHECK_NULL(s);
    CHECK_NULL(arena);

    scope_coverage_t *c = arena_calloc(arena, 1, sizeof(*c));
    c->scope = s;
    c->arena = arena;
    c->remaining = scope_path_count(s);
    c->reached = arena_calloc(arena, c->remaining, sizeof(*c->reached));
    c->hidden = arena_calloc(arena, c->remaining, sizeof(*c->hidden));

    return c;
}

bool scope_coverage_add(
    scope_coverage_t *c, const char *profile, const char *filesystem_path,
    const char *storage_path, path_kind_t kind
) {
    CHECK_NULL(c);

    /* Each entry alone, and only one no subject reached yet: a match is the entry's
     * work whatever the subject's profile, and the profile decides whether it
     * answers the entry or only names whose subject it reached. The entries run
     * on through both loops, in the coverage's order. */
    size_t entry = 0;

    /* The paths named on their own: answered by a subject of a profile the words
     * on their own reach, or one the run takes by another word */
    for (size_t i = 0; i < pathspec_count(c->scope->paths); i++, entry++) {
        if (c->reached[entry] || !pathspec_entry_matches(
            c->scope->paths, i, filesystem_path, storage_path, kind
            )) {
            continue;
        }

        if (scope_accepts_profile(c->scope, profile) ||
            scope_accepts_path(c->scope, profile, filesystem_path, storage_path, kind)) {
            c->reached[entry] = true;
            c->remaining--;
        } else if (!c->hidden[entry]) {
            c->hidden[entry] = profile;
        }
    }

    /* Each profile:path profile's: answered by a subject of that profile, or
     * one the run takes by another word */
    for (size_t i = 0; i < c->scope->refspec_profiles.count; i++) {
        for (size_t j = 0; j < pathspec_count(c->scope->refspec_paths[i]); j++, entry++) {
            if (c->reached[entry] || !pathspec_entry_matches(
                c->scope->refspec_paths[i], j, filesystem_path, storage_path, kind
                )) {
                continue;
            }

            if (strcmp(c->scope->refspec_profiles.entries[i], profile) == 0 ||
                scope_accepts_path(c->scope, profile, filesystem_path, storage_path, kind)) {
                c->reached[entry] = true;
                c->remaining--;
            } else if (!c->hidden[entry]) {
                c->hidden[entry] = profile;
            }
        }
    }

    return c->remaining > 0;
}

scope_misses_t scope_coverage_misses(const scope_coverage_t *c) {
    CHECK_NULL(c);

    /* Each entry left unreached, with the profile kept for it, in the coverage's
     * order: the paths named on their own as typed, then each profile:path
     * profile's as its word typed it — its profile and its path, the commit being
     * the view's — the profile its word names beside it, so a screen tells the
     * profile its own word left out from one a filter did */
    scope_miss_t *misses = arena_calloc(c->arena, c->remaining, sizeof(*misses));
    size_t count = 0;
    size_t entry = 0;
    for (size_t i = 0; i < pathspec_count(c->scope->paths); i++, entry++) {
        if (c->reached[entry]) continue;
        misses[count++] = (scope_miss_t){
            .entry = pathspec_entry(c->scope->paths, i), .hidden = c->hidden[entry]
        };
    }

    for (size_t i = 0; i < c->scope->refspec_profiles.count; i++) {
        for (size_t j = 0; j < pathspec_count(c->scope->refspec_paths[i]); j++, entry++) {
            if (c->reached[entry]) continue;
            pathspec_entry_t typed = pathspec_entry(c->scope->refspec_paths[i], j);
            typed.text = arena_str_format(
                c->arena, "%s:%s", c->scope->refspec_profiles.entries[i], typed.text
            );
            misses[count++] = (scope_miss_t){
                .entry = typed,
                .profile = c->scope->refspec_profiles.entries[i],
                .hidden = c->hidden[entry],
            };
        }
    }

    return (scope_misses_t){ .entries = misses, .count = count };
}
