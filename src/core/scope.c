/**
 * scope.c - What a command works on: implementation
 */

#include "core/scope.h"

#include <string.h>

#include "base/arena.h"
#include "base/array.h"
#include "base/error.h"
#include "base/gitignore.h"
#include "base/path.h"
#include "core/ignore.h"
#include "core/manifest.h"
#include "core/profiles.h"
#include "core/state.h"
#include "infra/input.h"
#include "infra/label.h"
#include "infra/mount.h"
#include "infra/pathspec.h"
#include "sys/filesystem.h"
#include "sys/gitops.h"
#include "sys/revision.h"

/* The excludes are the -e layer (scope_resolve_excludes): the rules add's builder
 * takes as its top layer, asked alone here (scope_excludes) */
struct scope {
    const pathspec_t *filter;              /* What the line's words take of the enabled set */
    const gitignore_ruleset_t *excludes;   /* What -e withholds from that; NULL where the line gives none */
    string_array_t profiles;               /* scope_profiles' answer */
};

/* -------------------------------------------------------------------- */
/* Construction                                                         */
/* -------------------------------------------------------------------- */

/* The refusal a profile the line names earns where the set lacks it, or NULL
 * where the set holds it: a line that narrowed to nothing would touch nothing
 * and say nothing. A profile not enabled is told from a typo by asking the refusing
 * verb, one lookup paid only here: where it does not refuse, the branch is here
 * and the fact is that it is not enabled */
static error_t scope_require_profile(
    git_repository *repo, const string_array_t *enabled, const char *name
) {
    if (string_array_contains(enabled, name)) return NULL;

    error_t err = profile_require(repo, name);
    if (err) return err;
    return error_create(ERR_INVALID_ARG, "Profile '%s' is not enabled", name);
}

/* Does something stand at the path: a row of the view at it or beneath it, or
 * anything on this disk? What cannot be looked at is not known to be gone */
static bool scope_stands(const manifest_t *view, const char *filesystem_path) {
    return manifest_lookup(view, filesystem_path) ||
           manifest_active_beneath(view, filesystem_path) ||
           fs_lstat_occupant(filesystem_path, NULL) != FS_OCCUPANT_NONE;
}

/* The refusal a path the line leaves out earns where it stands nowhere, or NULL:
 * it was mistyped, and the run would do to the path meant what the line was typed
 * to spare it */
static error_t scope_require_path(const manifest_t *view, const char *filesystem_path) {
    if (scope_stands(view, filesystem_path)) return NULL;

    return error_create(
        ERR_NOT_FOUND, "Path not found: %s, which the line leaves out", filesystem_path
    );
}

/* The path, where something stands at it and a rule can name it, else NULL: no
 * rule reaches a root */
static const char *scope_place(
    const manifest_t *view, const string_array_t *roots, const char *path
) {
    return !string_array_contains(roots, path) && scope_stands(view, path) ? path : NULL;
}

/* The patterns one word of -e is, pushed: the word as typed, or for a path the
 * rule that names it beneath each root it lies under, any of which a profile
 * may hold it by. `targets` are those of the roots a profile is bound at */
static error_t scope_spell_exclude(
    const manifest_t *view, const string_array_t *roots, const string_array_t *targets,
    const char *word, string_array_t *patterns
) {
    arena_t *arena = patterns->arena;
    const char *bang = *word == '!' ? "!" : "";
    const char *body = word + strlen(bang);

    /* A name or a pattern; and an absolute word behind a '!', where no shell
     * makes one of `~/x` */
    if (!input_spells_path(body) || (*bang && *body == '/')) {
        string_array_push(patterns, word);
        return NULL;
    }

    const char *path = NULL;
    error_t err = input_filesystem_path(body, arena, &path);
    if (err) return err;

    /* What stands is the path meant: the one the word spells, else a target's
     * own of that spelling, an absolute word being read beneath one as well, as
     * add reads an argument (cmds/add.c add_spell). `/` alone spells no such
     * path */
    const char *place = scope_place(view, roots, path);
    for (size_t i = 0; !place && *body == '/' && path[1] && i < targets->count; i++) {
        place = scope_place(view, roots, path_join(arena, targets->entries[i], path));
    }
    if (place) path = place;

    /* What lies past the deepest root, "" where the path is one itself. '/' holds
     * every path, and of two tails the deeper root's starts further in (base/path.h
     * path_under) */
    const char *nearest = path;
    for (size_t i = 0; i < roots->count; i++) {
        const char *root = roots->entries[i];
        const char *tail = path_under(path, root, strlen(root));
        if (tail && tail > nearest) nearest = tail;
    }

    /* Where nothing stands and no root but '/' holds it, `/x` is the anchored
     * rule it spells: the two are one string, and nothing says a path was meant */
    if (!place && *body == '/' && nearest == path + 1) {
        string_array_push(patterns, word);
        return NULL;
    }
    if (!*nearest) {
        return error_create(
            ERR_INVALID_ARG, "'%s' is a root, and no pattern names one", path
        );
    }

    /* A wildcard in a path that stands is a byte of its name, and a pattern where
     * nothing does. Of the words that hold none, one that lets a path in is asked
     * nothing: a slip there leaves it closed */
    const char *pattern = place ? "" : input_pattern(body, path, arena);
    if (!place && !*pattern && !*bang) {
        err = scope_require_path(view, path);
        if (err) return err;
    }

    /* An exception is the nearest root's rule alone: one more leaves out more,
     * and behind a '!' lets in what the line did not name */
    for (size_t i = 0; i < roots->count; i++) {
        const char *root = roots->entries[i];
        const char *tail = path_beneath(path, root, strlen(root));
        if (!tail || (*bang && tail != nearest)) continue;

        /* A '/' at its end asks a pattern for directories alone, and a path for
         * nothing: a shell ends a link that leads to a directory with one, and
         * a profile holds the link as a file */
        const char *rule = gitignore_path_rule(
            arena, tail, pattern, *pattern && !*path_basename(body)
        );
        if (!rule) return error_create(ERR_INVALID_ARG, "No pattern names '%s'", path);
        string_array_pushf(patterns, "%s%s", bang, rule);
    }

    return NULL;
}

error_t scope_resolve_excludes(
    char *const *words, size_t count, const manifest_t *view, const char *target,
    arena_t *arena, const gitignore_ruleset_t **out
) {
    CHECK_NULL(view);
    CHECK_NULL(arena);
    CHECK_NULL(out);

    /* Where a rule is read from, whichever profile of the view's it is asked of
     * (core/ignore.h, "The subject"): '/', home, and each target */
    const mount_table_t *mounts = manifest_mounts(view);
    const string_array_t *profiles = manifest_profiles(view);
    string_array_t targets;
    string_array_init(&targets, arena, profiles->count + 1);
    for (size_t i = 0; i < profiles->count; i++) {
        const mount_root_t *bound = mount_root_of(mounts, profiles->entries[i], LABEL_CUSTOM);
        if (bound) string_array_push(&targets, bound->filesystem_path);
    }
    if (target && !string_array_contains(&targets, target)) {
        string_array_push(&targets, target);
    }

    string_array_t roots;
    string_array_clone(&targets, arena, &roots);
    string_array_push(&roots, mount_root_of(mounts, NULL, LABEL_HOME)->filesystem_path);
    string_array_push(&roots, mount_root_of(mounts, NULL, LABEL_ROOT)->filesystem_path);

    string_array_t patterns;
    string_array_init(&patterns, arena, count);
    for (size_t i = 0; i < count; i++) {
        error_t err = scope_spell_exclude(view, &roots, &targets, words[i], &patterns);
        if (err) return err;
    }

    return ignore_excludes_compile(patterns.entries, patterns.count, arena, out);
}

error_t scope_build(
    git_repository *repo, const manifest_t *view, const scope_inputs_t *in,
    arena_t *arena, scope_t **out
) {
    CHECK_NULL(repo);
    CHECK_NULL(view);
    CHECK_NULL(in);
    CHECK_NULL(arena);
    CHECK_NULL(out);

    /* 1. The enabled set, the view's own, so the scope and the view answer one
     *    instant's question with one list */
    const string_array_t *enabled = manifest_profiles(view);

    /* 2. The line's words: each profile and each path named on its own, as typed,
     *    and each profile:path read whole (infra/input.h input_refspec), its
     *    commit the view's (core/manifest.h manifest_build) and never read here */
    const size_t count = in->profile_count + in->path_count + in->refspec_count;
    input_refspec_t *words = arena_calloc(arena, count, sizeof(*words));
    size_t n = 0;
    for (size_t i = 0; i < in->profile_count; i++) {
        words[n++].profile = in->profiles[i];
    }
    for (size_t i = 0; i < in->path_count; i++) {
        words[n++].path = in->paths[i];
    }
    for (size_t i = 0; i < in->refspec_count; i++) {
        input_refspec_t *word = &words[n++];
        error_t err = input_refspec(in->refspecs[i], arena, word);
        if (err) return err;
        CHECK_ARG(word->profile != NULL, "a profile:path argument names its profile");
    }

    /* 3. Every profile a word names is in the set: the view read the branches
     *    on the way in, so a name in it is a branch */
    for (size_t i = 0; i < count; i++) {
        if (!words[i].profile) continue;

        error_t err = scope_require_profile(repo, enabled, words[i].profile);
        if (err) return err;
    }

    /* 4. What they take of the set, one filter. A path a '!' leaves out stands
     *    somewhere, as one behind -e does */
    pathspec_t *filter = NULL;
    error_t err = pathspec_create(words, count, arena, &filter);
    if (err) return err;

    const string_array_t *negated = pathspec_negated_paths(filter);
    for (size_t i = 0; i < negated->count; i++) {
        err = scope_require_path(view, negated->entries[i]);
        if (err) return err;
    }

    /* 5. What -e withholds from that */
    const gitignore_ruleset_t *excludes = NULL;
    err = scope_resolve_excludes(
        in->exclude_patterns, in->exclude_count, view, NULL, arena, &excludes
    );
    if (err) return err;

    /* 6. The profiles the filter may take a path of, in the set's order */
    string_array_t profiles;
    string_array_init(&profiles, arena, enabled->count);
    for (size_t i = 0; i < enabled->count; i++) {
        if (pathspec_matches_profile(filter, enabled->entries[i])) {
            string_array_push(&profiles, enabled->entries[i]);
        }
    }

    scope_t *s = arena_alloc(arena, sizeof(*s));
    *s = (scope_t){
        .filter = filter, .excludes = excludes, .profiles = profiles,
    };
    *out = s;
    return NULL;
}

/* -------------------------------------------------------------------- */
/* What it holds                                                        */
/* -------------------------------------------------------------------- */

const string_array_t *scope_profiles(const scope_t *s) {
    return &s->profiles;
}

const string_array_t *scope_paths(const scope_t *s) {
    return pathspec_paths(s->filter);
}

pathspec_coverage_t scope_coverage(const scope_t *s, arena_t *arena) {
    return pathspec_coverage(s->filter, arena);
}

const pathspec_t *scope_filter(const scope_t *s) {
    return s->filter;
}

/* -------------------------------------------------------------------- */
/* What it takes                                                        */
/* -------------------------------------------------------------------- */

bool scope_accepts_profile(const scope_t *s, const char *profile) {
    return pathspec_matches_profile(s->filter, profile);
}

bool scope_accepts_path(
    const scope_t *s, const char *profile, const char *filesystem_path,
    const char *storage_path
) {
    return pathspec_matches(s->filter, profile, filesystem_path, storage_path);
}

bool scope_accepts_beneath(
    const scope_t *s, const char *profile, const char *filesystem_path,
    const char *storage_path
) {
    return pathspec_matches_beneath(s->filter, profile, filesystem_path, storage_path);
}

bool scope_negates(
    const scope_t *s, const char *profile, const char *filesystem_path,
    const char *storage_path
) {
    return pathspec_negates(s->filter, profile, filesystem_path, storage_path);
}

bool scope_excludes(
    const scope_t *s, const char *storage_path, path_kind_t kind
) {
    return gitignore_is_ignored(
        s->excludes, label_tail(storage_path), kind == PATH_KIND_DIRECTORY
    );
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

    string_array_t profiles;
    string_array_init(&profiles, arena, count);
    for (size_t i = 0; i < count; i++) {
        if (string_array_contains(&profiles, names[i])) continue;

        error_t err = scope_require_profile(repo, enabled, names[i]);
        if (err) return err;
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
