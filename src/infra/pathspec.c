/**
 * pathspec.c - The filter a line makes
 *
 * git's item and git's set (lib/git/pathspec.c init_pathspec_item, lib/git/dir.c
 * match_pathspec_item, match_pathspec_with_flags), and of its magic the '!' alone:
 * on this line a ':' sets a profile apart (infra/input.h input_announces_profile).
 */

#include "infra/pathspec.h"

#include <string.h>

#include "base/arena.h"
#include "base/array.h"
#include "base/error.h"
#include "base/path.h"
#include "base/wildmatch.h"

/* A word that names a path or leaves one out, read: a set of paths, in a set of
 * profiles. One with no path takes its profiles whole, and none of the fields a
 * path is read into is asked */
typedef struct pathspec_input {
    string_array_t profiles;   /* Whose paths it takes; none: every profile's */
    const char *profile;       /* The one a profile:path names, its miss's to say; NULL: a word on its own */
    input_key_t key;           /* Which of a path's two names it reads */
    const char *path;          /* The path it spells, a wildcard in it a byte like any other; NULL: every path */
    size_t len;                /* strlen(path) */
    size_t literal_len;        /* How much of it stands before the pattern, compared as it is */
    const char *pattern;       /* What a path matches past that much; "": the word is no pattern */
} pathspec_input_t;

typedef struct {
    pathspec_input_t *entries;
    size_t count;
} pathspec_inputs_t;

struct pathspec {
    pathspec_inputs_t named;      /* What names a path: the words that do, then what the line takes whole */
    pathspec_inputs_t negated;    /* What leaves one out */
    string_array_t paths;         /* The words that name a path, as typed: paths.entries[i] was read into named.entries[i] */
    string_array_t negated_paths; /* What a '!' leaves out that is written out as on disk, as read */
};

/* --- Compile ---------------------------------------------------------- */

/* A word as typed but for its commit: its path, behind its profile and the ':'
 * where it names one */
static const char *pathspec_text(arena_t *arena, const input_refspec_t *word) {
    return word->profile
        ? arena_str_format(arena, "%s:%s", word->profile, word->path) : word->path;
}

/* One word that names a path or leaves one out, read: which paths, and whose.
 * `profiles` are the ones named on their own beside it */
static error_t pathspec_compile(
    const input_refspec_t *word, const string_array_t *profiles, arena_t *arena,
    pathspec_input_t *out
) {
    /* The path, past its '!'. A run of them is one, as git reads it
     * (lib/git/pathspec.c parse_short_magic): the second taken for a name's own
     * first byte would leave out a file nobody has */
    const char *typed = word->path + strspn(word->path, "!");
    const bool negated = typed != word->path;

    /* Three shapes name no path: `:x`, git's magic; `p:~/.x`, by one ':' or a
     * run of them, where the caller reads a path alone or the '!' stands ahead
     * of the profile; and `!work`, which may have meant a profile. Each would
     * be read as a file nobody has, and the run go on without what it was typed
     * for. An empty path is the resolver's to refuse */
    const char *colon = input_announces_profile(typed) ? strchr(typed, ':') : NULL;
    if (colon == typed || (colon && input_announces_path(colon + strspn(colon, ":"))) ||
        (negated && *typed && !input_announces_path(typed))) {
        return error_create(
            ERR_INVALID_ARG, "'%s' %s no path; a path opens with '/', '~/' or './'",
            pathspec_text(arena, word), negated ? "leaves out" : "names"
        );
    }

    input_path_t arg;
    error_t err = input_resolve(typed, arena, &arg);
    if (err) return err;

    const char *path = arg.key == INPUT_KEY_FILESYSTEM ? arg.filesystem_path
                                                       : arg.storage_path;
    const char *pattern = input_pattern(typed, path, arena);
    const size_t literal_len = (size_t) (pattern - path);

    /* A '/', a `.` or a `..` at its end spells a directory. With a wildcard in
     * it, the word takes what each directory it matches holds; without, that
     * end is shed, as every reading of a path sheds it */
    const char *last = path_basename(typed);
    if (wildmatch_globs(pattern) &&
        (*last == '\0' || strcmp(last, ".") == 0 || strcmp(last, "..") == 0)) {
        pattern = arena_str_format(arena, "%s/*", pattern);
    }

    *out = (pathspec_input_t){
        .key = arg.key,
        .path = path,
        .len = strlen(path),
        .literal_len = literal_len,
        .pattern = pattern,
    };

    /* Whose: the profile a profile:path names; on its own, a path is named in
     * the profiles beside it, and left out whoever holds it */
    if (word->profile) {
        string_array_init(&out->profiles, arena, 1);
        string_array_push(&out->profiles, word->profile);
        out->profile = out->profiles.entries[0];
    } else if (!negated) {
        out->profiles = *profiles;
    }

    return NULL;
}

error_t pathspec_create(
    const input_refspec_t *words, size_t count, arena_t *arena, pathspec_t **out
) {
    CHECK_NULL(arena);
    CHECK_NULL(out);

    /* The profiles named on their own, ahead of the paths read beside them */
    string_array_t profiles;
    string_array_init(&profiles, arena, count);
    for (size_t i = 0; i < count; i++) {
        if (!words[i].path) string_array_push(&profiles, words[i].profile);
    }

    /* The words that name a path, and the ones that leave one out. Room among
     * the named for one more, what the line takes whole */
    pathspec_inputs_t named = {
        .entries = arena_calloc(arena, count + 1, sizeof(*named.entries))
    };
    pathspec_inputs_t negated = {
        .entries = arena_calloc(arena, count, sizeof(*negated.entries))
    };
    string_array_t paths;
    string_array_t negated_paths;
    string_array_t apart;    /* The profiles a `p:!x` speaks of */
    string_array_init(&paths, arena, count);
    string_array_init(&negated_paths, arena, count);
    string_array_init(&apart, arena, count);
    size_t narrowing = 0;    /* The paths named on their own, each in `profiles` alone */

    for (size_t i = 0; i < count; i++) {
        const input_refspec_t *word = &words[i];
        if (!word->path) continue;

        pathspec_input_t input;
        error_t err = pathspec_compile(word, &profiles, arena, &input);
        if (err) return err;

        if (word->path[0] == '!') {
            negated.entries[negated.count++] = input;
            if (word->profile) string_array_push(&apart, word->profile);
            if (input.key == INPUT_KEY_FILESYSTEM && !*input.pattern) {
                string_array_push(&negated_paths, input.path);
            }
        } else {
            named.entries[named.count++] = input;
            string_array_push(&paths, pathspec_text(arena, word));
            if (!word->profile) narrowing++;
        }
    }

    /* What the line takes whole: the profiles on their own, where no path on
     * its own narrows them; else, where it names nothing, the ones its negations
     * speak of, or every one (lib/git/pathspec.c parse_pathspec, a line of
     * negations alone) */
    if (profiles.count > 0 && narrowing == 0) {
        named.entries[named.count++] = (pathspec_input_t){ .profiles = profiles };
    } else if (named.count == 0) {
        named.entries[named.count++] = (pathspec_input_t){ .profiles = apart };
    }

    pathspec_t *spec = arena_alloc(arena, sizeof(*spec));
    *spec = (pathspec_t){
        .named = named, .negated = negated, .paths = paths, .negated_paths = negated_paths,
    };
    *out = spec;
    return NULL;
}

/* --- Match ------------------------------------------------------------ */

/* The one of a path's names an input reads, or NULL where the path has none of
 * that key */
static const char *pathspec_subject(
    const pathspec_input_t *input, const char *filesystem_path, const char *storage_path
) {
    return input->key == INPUT_KEY_FILESYSTEM ? filesystem_path : storage_path;
}

/* Does the input take paths of the profile's? */
static bool pathspec_input_matches_profile(const pathspec_input_t *input, const char *profile) {
    return input->profiles.count == 0 || string_array_contains(&input->profiles, profile);
}

/* Does the input take the path, whoever holds it: the one it spells, one its
 * pattern matches, or one beneath either? */
static bool pathspec_input_matches_path(
    const pathspec_input_t *input, const char *filesystem_path, const char *storage_path
) {
    if (!input->path) return true;

    const char *subject = pathspec_subject(input, filesystem_path, storage_path);
    if (!subject) return false;

    return path_under(subject, input->path, input->len) ||
           (*input->pattern && strncmp(subject, input->path, input->literal_len) == 0 &&
           wildmatch(input->pattern, subject + input->literal_len, WM_LEADING_DIR) == WM_MATCH);
}

/* May the input take a path at or beneath the place, whoever holds it: it takes
 * the place, the path it spells lies beneath it, or its pattern opens as the
 * place does? */
static bool pathspec_input_matches_beneath(
    const pathspec_input_t *input, const char *filesystem_path, const char *storage_path
) {
    if (pathspec_input_matches_path(input, filesystem_path, storage_path)) {
        return true;
    }

    const char *subject = pathspec_subject(input, filesystem_path, storage_path);
    if (!subject) return false;

    return path_beneath(input->path, subject, strlen(subject)) ||
           (*input->pattern && strncmp(subject, input->path, input->literal_len) == 0);
}

/* Does some input of the list take the profile's path? */
static bool pathspec_inputs_match(
    const pathspec_inputs_t *inputs, const char *profile, const char *filesystem_path,
    const char *storage_path
) {
    for (size_t i = 0; i < inputs->count; i++) {
        const pathspec_input_t *input = &inputs->entries[i];
        if (pathspec_input_matches_profile(input, profile) &&
            pathspec_input_matches_path(input, filesystem_path, storage_path)) {
            return true;
        }
    }

    return false;
}

bool pathspec_matches(
    const pathspec_t *spec, const char *profile, const char *filesystem_path,
    const char *storage_path
) {
    return pathspec_inputs_match(&spec->named, profile, filesystem_path, storage_path) &&
           !pathspec_negates(spec, profile, filesystem_path, storage_path);
}

bool pathspec_negates(
    const pathspec_t *spec, const char *profile, const char *filesystem_path,
    const char *storage_path
) {
    return pathspec_inputs_match(&spec->negated, profile, filesystem_path, storage_path);
}

bool pathspec_matches_beneath(
    const pathspec_t *spec, const char *profile, const char *filesystem_path,
    const char *storage_path
) {
    /* A '!' over the place leaves out all beneath it, whatever a word may name
     * there */
    if (pathspec_negates(spec, profile, filesystem_path, storage_path)) return false;

    for (size_t i = 0; i < spec->named.count; i++) {
        const pathspec_input_t *input = &spec->named.entries[i];
        if (pathspec_input_matches_profile(input, profile) &&
            pathspec_input_matches_beneath(input, filesystem_path, storage_path)) {
            return true;
        }
    }

    return false;
}

bool pathspec_matches_profile(const pathspec_t *spec, const char *profile) {
    for (size_t i = 0; i < spec->named.count; i++) {
        if (pathspec_input_matches_profile(&spec->named.entries[i], profile)) {
            return true;
        }
    }

    return false;
}

/* --- The words -------------------------------------------------------- */

const string_array_t *pathspec_paths(const pathspec_t *spec) {
    return &spec->paths;
}

const string_array_t *pathspec_negated_paths(const pathspec_t *spec) {
    return &spec->negated_paths;
}

pathspec_coverage_t pathspec_coverage(const pathspec_t *spec, arena_t *arena) {
    CHECK_NULL(spec);
    CHECK_NULL(arena);

    pathspec_miss_t *misses = arena_calloc(arena, spec->paths.count, sizeof(*misses));
    for (size_t i = 0; i < spec->paths.count; i++) {
        misses[i] = (pathspec_miss_t){
            .text = spec->paths.entries[i],
            .profile = spec->named.entries[i].profile,
            .input = &spec->named.entries[i],
        };
    }

    return (pathspec_coverage_t){ .spec = spec, .misses = misses, .miss_count = spec->paths.count };
}

void pathspec_coverage_add(
    pathspec_coverage_t *coverage, const char *profile, const char *filesystem_path,
    const char *storage_path
) {
    /* Named by some word, the path answers every word that would take it; by
     * none, its profile is the holder a miss names, the first. The misses left
     * close up over the ones answered */
    size_t left = 0;
    for (size_t i = 0; i < coverage->miss_count; i++) {
        pathspec_miss_t miss = coverage->misses[i];

        if (pathspec_input_matches_path(miss.input, filesystem_path, storage_path)) {
            if (pathspec_inputs_match(
                &coverage->spec->named, profile, filesystem_path, storage_path
                )) {
                continue;
            }
            if (!miss.holder) miss.holder = profile;
        }
        coverage->misses[left++] = miss;
    }
    coverage->miss_count = left;
}
