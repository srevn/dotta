/**
 * pathspec.h - The filter a line makes
 *
 * git's pathspec, over the paths profiles hold. A line is a list of words, each
 * a profile (`p`), a path (`~/.x`) or a profile's path (`p:~/.x`), and a path
 * behind a '!', or a run of them, is left out: `!~/.x`, or a profile's, `p:!~/.x`.
 * The filter takes a profile's path where some word names it and no '!' leaves
 * it out, and the order says nothing (lib/git/dir.c match_pathspec_with_flags).
 *
 * Whose. A profile:path is its profile's alone. Profiles and paths on their own
 * narrow each other: a path is named in the profiles beside it, or in every one
 * where there is none, and a profile is named whole where no path narrows it. A
 * '!' on its own leaves its path out whoever holds it. No '!' names anything,
 * so beside a word that does, a `p:!x` brings in nothing of p; but a line that
 * names nothing takes everything, of the profiles its `p:!x` speak of, or of
 * every one (lib/git/pathspec.c parse_pathspec).
 *
 * Which. A word reads one of a path's two names, by its shape (infra/input.h
 * input_resolve). It takes the path it spells and what lies beneath it, each
 * byte itself, so a path handed back as it was printed names itself. Where it
 * holds a wildcard or an escape it is a pattern too, and takes every path the
 * pattern matches whole, `*` and `?` matching a '/' as any byte (lib/git/dir.c
 * match_pathspec_item). What home or the working directory puts before the word
 * is no pattern.
 *
 * It parts from git over directories, each a path of its own here and none to
 * git's pathspec. A pattern that matches one takes what lies beneath it too.
 * One spelled as a directory, by a '/', a `.` or a `..` at its end, takes what
 * the directories it matches hold, and neither a directory itself nor a file
 * beside it, since the filter is told no path's kind. What its own bytes spell
 * it takes whole all the same: `x[1]/`, a directory called x[1]. A path written
 * out sheds that end, and so does one written out in escapes (`a\[1]/`).
 */

#ifndef DOTTA_PATHSPEC_H
#define DOTTA_PATHSPEC_H

#include <stdbool.h>
#include <stddef.h>
#include <types.h>

#include "infra/input.h"

typedef struct pathspec pathspec_t;

/**
 * Compile a line's words into its filter
 *
 * Refused, beside a word no path is read from (input_resolve's own words):
 *   - `:!x`, `!:x`: a ':' opens it, git's own magic;
 *   - `!p:~/.x`, and `p:~/.x` where only a path is read: the ':', or a run of
 *     them, sets a profile apart from what announces a path (infra/input.h
 *     input_announces_profile, input_announces_path), where `Mail/a:b` and
 *     `File::Spec` are paths;
 *   - `!work`, `!a/b`: behind the '!' nothing announces a path, though `a/b`
 *     alone is read as one.
 *
 * @param words The line's words: a profile on its own has no path, and a path
 *              on its own no profile, which of the two a bare word is being the
 *              caller's to decide. A commit is not read (may be NULL where count
 *              is 0)
 * @param count How many
 * @param arena Arena the filter lives in, and everything it holds (must not be
 *              NULL)
 * @param out   The filter (must not be NULL; left as it was on a refusal)
 * @return Error or NULL on success
 */
error_t pathspec_create(
    const input_refspec_t *words,
    size_t count,
    arena_t *arena,
    pathspec_t **out
);

/**
 * Does the filter take the profile's path?
 *
 * A name the path lacks is NULL, and no word that reads it answers. So a claim
 * this machine places nowhere is reached by its name alone; and a profile's
 * internal file, which stands nowhere and whose name is under no label, by no
 * word: it is taken where its profile is taken whole.
 *
 * @param spec            The filter (must not be NULL)
 * @param profile         The path's profile (must not be NULL)
 * @param filesystem_path Where the path stands, or NULL
 * @param storage_path    The profile's name for it, or NULL
 */
bool pathspec_matches(
    const pathspec_t *spec,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path
);

/**
 * May the filter take a path at or beneath a place nobody looked into?
 *
 * A '!' that takes the place leaves out all beneath it, and a word that takes
 * it takes all beneath it. Else a word may name a path there: the one it spells
 * lies beneath the place, or its pattern opens as the place does, up to its first
 * wildcard or escape, and may match nothing there (lib/git/dir.c
 * match_pathspec_item, the leading match).
 */
bool pathspec_matches_beneath(
    const pathspec_t *spec,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path
);

/**
 * May the filter take a path of the profile's: does a word name one in it, or
 * the line take it whole?
 */
bool pathspec_matches_profile(const pathspec_t *spec, const char *profile);

/**
 * Does a '!' leave the profile's path out?
 */
bool pathspec_negates(
    const pathspec_t *spec,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path
);

/**
 * The paths the line names, in the order handed in, each as it was typed but
 * for a commit, a profile:path's with its profile
 *
 * None on a line of profiles, or of '!' alone, which takes everything it does
 * not leave out: what a run does because a path was named, such a line never
 * asked for.
 */
const string_array_t *pathspec_paths(const pathspec_t *spec);

/**
 * The filesystem paths a '!' leaves out, each as it was read, where pathspec_paths
 * lends its words as typed
 *
 * Those written out alone: a pattern may find nothing, and a word under a label
 * is a profile's name for a path. The filter cannot say whether one stands; a
 * reader with the view and the disk in hand can (core/scope.c scope_build).
 */
const string_array_t *pathspec_negated_paths(const pathspec_t *spec);

/**
 * A word that names a path, and that none of the paths handed in has answered
 *
 * With a holder, the path is there and the line asks other profiles for it: a
 * profile:path the one it names, and a path on its own the ones beside it.
 */
typedef struct {
    const char *text;                     /* The word, as pathspec_paths lends it */
    const char *profile;                  /* The profile it names, a profile:path's; NULL: a word on its own */
    const char *holder;                   /* The first profile that holds a path it would take, where no word names that path; NULL: none */
    const struct pathspec_input *input;   /* What it was read into: pathspec_coverage_add's to ask */
} pathspec_miss_t;

/**
 * The coverage of a line: which of its words reach a path a verb hands in
 *
 * A path some word names answers every word that would take it, whoever holds
 * it: on `q p:x`, q's x answers `p:x`, since the line does reach an x. A '!'
 * takes no answer back, and is never a miss itself, since it asks for nothing
 * (lib/git/dir.c do_match_pathspec).
 */
typedef struct pathspec_coverage {
    const pathspec_t *spec;
    pathspec_miss_t *misses;   /* The words no path has answered yet, in pathspec_paths' order */
    size_t miss_count;
} pathspec_coverage_t;

/**
 * A coverage of the filter's words, none answered yet
 *
 * @param spec  The filter (must not be NULL; borrowed for the coverage's life)
 * @param arena Arena the misses live in (must not be NULL)
 */
pathspec_coverage_t pathspec_coverage(const pathspec_t *spec, arena_t *arena);

/**
 * Hand the coverage a profile's path, by its names as pathspec_matches reads
 * them: a word it answers is a miss no longer
 *
 * @param profile The path's profile (borrowed: a miss lends it on)
 */
void pathspec_coverage_add(
    pathspec_coverage_t *coverage,
    const char *profile,
    const char *filesystem_path,
    const char *storage_path
);

#endif /* DOTTA_PATHSPEC_H */
