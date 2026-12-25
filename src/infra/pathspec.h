/**
 * pathspec.h - The filter a line's paths make
 *
 * Every input compiled into one matcher over the two keys a managed path has
 * (infra/input.h) — its filesystem path and its storage path — each entry read
 * against the subject of its own vocabulary. The vocabulary is the input's shape,
 * never an asker's: a filesystem shape is a filesystem path, a storage shape or
 * a bare pattern is a name. An exact entry selects the path it names and everything
 * beneath it. A rule — an input holding a wildcard or opening with '!', in
 * gitignore's grammar — is one line of one ordered program: at each rung of the
 * subject, deepest first, the rules in reverse, each against its own vocabulary's
 * subject, and the first to match decides, a negation deciding "not in scope".
 * A rule matches its own spelling as well as its pattern, a negation's too, as
 * git's pathspec reads an item: `a[1].conf` selects itself and `a1.conf`, and a
 * backslash makes a byte itself, so `a\[1\].conf` is the one path. An exact hit
 * selects whatever any rule says. Every rule stands as typed: the pathspec selects
 * rows and walks nothing, so gitignore's "a parent directory cannot be re-included"
 * — a rule about a traversal git prunes, and the ruleset's own walk where it
 * has a subject — has none here, and each rule is parsed and asked on its own
 * (base/gitignore.h, the rule alone). A filesystem-shaped rule is an anchor and
 * a tail: the components before the first that holds a wildcard or an escape
 * are a directory spelling, normalized and compared literally, as the pattern
 * would read them; the rest is the pattern, rooted there as a `.gitignore` is
 * rooted in its directory. So an escape reads alike in either vocabulary, in a
 * directory as in a name. The rungs are the matcher's own walk.
 *
 * NULL semantics: a NULL pathspec matches all paths (no filtering). A side's
 * paths in a merge filter nothing — they name the conflicts the side settles —
 * so there a NULL one names none, its reader asking the pointer before the match
 * (core/profiles.h profile_sides_t).
 *
 * The pathspec is opaque. The compiled entries are read in insertion order, each
 * asked alone whether it matches a subject (pathspec_entry_matches), by the scope's
 * coverage (core/scope.h scope_coverage_t) and by sync, for the paths that name
 * no conflict (cmds/sync.c sync_print_misses).
 */

#ifndef DOTTA_PATHSPEC_H
#define DOTTA_PATHSPEC_H

#include <stdbool.h>
#include <stddef.h>
#include <types.h>

typedef struct pathspec pathspec_t;

/**
 * One compiled input, as a miss says it: the input as typed, and whether it is
 * a rule. The input is the one honest echo — a filesystem rule is an anchor and
 * a tail and has no one compiled string — and it is what the user wrote. Borrowed;
 * lives with the pathspec.
 */
typedef struct {
    const char *text;
    bool rule;
} pathspec_entry_t;

/**
 * Compile a pathspec from a list of user-provided inputs.
 *
 * An input that announces a rule (infra/input.h input_announces_rule) — a wildcard
 * ('*', '?', '[') anywhere, or a leading '!' — is one, and a negation is one
 * whatever it holds: `!~/.config/secret` leaves out that path. Any other is an
 * exact entry in the key it names (input_resolve: a filesystem shape normalized,
 * a storage path validated and kept as typed). A label selects everything of
 * its kind — `custom/` is the namespace's own directory and every custom/ claim
 * beneath it, including those of a profile bound nowhere here, which no filesystem
 * path can reach — and is matched in the storage vocabulary like any name, which
 * after the shed it is. Two inputs naming one key — two spellings of one path,
 * one storage path typed twice — are one exact entry; a name beside a path is
 * two, since they are two keys. Rules are never collapsed: their order is their
 * meaning.
 *
 * Rules:
 *   - Basename-only rules ("*.vim", "!.a") match at any depth
 *   - Patterns containing '/' must use storage format (home/, root/, custom/),
 *     start with doublestar (recursive) or single star, or be a filesystem shape
 *     (absolute, tilde, relative dot): the components before the first that holds
 *     a wildcard or an escape are a directory, normalized and compared literally,
 *     and the rest is the pattern rooted there — `~/<star>.conf` is the conf
 *     files directly under HOME, `~/.config/<star><star>/<star>.lua` every lua
 *     beneath `.config`, `~/myd<star>/` the directories directly under HOME whose
 *     name says so (the trailing '/' is gitignore's directory marker, and the
 *     tail is never normalized), and `~/my\ dir/<star>.conf` the conf files in
 *     `my dir`, as `home/my\ dir/<star>.conf` names them. What HOME or the working
 *     directory inserts is never pattern syntax; what the user typed is, every
 *     byte of it. A wildcard or an escape in the first component is rooted where
 *     the first byte says: `/<star>/etc` at the root, `.<star>/x` at the working
 *     directory (a leading dot is relative, as the resolver reads it); `~<star>/x`
 *     is no tilde path and is refused.
 *   - The shape is read past a leading '!', so a negation is a rule in either
 *     vocabulary; one holding nothing the matcher reads as more than itself is
 *     rooted at its last component, a path's negation, and the root's is refused
 *   - A rule the grammar refuses — a comment (a leading '#'), two lines — is
 *     refused in the grammar's words rather than compiled to nothing
 *   - A rule holding a '.' or '..' component is refused as well, since no path
 *     it reads has one: `!./` is spelled as the directory it means
 *
 * NULL / empty inputs short-circuit: `*out` is NULL (matches all). A NULL pathspec
 * passed to pathspec_matches matches all paths.
 *
 * The pathspec and everything in it are the arena's; nothing is freed.
 *
 * @param inputs User-provided strings, each NUL-terminated (may be NULL when
 *               count is 0)
 * @param count  Number of inputs
 * @param arena  Arena backing the pathspec (must not be NULL, must outlive it)
 * @param out    Pathspec or NULL when inputs were empty (must not be NULL)
 * @return Error or NULL on success
 */
error_t pathspec_create(
    char *const *inputs, size_t count, arena_t *arena, pathspec_t **out
);

/**
 * Return true when the subject is in the matcher's scope.
 *
 * Every site has both names (a row, an item); a subject the caller has no name
 * for is NULL and is read by no entry of that vocabulary — a delta that stands
 * nowhere here (an unbound custom/ claim) is selected by a storage-shaped entry
 * alone.
 *
 * The exact entries first: the filesystem path against a filesystem entry, itself
 * or beneath it (every absolute path lies beneath an entry of "/"); the storage
 * path against a storage entry likewise, down to its label. An exact hit selects
 * whatever any rule says: two tiers, one policy. Then the rules, one program
 * over both subjects, read rung by rung from the leaf (`kind` says whether the
 * leaf is a directory; every rung above it is): the rules in reverse insertion
 * order, each read at the rung of its own vocabulary — a storage rule the storage
 * rung, a filesystem rule the filesystem rung past its anchor and nothing at or
 * above it — and the first to match, by its pattern or its own spelling, decides.
 * In one sentence, the nearest rung at which any rule matches decides, and at
 * that rung the later input wins, a negation deciding "not in scope". The rungs
 * of the two subjects are counted from the leaf — the tail is one tail under
 * two roots — and the storage subject runs out at its label while the filesystem
 * subject climbs to the root, so `~/etc/<star>.conf` followed by `!<star>.conf`
 * excludes what the first selected whichever vocabulary each is written in, which
 * two rulesets OR'd would have broken. The last storage rung is the label, as
 * gitignore's walk stops at the last component: `*.conf` reaches a conf at any
 * depth, `cache/` a file beneath any cache directory, and a bare rule meets the
 * label itself at the last rung.
 *
 * `kind` is the manifest's kind of the path (a tracked directory squatted by a
 * file is still a directory): gitignore's directory-only rules (`dir/`) match a
 * directory itself only when the caller says it is one; files beneath it match
 * at the rung above regardless. Never fails.
 *
 * @param spec         Pathspec (NULL = match all)
 * @param filesystem_path Where the path stands (NULL: no filesystem entry reads it)
 * @param storage_path The path's storage path (NULL: no storage entry reads it)
 * @param kind         What the path refers to in the manifest
 * @return true when matches
 */
bool pathspec_matches(
    const pathspec_t *spec,
    const char *filesystem_path,
    const char *storage_path,
    path_kind_t kind
);

/**
 * Return true when the matcher may select a path at or beneath a directory.
 *
 * The question a place no look reached asks: a directory the scan could not list
 * answers for every path beneath it, so it is in scope wherever a path there
 * could be. Read entry by entry, each against the directory's name in its own
 * vocabulary:
 *   - an exact entry, where it and the directory lie on one line, either at or
 *     beneath the other: it selects the path it names and everything beneath;
 *   - a filesystem rule likewise by its anchor, beneath which alone it reads,
 *     so a directory off the anchor's line holds nothing it selects;
 *   - a storage rule always: its pattern may match at any depth, and no head of
 *     it is kept to rule a directory out (stated: conservative);
 *   - a negation never, since it selects nothing alone — wholesale, so one that
 *     excludes the directory itself leaves the entries that select around it to
 *     answer, and the answer may be true where every path there is excluded
 *     (stated: "may" allows it).
 * A subject the caller has no name for is read by no entry of that vocabulary.
 * Never fails.
 *
 * Reader: core/scope.c scope_accepts_beneath, asked of a place the scan could
 * not look (cmds/update.c update_partition). A reader not on this list is a bug.
 *
 * @param spec            Pathspec (NULL selects everything: true)
 * @param filesystem_path Where the directory stands (NULL: no filesystem entry
 *                        reads it)
 * @param storage_path    The directory's storage path (NULL: no storage entry
 *                        reads it)
 * @return true when a path at or beneath the directory may be selected
 */
bool pathspec_matches_beneath(
    const pathspec_t *spec,
    const char *filesystem_path,
    const char *storage_path
);

/**
 * Total number of compiled entries (exact paths + rules).
 *
 * NULL-safe (returns 0 for a NULL pathspec, matching the "no filter" semantics
 * of pathspec_matches).
 */
size_t pathspec_count(const pathspec_t *spec);

/**
 * The entry at index `i`, in insertion order — the i-th input that made an entry,
 * exact duplicates collapsed into the first. `i` MUST be < pathspec_count(spec);
 * an `i` out of bounds is a caller's bug, and the run dies of it (CHECK_ARG).
 */
pathspec_entry_t pathspec_entry(const pathspec_t *spec, size_t i);

/**
 * The entry alone, for the coverage (core/scope.h scope_coverage_add) and for a
 * sync's conflicts (cmds/sync.c sync_names_conflict): an exact entry by equality
 * or ancestry in its vocabulary; a rule by whether it matches the subject of
 * its vocabulary at any rung, by its pattern or its own spelling — either polarity,
 * so a negation that excluded something is not reported as matching nothing.
 * `kind` as for pathspec_matches; a subject the caller has no name for is NULL,
 * and an entry of that vocabulary answers false.
 *
 * Returns false for a NULL pathspec. `i` MUST be < pathspec_count(spec); an `i`
 * out of bounds is a caller's bug, and the run dies of it (CHECK_ARG).
 */
bool pathspec_entry_matches(
    const pathspec_t *spec,
    size_t i,
    const char *filesystem_path,
    const char *storage_path,
    path_kind_t kind
);

#endif /* DOTTA_PATHSPEC_H */
