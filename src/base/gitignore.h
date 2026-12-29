/**
 * gitignore.h - gitignore ruleset parsing and evaluation
 *
 * git's `.gitignore` grammar, parsed and evaluated in process; its globs are
 * base/wildmatch's. A ruleset is a *program over the rungs of a path* — each
 * directory above it, then the path itself — and there are two of them here:
 *
 *   Exclusion (gitignore_eval, gitignore_is_ignored) is git's. A rule that matches
 *   a directory excludes everything beneath it, and no rule beneath it re-includes
 *   anything: the first rung from the top that a rule excludes is the verdict.
 *   `.dottaignore`'s layers and `--exclude` read this.
 *
 *   Selection (gitignore_is_selected) is not. A rule that matches a directory
 *   *reaches* everything beneath it, and nothing is final: the last rule in the
 *   list to reach the path decides. git's barrier stands because git does not
 *   list an excluded directory, and a list that picks files prunes no traversal.
 *   The config's `auto_encrypt` reads this.
 *
 * With no negation in it a ruleset answers alike under both: a `!` beneath a
 * rule that matched an ancestor is the whole of what separates them.
 *
 * Two kinds of input reach the grammar. A *file* is its lines
 * (gitignore_ruleset_append_file). A *pattern* is one line meant as one rule
 * (gitignore_ruleset_append_pattern): it is read as the line it would be in a
 * file, and refused where that line makes none. git reads a command-line entry
 * unread (`ls-files -x '#foo'` matches a file named `#foo`); a pattern here cannot
 * be, because `ignore --add` writes it into a file as a line and `--exclude` is
 * promised the file's meaning. A list of patterns is its caller's to walk, each
 * entry one of them. Neither a line nor a set has a limit here, as in git: what
 * bounds one is the medium it came in.
 *
 * Lifetime: a ruleset is its arena's, with its rules, and nothing frees it alone;
 * one composed from another borrows from it (gitignore_ruleset_append_rules).
 *
 * Thread safety: concurrent readers of a ruleset are safe once every append to
 * it has returned. Concurrent appends are not safe.
 */

#ifndef DOTTA_GITIGNORE_H
#define DOTTA_GITIGNORE_H

#include <types.h>

/*
 * A tag of the caller's own, given with the rules it appends, that says which
 * of its inputs a rule came from (core/ignore's ignore_origin_t)
 */
typedef uint8_t gitignore_origin_t;

typedef struct gitignore_ruleset gitignore_ruleset_t;

/*
 * How a set compares its rules' letters with a subject's: git's core.ignoreCase,
 * held per set where git holds it per run. A storage path is a key in a tree
 * that travels between machines, and is compared byte for byte; a name on a
 * filesystem that folds case is not.
 */
typedef enum {
    GITIGNORE_CASE_SENSITIVE,      /* Byte for byte */
    GITIGNORE_CASE_INSENSITIVE     /* ASCII's letters folded, in literals and globs alike */
} gitignore_case_t;

/*
 * One line of the grammar, parsed: what a set holds and answers with. A rule
 * lent is the set's own record, valid until the next append to the set, which
 * may move every record (base/arena.h arena_grow).
 */
typedef struct gitignore_rule gitignore_rule_t;

/*
 * What excludes a path, as git's check-ignore reports it. Never a negation: a
 * rung one re-includes settles nothing beneath it, and a path no rule excludes
 * has no rule to name.
 */
typedef struct {
    const gitignore_rule_t *rule;  /* The rule that excludes the path; NULL: none does */
    size_t rung;                   /* How far above the path it excluded: 0 the path itself */
} gitignore_match_t;

/**
 * An empty ruleset. Every rule it comes to hold compares letters as `casing`
 * says, whichever set the rule was parsed into.
 *
 * @param arena Arena providing storage (borrowed; must outlive the ruleset)
 * @return The ruleset, the arena's; never NULL
 */
gitignore_ruleset_t *gitignore_ruleset_create(
    arena_t *arena,
    gitignore_case_t casing
);

/**
 * Append the rules of a gitignore file, each tagged with `origin` and keeping
 * its line (gitignore_rule_line).
 *
 * A comment or a blank line makes no rule, a `\r` that ends a line is its
 * terminator, the last line needs none, and a byte-order mark at the head is
 * the file's (gitignore_file_lines). Never fails: every line is a rule or none.
 *
 * @param ruleset Ruleset to append into (must not be NULL)
 * @param content A gitignore file's text (must not be NULL; may be empty)
 * @param origin  Caller-chosen origin tag
 */
void gitignore_ruleset_append_file(
    gitignore_ruleset_t *ruleset,
    const char *content,
    gitignore_origin_t origin
);

/**
 * Where a gitignore file's lines begin: past a UTF-8 byte-order mark at its head,
 * which is the file's and not its first rule's, as in git; at `content` otherwise.
 * A mark anywhere else is pattern content.
 *
 * Whoever reads a file's lines starts here, the parse and an editor alike, so
 * no two disagree about which rule the first line names. An editor that rewrites
 * the file keeps the bytes before the answer.
 *
 * @param content A gitignore file's text (must not be NULL)
 */
const char *gitignore_file_lines(const char *content);

/**
 * Append one pattern as one rule, tagged with `origin`: refused where it is not
 * one (gitignore_validate_pattern), and nothing stored. No byte-order mark is
 * shed from it and no newline splits it.
 *
 * @param ruleset Ruleset to append into (must not be NULL)
 * @param pattern One pattern (must not be NULL)
 * @param origin  Caller-chosen origin tag
 * @return Error or NULL on success
 */
error_t gitignore_ruleset_append_pattern(
    gitignore_ruleset_t *ruleset,
    const char *pattern,
    gitignore_origin_t origin
);

/**
 * Append another ruleset's rules, copied in order and re-tagged with `origin`:
 * a layer is compiled once and composed into as many rulesets as need it.
 *
 * Their strings are borrowed: every arena `from` borrows from, its own among
 * them, must outlive `ruleset`. A rule appended to `from` later never reaches
 * `ruleset`.
 *
 * @param ruleset Ruleset to append into (must not be NULL)
 * @param from The ruleset to copy from; it may be `ruleset` itself, and NULL is
 *             an absent layer, which appends nothing
 * @param origin Caller-chosen origin tag applied to every copy
 */
void gitignore_ruleset_append_rules(
    gitignore_ruleset_t *ruleset,
    const gitignore_ruleset_t *from,
    gitignore_origin_t origin
);

/**
 * A copy of `from`, each rule under the tag it has and its strings borrowed
 * (gitignore_ruleset_append_rules), to append to without reaching `from`.
 *
 * @param arena Arena the copy lives in (must not be NULL)
 * @param from  Ruleset to copy (must not be NULL)
 * @return The copy, the arena's; never NULL
 */
gitignore_ruleset_t *gitignore_ruleset_clone(
    arena_t *arena, const gitignore_ruleset_t *from
);

/**
 * What excludes `path`, or nothing: exclusion, over each of its rungs from the top.
 *
 * `path` is relative to the ruleset's root, the directory the rules were written
 * for. Every ancestor takes part, so an absolute path would bring in the whole
 * filesystem's. A slash at its head is shed, and one at its end says a directory
 * as `is_dir` does.
 *
 * @param ruleset Ruleset (can be NULL: no rule)
 * @param path    Relative path (can be NULL: no rule)
 * @param is_dir  True if path refers to a directory
 */
gitignore_match_t gitignore_eval(
    const gitignore_ruleset_t *ruleset,
    const char *path,
    bool is_dir
);

/**
 * Does a rule exclude `path` — gitignore_eval's answer, for a caller that needs
 * no more than whether?
 *
 * A negation is never the answer: when the last rule to match is `!pattern`,
 * and no ancestor was excluded, the path is not. When no rule matches, it is not.
 *
 * Safe on NULL ruleset or NULL path (returns false). Never fails.
 *
 * @param ruleset Ruleset (can be NULL)
 * @param path    Relative path (can be NULL)
 * @param is_dir  True if path refers to a directory
 * @return true iff a rule excludes the path
 */
bool gitignore_is_ignored(
    const gitignore_ruleset_t *ruleset,
    const char *path,
    bool is_dir
);

/**
 * Does the ruleset select `path`? The last rule to reach it says, so `.ssh/`
 * selects everything under `~/.ssh` and a later `!.ssh/id_*.pub` un-selects the
 * public keys, whichever of the two names the deeper rung.
 *
 * @param ruleset Ruleset (can be NULL)
 * @param path    Relative path (can be NULL)
 * @param is_dir  True if path refers to a directory
 * @return true iff the ruleset's verdict is "selected"
 */
bool gitignore_is_selected(
    const gitignore_ruleset_t *ruleset,
    const char *path,
    bool is_dir
);

/**
 * The rule that decides one rung, or NULL where the set says nothing of it.
 *
 * git's last_matching_pattern_from_list: the last rule to match, a negation as
 * readily as any, for the caller to read (gitignore_rule_negated). An anchored
 * rule matches the whole rung, a bare one its last component, and a directory-only
 * one only where `is_dir`. No ancestor is asked: the climb over a path's rungs
 * is the caller's, for a program that is more than one ruleset. gitignore_eval
 * is this asked of every rung of one path, an excluded ancestor final.
 *
 * `rung` holds a slash at neither end, as git's pathname holds none. gitignore_eval
 * sheds them from a path; here one is read, and a rule that matches the path
 * may miss.
 *
 * @param ruleset Ruleset (can be NULL: NULL)
 * @param rung    One rung, relative to the ruleset's root (can be NULL or empty: NULL)
 * @param is_dir  True if the rung refers to a directory
 */
const gitignore_rule_t *gitignore_ruleset_find(
    const gitignore_ruleset_t *ruleset,
    const char *rung,
    bool is_dir
);

/**
 * Number of rules in the set (diagnostic).
 *
 * @param ruleset Ruleset (can be NULL)
 * @return Rule count, or 0 if ruleset is NULL
 */
size_t gitignore_ruleset_size(const gitignore_ruleset_t *ruleset);

/**
 * The index-th rule, in the order appended — for a listing of the rules a set
 * holds (`dotta key status -v`, each as written: gitignore_rule_pattern).
 *
 * @param ruleset Ruleset (must not be NULL)
 * @param index   Below gitignore_ruleset_size(ruleset)
 * @return The rule (never NULL)
 */
const gitignore_rule_t *gitignore_ruleset_rule(
    const gitignore_ruleset_t *ruleset,
    size_t index
);

/* -------------------------------------------------------------------- */
/* The rule                                                             */
/* -------------------------------------------------------------------- */

/**
 * Refuse a pattern that is not one rule, for a caller that writes the pattern
 * itself and keeps no rule.
 *
 * Refused in this order: a newline, since a pattern is one line; a line that
 * makes no rule, a comment told the escape that makes it a pattern (`\#foo`);
 * and a `~/` opening the pattern, past any `!`. A shell reads that as home and
 * the grammar as a directory named `~`, so it matches nothing its writer named,
 * quoted to keep a glob from the shell or written in a file no shell reads: the
 * refusal offers both readings, `/x`, anchored at the top of the rules' directory,
 * and `\~/x`. Every refusal but a newline's quotes the pattern, one line by then,
 * and the caller says around it where the pattern came from.
 *
 * @param pattern One pattern (must not be NULL)
 * @return Error (ERR_VALIDATION), or NULL when the pattern is one rule
 */
error_t gitignore_validate_pattern(const char *pattern);

/**
 * Is the rule a negation? The parser's word, not the first byte's: `\!x` is a
 * literal. False for NULL.
 *
 * @param rule The rule (can be NULL: false)
 * @return true iff the rule negates
 */
bool gitignore_rule_negated(const gitignore_rule_t *rule);

/**
 * The rule as written, its `!` and its anchor slash with it: the span of its
 * line (gitignore_rule_span). It lives as long as the arena the rule was parsed
 * into, whichever set holds the record now.
 *
 * @param rule The rule (can be NULL: NULL)
 * @return The pattern; NULL for no rule
 */
const char *gitignore_rule_pattern(const gitignore_rule_t *rule);

/**
 * The line the rule was read from in its own file, whatever set holds it now:
 * from 1, comments and blanks counted, as git counts them. 0 for a pattern, or
 * no rule.
 *
 * @param rule The rule (can be NULL: 0)
 * @return The line, or 0
 */
size_t gitignore_rule_line(const gitignore_rule_t *rule);

/**
 * The origin the set holding the rule tagged it with — the last set it was appended
 * to, since a copy is re-tagged (gitignore_ruleset_append_rules).
 *
 * @param rule The rule (can be NULL: 0)
 * @return The origin tag
 */
gitignore_origin_t gitignore_rule_origin(const gitignore_rule_t *rule);

/**
 * How many leading bytes of `line` are the rule it makes, as written; 0 where
 * it makes none.
 *
 * Nothing is taken off the front: leading whitespace is pattern content. Off
 * the back goes a `\r` that is the line's last byte, a CRLF terminator, and then
 * the trailing spaces, but not an escaped one (`foo\ `), nor a tab. A `\r` with
 * spaces behind it is inside the rule, as it is to git.
 *
 * The span is a rule's identity for whoever edits its file: two lines name one
 * rule where their spans are equal, byte for byte, and 0 equals nothing. It is
 * not a line. The span of `foo<CR><SP>` is `foo<CR>`, which read back alone is
 * the rule `foo`: an editor compares by span, and writes the line it was given.
 *
 * A newline in `line` is content here. Whoever holds a file splits it first,
 * and whoever holds one string meant as a rule asks gitignore_validate_pattern.
 *
 * @param line One line, not necessarily NUL-terminated (can be NULL: 0)
 * @param len  Bytes of `line` to read
 */
size_t gitignore_rule_span(const char *line, size_t len);

/**
 * The rule that names `path` and no other: `foo[1].md` is `/foo\[1].md`, and
 * the directory `.config` is `/.config/`. It leaves exactly that path out as it
 * stands, and re-opens exactly that rung behind a `!`.
 *
 * `path` is read as gitignore_eval reads one. A leading `#` or `!` needs no escape,
 * the anchor standing before it.
 *
 * NULL where no line of the grammar holds such a rule: for the rules' own
 * directory, which no rule reaches; for a path with a newline in it; and for a
 * file that ends in a `\r`, which the line's terminator would take.
 *
 * @param arena  Arena the rule lives in (must not be NULL)
 * @param path   The path (must not be NULL)
 * @param is_dir True if the path names a directory
 */
const char *gitignore_literal(arena_t *arena, const char *path, bool is_dir);

/**
 * The rule that names `path` where its last bytes are a pattern: every byte ahead
 * of it the path's own, as in gitignore_literal, which is this with no pattern.
 *
 * A pattern as long as the path is all of it, and so is a longer one, which opened
 * in what the path was cut from.
 *
 * @param pattern The pattern the path ends in; "" where it holds none (must not
 *                be NULL)
 * @param is_dir  True if the rule names a directory alone
 * @return The rule, the arena's; NULL where no line of the grammar holds it
 */
const char *gitignore_path_rule(
    arena_t *arena,
    const char *path,
    const char *pattern,
    bool is_dir
);

#endif /* DOTTA_GITIGNORE_H */
