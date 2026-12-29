/*
 * gitignore.c - gitignore ruleset parsing and evaluation.
 *
 * Every rule here is git's. The parse is lib/git/dir.c's (trim_trailing_spaces,
 * parse_path_pattern), the walk over a path's ancestors is prep_exclude's, the
 * scan at one rung is last_matching_pattern_from_list's, and the matcher is
 * match_basename and match_pathname. tests/test-gitignore-parity.c is the
 * specification, not a regression net: it asks git(1) itself, and where the two
 * disagree the bug is here.
 *
 * libgit2 is not asked, since its answers part from git's: it re-includes a file
 * beneath an excluded directory (libgit2#7339, open upstream), drops a negation
 * no earlier pattern looks able to match, trims a trailing tab as it does a space,
 * drops a dangling `\`, and reads a byte-order mark as the first rule's. The C
 * began as libgit2's, and trailing_space_length still reads as it wrote it:
 *   src/libgit2/attr_file.c  (git_attr_fnmatch__parse,
 *                             git_attr_fnmatch__match, trailing_space_length,
 *                             parse_optimized_patterns)
 *   src/libgit2/ignore.c     (ignore_lookup_in_rules)
 * Copyright (C) the libgit2 contributors. GPLv2 with Linking Exception.
 *
 * What git has and this file must not take, for want of a subject: per-pattern
 * base/baselen (a set's rules have one root, and its caller hands it the rungs
 * of that root: sys/source reads a .gitignore per directory so), the
 * exclude_list_group / exclude_stack / untracked cache, resolve_dtype (the caller
 * says which kind a path is), and the cone-mode hashmaps.
 */

#include "base/gitignore.h"

#include <stdlib.h>
#include <string.h>

#include "base/arena.h"
#include "base/error.h"
#include "base/heap.h"
#include "base/wildmatch.h"

/* A directory's text on the stack, for a glob (match_glob); a longer one goes
 * to the heap */
#define PATH_STACK_BUFFER 4096

/* What the parse says of a rule */
#define GITIGNORE_FLAG_NEGATIVE  (1U << 0)
#define GITIGNORE_FLAG_DIRECTORY (1U << 1)
#define GITIGNORE_FLAG_FULLPATH  (1U << 2)
#define GITIGNORE_FLAG_ENDSWITH  (1U << 3)

/* One rule. A set that takes one copies the record and not its two strings, which
 * stay in the arena the parse put them in. */
struct gitignore_rule {
    const char *body;                 /* what the matcher reads: the head and the marker off */
    size_t len;                       /* strlen(body) */
    size_t prefix;                    /* its literal head (git's nowildcardlen);
                                       * == len when nothing in it can glob */
    unsigned int flags;               /* GITIGNORE_FLAG_* bitmask */
    gitignore_origin_t origin;        /* the holding ruleset's tag */
    const char *pattern;              /* the rule as written, its line's span */
    size_t line;                      /* its line in the file it was read from; 0: none */
};

struct gitignore_ruleset {
    arena_t *arena;                   /* borrowed */
    gitignore_case_t casing;          /* how every rule it holds compares letters */
    gitignore_rule_t *rules;          /* arena-allocated; grown by arena_grow */
    size_t count;
    size_t capacity;
};

/* --- Trailing-space counting ---------------------------------------- */

/* Spaces alone, as git's trim_trailing_spaces: a trailing tab is pattern content.
 * Counted backwards over a slice the caller owns, where git walks forward over
 * a buffer it may cut. */
static size_t trailing_space_length(const char *p, size_t len) {
    size_t n, i;
    for (n = len; n; n--) {
        if (p[n - 1] != ' ') break;

        /* Odd escape count before the space keeps it escaped; even count means
         * the backslash is escaped and the space is free to trim. */
        i = n;
        while (i > 1 && p[i - 2] == '\\') i--;
        if ((n - i) % 2) break;
    }

    return len - n;
}

/* --- Rule storage ---------------------------------------------------- */

/* The one way a rule enters a set. It comes by value, a copy taken before any
 * growth runs: the array it was read from, this set's own when a set appends
 * itself, need not outlive the push. */
static void push_rule(
    gitignore_ruleset_t *set, gitignore_rule_t rule, gitignore_origin_t origin
) {
    set->rules = arena_grow(
        set->arena, set->rules, &set->capacity, set->count + 1, sizeof(*set->rules)
    );

    rule.origin = origin;
    set->rules[set->count++] = rule;
}

/* --- The rule as written --------------------------------------------- */

/* How much of one line is the rule it makes (gitignore_rule_span), and the parse's
 * own first question, so the grammar's ends are described once. The `\r` goes
 * ahead of the spaces: in `foo\r  ` it is inside the rule. */
static size_t rule_span(const char *line, size_t len) {
    /* `#` at column 0 alone: leading whitespace is pattern content, so `  #x` is
     * a rule. */
    if (len == 0 || *line == '#') return 0;

    size_t head = (*line == '!') ? 1 : 0;
    if (head < len && line[head] == '/') head++; /* the anchor slash */

    size_t body = len - head;
    if (body > 0 && line[len - 1] == '\r') body--;
    if (body == 0) return 0;

    body -= trailing_space_length(line + head, body);

    /* A directory marker with nothing to mark, `//` or `!//`, the head having
     * taken the anchor. git reads such a line as a rule that matches nothing;
     * answering none changes no answer, and makes 0 mean "no rule" to every
     * reader. */
    if (body == 1 && line[head] == '/') return 0;

    return body == 0 ? 0 : head + body;
}

/* --- Per-line parse ------------------------------------------------- */

/* The rule one line makes; one with no pattern where it makes none (rule_span).
 * The origin and the line are not the parse's: the set tags the rule, and the
 * file's reading numbers it. */
static gitignore_rule_t parse_line(arena_t *arena, const char *line, size_t line_len) {
    size_t span = rule_span(line, line_len);

    if (span == 0) return (gitignore_rule_t){ 0 };

    unsigned int flags = 0;
    const char *body = line;
    size_t length = span;

    if (*body == '!') {
        flags |= GITIGNORE_FLAG_NEGATIVE;
        body++;
        length--;
    }

    /* Every `/` over the rule, an escaped one included: git reads the separators
     * without reading escapes at all (parse_path_pattern). */
    int slash_count = 0;
    const char *end = body + length;

    for (const char *scan = body; scan < end; scan++) {
        if (*scan != '/') continue;

        flags |= GITIGNORE_FLAG_FULLPATH;
        slash_count++;
        if (slash_count == 1 && body == scan) body++;  /* consume leading anchor slash */
    }

    length = (size_t) (end - body);

    if (body[length - 1] == '/') {
        length--;
        flags |= GITIGNORE_FLAG_DIRECTORY;
        if (--slash_count <= 0) flags &= ~GITIGNORE_FLAG_FULLPATH;
    }

    /* What the matcher answers without asking wildmatch: a literal head, and a
     * `*` with a literal behind it — git's parse_path_pattern, whose no_wildcard
     * is the second test spelled out. */
    body = arena_strndup(arena, body, length);
    if (body[0] == '*' && body[1 + wildmatch_literal_length(body + 1)] == '\0')
        flags |= GITIGNORE_FLAG_ENDSWITH;

    /* The rule as written — the `!` and the anchor slash included, what the span
     * left off the back excluded — is kept beside it, for the verdict's report. */
    return (gitignore_rule_t){
        .body = body,
        .len = length,
        .prefix = wildmatch_literal_length(body),
        .flags = flags,
        .pattern = arena_strndup(arena, line, span),
    };
}

/* --- The match at one rung ------------------------------------------ */

/* A literal compare under wildmatch's own flags: byte for byte, or with ASCII's
 * letters alone folded, as wildmatch folds them (git's fspathncmp). Nearly every
 * rule is refused here, and most by one byte: the last is asked ahead of the
 * call, since names part there sooner than at their first (`.git` and `.svn`,
 * `.log` and `.lua`). */
static bool literal_equal(const char *a, const char *b, size_t n, unsigned int wm) {
    if (!(wm & WM_CASEFOLD))
        return n == 0 || (a[n - 1] == b[n - 1] && memcmp(a, b, n) == 0);

    for (size_t i = 0; i < n; i++) {
        unsigned char x = (unsigned char) a[i];
        unsigned char y = (unsigned char) b[i];
        if (x >= 'A' && x <= 'Z') x += 'a' - 'A';
        if (y >= 'A' && y <= 'Z') y += 'a' - 'A';
        if (x != y)
            return false;
    }

    return true;
}

/* wildmatch over a text that ends at its length — git's fnmatch_icase_mem. The
 * matcher reads to a NUL, and a directory above the path ends where the path
 * goes on: its text is copied, where one that ends with its string is read in
 * place. */
static bool match_glob(const char *pattern, const char *text, size_t len, unsigned int wm) {
    if (text[len] == '\0')
        return wildmatch(pattern, text, wm) == WM_MATCH;

    char stack[PATH_STACK_BUFFER];
    char *copy = len < sizeof(stack) ? stack : heap_alloc(len + 1);
    memcpy(copy, text, len);
    copy[len] = '\0';
    bool matched = wildmatch(pattern, copy, wm) == WM_MATCH;
    if (copy != stack) free(copy);

    return matched;
}

/* A bare rule against one basename — git's match_basename. Only what a literal
 * compare cannot answer reaches wildmatch, and only once the rule's literal head
 * stands. */
static bool match_basename(
    const gitignore_rule_t *r, const char *basename, size_t basename_len, unsigned int wm
) {
    if (r->prefix == r->len)
        return basename_len == r->len
               && literal_equal(r->body, basename, basename_len, wm);

    if (r->flags & GITIGNORE_FLAG_ENDSWITH) {
        size_t tail = r->len - 1;      /* the literal behind the leading `*` */
        return tail <= basename_len
               && literal_equal(r->body + 1, basename + basename_len - tail, tail, wm);
    }

    return r->prefix <= basename_len
           && literal_equal(r->body, basename, r->prefix, wm)
           && match_glob(r->body, basename, basename_len, wm);
}

/* An anchored rule against a whole rung — git's match_pathname, with one root
 * for every rule. What the literal head does not refuse goes to wildmatch one
 * byte short of that head, the byte git retains so a `**` standing at the cut
 * can still see the separator in front of it. Dropping it changes answers: a
 * rule whose head runs into a doublestar would read that doublestar as standing
 * at the start of the pattern, and start spanning separators it must not. */
static bool match_fullpath(
    const gitignore_rule_t *r, const char *rung, size_t rung_len, unsigned int wm
) {
    wm |= WM_PATHNAME;

    if (r->prefix == 0) return match_glob(r->body, rung, rung_len, wm);

    if (r->prefix > rung_len || !literal_equal(r->body, rung, r->prefix, wm))
        return false;
    if (r->prefix == r->len)           /* nothing behind the head to match */
        return rung_len == r->len;

    size_t keep = r->prefix - 1;

    return match_glob(r->body + keep, rung + keep, rung_len - keep, wm);
}

/* The rule that decides at one rung, the last to match, or NULL — git's
 * last_matching_pattern_from_list. The rung is the path's first `end` bytes,
 * and its basename the ones from `base` on. */
static const gitignore_rule_t *match_rung(
    const gitignore_ruleset_t *set, const char *path, size_t base, size_t end, bool is_dir
) {
    unsigned int wm = set->casing == GITIGNORE_CASE_INSENSITIVE ? WM_CASEFOLD : 0;

    for (size_t i = set->count; i > 0; --i) {
        const gitignore_rule_t *r = &set->rules[i - 1];
        if ((r->flags & GITIGNORE_FLAG_DIRECTORY) && !is_dir)
            continue;

        if (r->flags & GITIGNORE_FLAG_FULLPATH) {
            if (match_fullpath(r, path, end, wm))
                return r;
        } else if (match_basename(r, path + base, end - base, wm)) {
            return r;
        }
    }

    return NULL;
}

/* --- The subject ----------------------------------------------------- */

/* A whole path as a subject, the one a walk reads and the one a literal names:
 * its leading slashes dropped, and a trailing one read as the directory hint it
 * is, which sets `*is_dir` and never clears it. Answers the subject's length,
 * from where `*path` now points; 0 for one with nothing left in it, which no
 * rule reaches. */
static size_t path_subject(const char **path, bool *is_dir) {
    while (**path == '/')
        (*path)++;

    size_t len = strlen(*path);
    while (len > 0 && (*path)[len - 1] == '/') {
        len--;
        *is_dir = true;
    }

    return len;
}

/* Where the component of the subject that begins at `base` ends: at the next
 * separator, or with the subject. At `base` itself for an empty one, which is
 * no rung. */
static size_t component_end(const char *path, size_t len, size_t base) {
    const char *slash = memchr(path + base, '/', len - base);

    return slash ? (size_t) (slash - path) : len;
}

/* How far above the path a rung stands that ends at `end`: the components left
 * behind it, an empty one none. */
static size_t rungs_beneath(const char *end) {
    size_t rungs = 0;
    for (const char *c = end; *c; c++)
        rungs += *c != '/' && c[-1] == '/';

    return rungs;
}

/* --- Public API ------------------------------------------------------ */

gitignore_ruleset_t *gitignore_ruleset_create(arena_t *arena, gitignore_case_t casing) {
    CHECK_NULL(arena);

    gitignore_ruleset_t *set = arena_alloc(arena, sizeof(*set));
    *set = (gitignore_ruleset_t){ .arena = arena, .casing = casing };

    return set;
}

void gitignore_ruleset_append_file(
    gitignore_ruleset_t *set, const char *content, gitignore_origin_t origin
) {
    CHECK_NULL(set);
    CHECK_NULL(content);

    const char *line = gitignore_file_lines(content);

    /* Numbered as git numbers them, from 1 and every one, a comment and a blank
     * line among them. */
    for (size_t number = 1; *line; number++) {
        size_t len = strcspn(line, "\n");

        gitignore_rule_t rule = parse_line(set->arena, line, len);
        if (rule.pattern) {
            rule.line = number;
            push_rule(set, rule, origin);
        }

        line += len + (line[len] == '\n');
    }
}

const char *gitignore_file_lines(const char *content) {
    /* A byte-order mark belongs to the file, not to the rule its bytes sit in
     * front of — an editor that writes one would otherwise cost the file its
     * first rule, silently. One at the head is shed and any other is content,
     * which is git's own rule (add_patterns_from_buffer, calling skip_utf8_bom
     * once over the whole buffer). strncmp, not memcmp: a content shorter than
     * the mark is a content that does not carry one. */
    return strncmp(content, "\xEF\xBB\xBF", 3) == 0 ? content + 3 : content;
}

error_t gitignore_ruleset_append_pattern(
    gitignore_ruleset_t *set, const char *pattern, gitignore_origin_t origin
) {
    CHECK_NULL(set);
    CHECK_NULL(pattern);

    error_t err = gitignore_validate_pattern(pattern);
    if (err) return err;
    push_rule(set, parse_line(set->arena, pattern, strlen(pattern)), origin);

    return NULL;
}

void gitignore_ruleset_append_rules(
    gitignore_ruleset_t *set, const gitignore_ruleset_t *from,
    gitignore_origin_t origin
) {
    CHECK_NULL(set);

    /* The count is read once: `from` may be `set` itself, and the pushes move
     * its count. Each rule reaches push_rule as a copy, so a growth that retires
     * the block it was read from cannot reach it. */
    size_t count = from ? from->count : 0;
    for (size_t i = 0; i < count; i++)
        push_rule(set, from->rules[i], origin);
}

gitignore_ruleset_t *gitignore_ruleset_clone(arena_t *arena, const gitignore_ruleset_t *from) {
    CHECK_NULL(arena);
    CHECK_NULL(from);

    /* Each record through the one way a rule enters a set, under the tag it
     * carries, into a set that compares letters as `from` does: every rule reads
     * as it read there. */
    gitignore_ruleset_t *set = gitignore_ruleset_create(arena, from->casing);
    for (size_t i = 0; i < from->count; i++)
        push_rule(set, from->rules[i], from->rules[i].origin);

    return set;
}

gitignore_match_t gitignore_eval(
    const gitignore_ruleset_t *set, const char *path, bool is_dir
) {
    if (!set || !path) return (gitignore_match_t){ 0 };

    /* git's own order (prep_exclude, then last_matching_pattern). An excluded
     * directory is final, so the first rung a rule excludes is the answer; one
     * a rule *un*-excludes settles nothing about what lies beneath it. */
    size_t len = path_subject(&path, &is_dir);
    for (size_t base = 0, end; base < len; base = end + 1) {
        end = component_end(path, len, base);
        if (end == base) continue;

        const gitignore_rule_t *rule = match_rung(set, path, base, end, end < len || is_dir);
        if (rule && !(rule->flags & GITIGNORE_FLAG_NEGATIVE))
            return (gitignore_match_t){ rule, rungs_beneath(path + end) };
    }

    return (gitignore_match_t){ 0 };
}

bool gitignore_is_ignored(
    const gitignore_ruleset_t *set, const char *path, bool is_dir
) {
    return gitignore_eval(set, path, is_dir).rule != NULL;
}

bool gitignore_is_selected(const gitignore_ruleset_t *set, const char *path, bool is_dir) {
    if (!set || !path)
        return false;

    /* gitignore_eval's walk, and no rung final. Of the rules that decide a rung
     * the latest in the list is kept, the set's records being one array: the
     * last rule to reach the path. */
    const gitignore_rule_t *match = NULL;
    size_t len = path_subject(&path, &is_dir);
    for (size_t base = 0, end; base < len; base = end + 1) {
        end = component_end(path, len, base);
        if (end == base) continue;

        const gitignore_rule_t *rule = match_rung(set, path, base, end, end < len || is_dir);
        if (rule && (!match || rule > match)) match = rule;
    }

    return match && !(match->flags & GITIGNORE_FLAG_NEGATIVE);
}

size_t gitignore_ruleset_size(const gitignore_ruleset_t *set) {
    return set ? set->count : 0;
}

const gitignore_rule_t *gitignore_ruleset_find(
    const gitignore_ruleset_t *set, const char *rung, bool is_dir
) {
    /* An empty rung is the rules' own directory: no rule reaches it, where a
     * `*` would match it. */
    if (!set || !rung || !*rung) return NULL;

    const char *slash = strrchr(rung, '/');
    size_t base = slash ? (size_t) (slash - rung) + 1 : 0;

    return match_rung(set, rung, base, strlen(rung), is_dir);
}

const gitignore_rule_t *gitignore_ruleset_rule(
    const gitignore_ruleset_t *set, size_t index
) {
    CHECK_NULL(set);
    CHECK_ARG(index < set->count, "index is past the ruleset's rules");

    return &set->rules[index];
}

/* --- The rule -------------------------------------------------------- */

error_t gitignore_validate_pattern(const char *pattern) {
    CHECK_NULL(pattern);

    if (strchr(pattern, '\n'))
        return error_create(ERR_VALIDATION, "A pattern is one line");

    /* `#` is asked beside rule_span's own test of it: one module, one definition
     * of a comment. */
    if (rule_span(pattern, strlen(pattern)) == 0) {
        if (*pattern == '#')
            return error_create(
                ERR_VALIDATION, "'%s' is a comment, not a pattern; '\\%s' matches it",
                pattern, pattern
            );
        return error_create(ERR_VALIDATION, "'%s' names no pattern", pattern);
    }

    /* A rule spelled from home, past any `!`. `~/` alone is offered no anchor,
     * `/` being no pattern, and a lone `~` is a name like any other. */
    int bang = *pattern == '!';
    if (pattern[bang] != '~' || pattern[bang + 1] != '/')
        return NULL;

    if (pattern[bang + 2] == '\0')
        return error_create(
            ERR_VALIDATION, "'%s' names a directory called '~', not home; '%.*s\\%s' "
            "matches that directory", pattern, bang, pattern, pattern + bang
        );
    return error_create(
        ERR_VALIDATION, "'%s' names a directory called '~', not home; '%.*s%s' anchors "
        "it at the top, and '%.*s\\%s' matches that directory",
        pattern, bang, pattern, pattern + bang + 1, bang, pattern, pattern + bang
    );
}

bool gitignore_rule_negated(const gitignore_rule_t *rule) {
    return rule && (rule->flags & GITIGNORE_FLAG_NEGATIVE);
}

const char *gitignore_rule_pattern(const gitignore_rule_t *rule) {
    return rule ? rule->pattern : NULL;
}

size_t gitignore_rule_line(const gitignore_rule_t *rule) {
    return rule ? rule->line : 0;
}

gitignore_origin_t gitignore_rule_origin(const gitignore_rule_t *rule) {
    return rule ? rule->origin : 0;
}

size_t gitignore_rule_span(const char *line, size_t len) {
    return line ? rule_span(line, len) : 0;
}

/* --- The rule that names one path ------------------------------------ */

const char *gitignore_literal(arena_t *arena, const char *path, bool is_dir) {
    return gitignore_path_rule(arena, path, "", is_dir);
}

const char *gitignore_path_rule(
    arena_t *arena, const char *path, const char *pattern, bool is_dir
) {
    CHECK_NULL(arena);
    CHECK_NULL(path);
    CHECK_NULL(pattern);

    size_t len = path_subject(&path, &is_dir);

    /* What no line of the grammar holds: nothing, which no rule reaches; a newline,
     * since a rule is one line; a file's final carriage return, which a line's
     * terminator takes (rule_span) — a directory's marker stands behind one and
     * keeps it. */
    if (len == 0 || memchr(path, '\n', len) || (!is_dir && path[len - 1] == '\r'))
        return NULL;

    /* Sized for the worst, as a quote is (base/string.c str_shell_quote): the
     * anchor, two bytes a byte, the marker and the NUL. A count no memory could
     * hold is exhaustion. */
    if (len > (SIZE_MAX - 3) / 2) heap_die(SIZE_MAX);
    char *rule = arena_alloc(arena, 2 * len + 3);
    char *at = rule;
    *at++ = '/';

    /* Up to the pattern, each byte the matcher reads as more than itself behind
     * a `\`, the runs between as they stand: the alphabet is asked of the matcher,
     * never restated. A run may go on past the subject, into a hint's slashes. */
    const size_t pattern_len = strlen(pattern);
    const char *end = path + (pattern_len < len ? len - pattern_len : 0);
    for (const char *p = path; p < end;) {
        size_t run = wildmatch_literal_length(p);
        if (run > (size_t) (end - p))
            run = (size_t) (end - p);
        memcpy(at, p, run);
        at += run;
        p += run;
        if (p < end) {
            *at++ = '\\';
            *at++ = *p++;
        }
    }

    /* The pattern as it stands */
    const size_t rest = (size_t) (path + len - end);
    memcpy(at, end, rest);
    at += rest;

    /* A final space the grammar trims (rule_span) is kept by its escape, where
     * it is the path's own: the matcher reads no space as more than itself. */
    if (rest == 0 && at[-1] == ' ') {
        at[-1] = '\\';
        *at++ = ' ';
    }
    if (is_dir)
        *at++ = '/';
    *at = '\0';

    return rule;
}
