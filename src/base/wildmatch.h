/*
 * Copyright (C) the libgit2 contributors. All rights reserved.
 *
 * This file is part of libgit2, distributed under the GNU GPL v2 with a Linking
 * Exception. For full terms see the included COPYING file.
 */

#ifndef DOTTA_WILDMATCH_H
#define DOTTA_WILDMATCH_H

#include <stdbool.h>
#include <stddef.h>

#define WM_CASEFOLD 1
#define WM_PATHNAME 2
#define WM_LEADING_DIR 4   /* The match may end at a '/': GNU fnmatch's FNM_LEADING_DIR */

#define WM_NOMATCH 1
#define WM_MATCH 0
#define WM_ABORT_ALL -1
#define WM_ABORT_TO_STARSTAR -2

int wildmatch(const char *pattern, const char *text, unsigned int flags);

/**
 * How many leading bytes of `pattern` this matcher reads as themselves.
 *
 * The offset of the first byte it reads as more than itself — `*`, `?`, `[` or
 * the `\` that escapes one. The alphabet is the matcher's own, which is why the
 * question is answered here and not restated by a caller: a caller holding its
 * own copy of it would keep answering after the matcher's changed.
 *
 * `wildmatch_literal_length(p) == strlen(p)` says the whole pattern is a literal,
 * and a caller may answer it with a length check and a memcmp instead of a match.
 * A shorter answer bounds the head that can be compared that way. git's
 * simple_length (lib/git/dir.c); `no_wildcard(p)` is `p[literal_length(p)] ==
 * '\0'`.
 *
 * Readers: base/gitignore.c parse_line (the literal head a compare answers) and
 * gitignore_literal (the bytes a literal escapes); infra/pathspec.c compile_rule
 * (where a filesystem rule's pattern starts); and infra/input.c
 * input_announces_path and input_announces_profile (a byte that announces a path)
 * — a second copy of the alphabet anywhere else is a bug. The filter's gate is
 * no copy of it: infra/input.c input_announces_rule asks for the wildcards alone,
 * a backslash making no rule there, since a name that holds one is its own.
 *
 * @param pattern NUL-terminated pattern (must not be NULL)
 * @return Byte count, 0 when the first byte can glob
 */
size_t wildmatch_literal_length(const char *pattern);

/**
 * Does `pattern` match by a wildcard, and so more than the one text its escapes
 * spell?
 *
 * Not where every wildcard in it is escaped: `a\[1]` matches "a[1]" alone. Nor
 * where its last `\` has nothing behind it: such a pattern matches no text,
 * whatever it holds, and a caller that lengthened it would hand that `\` a byte
 * to escape.
 *
 * @param pattern NUL-terminated pattern (must not be NULL)
 */
bool wildmatch_globs(const char *pattern);

#endif /* DOTTA_WILDMATCH_H */
