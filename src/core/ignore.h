/**
 * ignore.h - Layered `.dottaignore` ruleset builder and persistence.
 *
 * Dotta composes four user-authored layers into a single gitignore ruleset per
 * operation:
 *
 *   1. Baseline `.dottaignore` at `refs/dotta/baseline` (this machine's; seeded
 *      by `dotta init` / `dotta clone`, editable via `dotta ignore`). Falls back
 *      to compiled defaults when absent.
 *   2. Profile `.dottaignore` on the profile branch.
 *   3. Config ignore patterns (user-level rules from config.toml).
 *   4. CLI `--exclude` flags (per-operation, highest priority).
 *
 * Rules from later layers override earlier ones via last-match-wins semantics,
 * so cross-layer negation works: a profile can un-ignore a baseline pattern,
 * CLI can un-ignore anything below, etc. What a later layer can un-ignore is a
 * *pattern*, not a directory an earlier layer excluded: the layers compile into
 * one ruleset and the ruleset is read as git reads one — the ancestors first,
 * and an excluded directory final (base/gitignore.h). A baseline `.cache/` is
 * not re-opened by a profile's `!.cache/keep`; `!.cache/` re-opens it, and then
 * the rules beneath have their say.
 *
 * The source tree's own rules — what git excludes where a path physically stands,
 * when the user runs `dotta add` against files that live inside a git repository
 * — are the fifth layer and the lowest (sys/source.h): the source layer, and on
 * every screen Git's ignore rules, which is what it reads. The builder opens it
 * where the configuration respects it (ignore_source), and the ladder's one
 * question asks it where the four exclude nothing (ignore_verdict): a directory
 * it excludes is final like any other, and a `!` in any of the four re-opens
 * the rung it names against the source's rules too — that rung and not what lies
 * beneath it, where the source's finer rules still speak.
 *
 * What the rules reach
 * --------------------
 * The layers decide discovery — what add's walk may pick up and what the untracked
 * scan may offer — and the subject of discovery is a path its asker does not
 * claim: the profile being added to, for add; any enabled profile, for the scan.
 * A claim is no discovery, and only the operation's own -e reaches it: the filter
 * apply and update ask of what they hold (core/scope.h scope_is_excluded), and
 * add of what its profile holds (cmds/add.c add_verdict). A directory a profile
 * only passes through claims nothing, so naming one is a discovery; it holds
 * claims all the same, so a walk that finds it excluded enters it where the -e
 * layer admits it, and lists it nowhere. Readers of the rule: cmds/add.c cmd_add
 * and add_collect, which look up the profile's claim before any rule is asked;
 * core/workspace.c workspace_scan, which asks the view before any rule.
 *
 * Runtime shape
 * -------------
 * A consumer builds one `ignore_rules_t` per command via `ignore_rules_create`.
 * Profile-specific rulesets are produced on demand by `ignore_ruleset`, which
 * returns a borrowed `const gitignore_ruleset_t *`, and memoised for the builder's
 * lifetime. A reader asks one question of a path, through `ignore_verdict`: the
 * ruleset on its name and the builder's source layer on its place, one answer
 * saying which layer's rule excludes it.
 *
 * The subject
 * -----------
 * A ruleset is evaluated against the mount-relative path — `label_tail` of the
 * storage path (infra/label.h), what a `.gitignore` at `~`, at `/` or at the
 * profile's target would see. Every consumer classifies what it found before it
 * asks, and the tail is what is asked — the ladder is handed the name and cuts
 * it itself (ignore_verdict): `.cache/` means `~/.cache` for a `home/` path and
 * `/.cache` for a `root/` one, and nothing above the mount root takes part.
 *
 * Full .gitignore grammar is supported:
 *   - Glob patterns (*, ?, [abc]) and `**` recursive globs
 *   - Directory matching (trailing /)
 *   - Negation patterns (!)
 *   - Comment lines (#)
 *   - Anchored patterns (leading /)
 *
 * Example cross-layer negation:
 *   Baseline .dottaignore:  *.log       (ignore all log files)
 *   Profile .dottaignore:   !debug.log  (un-ignore debug.log)
 *   Result: debug.log is NOT ignored in this profile
 */

#ifndef DOTTA_IGNORE_H
#define DOTTA_IGNORE_H

#include <git2.h>
#include <stdbool.h>
#include <types.h>

#include "infra/commit.h"

/* Forward declarations — the full headers pull in plenty of machinery we do not
 * want every consumer of core/ignore.h to transitively include. The types already
 * typedef identically there */
typedef struct gitignore_ruleset gitignore_ruleset_t;
typedef struct source_filter source_filter_t;
typedef struct stage stage_t;

/**
 * The ignore file's name, at the root of the tree it rides: a profile's branch,
 * and the baseline's ref (BASELINE_REF).
 *
 * Readers: ignore_blob_read, where the file is looked up; ignore_blob_write and
 * ignore_seed_baseline, where it is put; cmds/add.c cmd_add, which puts the
 * template there for a profile it creates; and core/profiles.c profile_merge_name,
 * which unites a profile's two sides' rules where its merge left the file in
 * conflict.
 */
#define IGNORE_FILE_NAME ".dottaignore"

/**
 * The baseline's home: a ref of this machine's own.
 *
 * It stands beside the epoch in refs/dotta and differs from it in one way — the
 * epoch syncs, the baseline never does. Sync's unit is a branch and the clone
 * fetches branches and the epoch, so the ref is made by `dotta init` and `dotta
 * clone` (once, with the defaults) and moved only by `dotta ignore`; no remote
 * holds it, and the epoch's restore refspec names the epoch alone (infra/epoch.h)
 * so a hand fetch cannot replace it with a remote's. Local by decision, not by
 * accident: the profile's `.dottaignore` travels with the profile, the config's
 * patterns stay with the machine, and the baseline sits between — the repository's
 * layer by intent, this machine's for as long as sync's unit is a branch. The
 * day that unit is a ref, this is the first to travel.
 */
#define BASELINE_REF "refs/dotta/baseline"

/**
 * Layered-ruleset builder — command-scoped.
 *
 * Compiles the baseline once on construction, borrows the config's layer and
 * the CLI's, and builds per-profile rulesets lazily. Each ruleset returned by
 * `ignore_ruleset` is a self-contained evaluator usable with any `base/gitignore`
 * primitive.
 *
 * Lifetime: the arena's. The builder, its profile cache and every ruleset
 * `ignore_ruleset` returns are allocated in the arena `ignore_rules_create`
 * borrows, and live until that arena is freed — nothing frees them one by one.
 * Per-profile rulesets are memoised for the life of the builder.
 *
 * Thread safety: not thread-safe.
 */
typedef struct ignore_rules ignore_rules_t;

/**
 * Origin of the rule that decided a match.
 *
 * Declared in ascending precedence so a larger numeric value means "this layer
 * overrides lower ones." Values round-trip through gitignore_origin_t (8-bit):
 * a layer's rules are tagged at its compile, and the config's and the CLI's again
 * where the builder copies them in — utils/config compiles with no tag — while
 * the baseline's are copied as compiled (ignore_compose). The source layer's
 * are not: sys/source reads its own rules, and the verdict names their layer
 * (ignore_verdict).
 */
typedef enum {
    IGNORE_ORIGIN_NONE = 0,   /* No rule matched */
    IGNORE_ORIGIN_SOURCE,     /* Git's ignore rules, where the path stands (lowest priority) */
    IGNORE_ORIGIN_BUILTIN,    /* Compiled defaults (fallback when baseline absent) */
    IGNORE_ORIGIN_BASELINE,   /* Baseline .dottaignore at BASELINE_REF */
    IGNORE_ORIGIN_PROFILE,    /* Profile .dottaignore on its branch */
    IGNORE_ORIGIN_CONFIG,     /* Config file patterns */
    IGNORE_ORIGIN_CLI         /* --exclude flags (highest priority) */
} ignore_origin_t;

/**
 * The rung a verdict names where the source layer excluded a directory no rung
 * of the path's name is: the root the name stands under or one above it, or one
 * behind a link the name passes through (ignore_verdict). A name's rungs count
 * up from 0, and this is outside them, as an absence must be.
 */
#define IGNORE_RUNG_UNNAMED SIZE_MAX

/**
 * The ladder's answer for one path: whether a rule leaves it out, which, and where
 *
 * The origin is the answer — IGNORE_ORIGIN_NONE where no rule excludes the path,
 * else the layer whose rule does — so nothing beside it restates the verdict.
 * The rung is where on the path's name the rule excluded it, counted up from
 * the path itself: 0 where the rule names the path, 1 where it names the directory
 * the path stands in, and so on. The source layer excludes a directory the path
 * physically stands in, and the verdict names it by the first rung of the name
 * that is that directory as the kernel spells it — the rung a `!` of the four
 * re-opens it at — or IGNORE_RUNG_UNNAMED where no rung of the name is
 * (ignore_verdict). The source layer's rule names the file it was read from,
 * absolute as sys/source read it, and its line there; the four's live in no file
 * a path names. Every string is borrowed from the arena its rule was read into,
 * the command's or longer.
 */
typedef struct {
    ignore_origin_t origin;   /* The layer whose rule excludes the path; NONE: none does */
    const char *pattern;      /* That rule as written; NULL with NONE */
    const char *file;         /* The file the source layer read it from, absolute; NULL for the four */
    size_t line;              /* Its line in that file, 1-based as git counts; 0 with no file */
    size_t rung;              /* How far above the path, in its name: 0 the path itself */
} ignore_verdict_t;

/**
 * Compile the `--exclude` patterns into the CLI layer: once per command, so every
 * question asked of them is one walk over compiled rules.
 *
 * Each pattern is one rule (gitignore_ruleset_append_pattern), tagged
 * IGNORE_ORIGIN_CLI. One the grammar refuses is refused under "Invalid --exclude
 * pattern", in the grammar's words, before the command acts — so a bad -e reads
 * the same on add, apply and update. Its readers: scope_build, whose filter apply
 * and update ask alone (scope_is_excluded says how), and add, which hands the
 * layer to ignore_rules_create as the builder's top layer.
 *
 * @param patterns The -e arguments (may be NULL when count is 0)
 * @param count    Number of patterns
 * @param arena    Arena the rules are compiled into (must not be NULL); it must
 *                 outlive every ruleset composed from the layer
 * @param out      The layer; NULL when count is 0 (must not be NULL)
 * @return Error or NULL on success
 */
error_t ignore_excludes_compile(
    char *const *patterns,
    size_t count,
    arena_t *arena,
    const gitignore_ruleset_t **out
);

/**
 * Create the layered-ruleset builder.
 *
 * Reads and compiles the baseline `.dottaignore` at BASELINE_REF — the compiled
 * defaults when it is absent — once, for every profile the builder composes,
 * and borrows the config's layer and the CLI's. Does not touch the profile branch
 * until `ignore_ruleset` is called. Opens the source layer where the configuration
 * respects it (`respect_gitignore`) — the one reader of that key — and lends it
 * through `ignore_source`.
 *
 * Lifetime / ownership:
 *   - `repo` is borrowed; the builder must not outlive the repo handle.
 *   - `arena` is borrowed; the builder allocates itself, the baseline's rules,
 *     the profile cache and per-profile rulesets into it, and every one of them
 *     lives until the arena is freed. In practice the arena is command-scoped
 *     (`ctx->arena`).
 *   - `config->ignore_ruleset` is borrowed, and so are the strings its rules
 *     hold: config_load compiled the layer into the process's arena, which outlives
 *     every ruleset the builder returns.
 *   - `cli_rules` is borrowed, and so are the strings its rules hold: every
 *     per-profile ruleset copies those rules, so the arena they were compiled
 *     into must outlive every ruleset the builder returns. In practice both are
 *     command-scoped.
 *
 * Refused here: a baseline Git cannot read or that is not text ("Failed to load
 * baseline .dottaignore"). Refused at the first profile query: a profile's
 * .dottaignore that does not load or is not text. The config's layer was refused,
 * if at all, where the file was loaded. Each refusal names its layer, so a caller
 * returns it as it stands.
 *
 * Input validation: a `.dottaignore` blob is at most 1 MB, and text
 * (ignore_blob_text) — the one bound on its lines and rules, which the grammar
 * reads at any length and count (base/gitignore.h). A union of two ignore files
 * near the cap can pass it (core/profiles.c profile_draft_merge, sys/stage.h
 * stage_compose), every query of the profile's rules then refused until `dotta
 * ignore` mends the file.
 *
 * @param repo      Repository (must not be NULL)
 * @param config    Configuration (may be NULL)
 * @param cli_rules The CLI layer (ignore_excludes_compile); NULL when no -e
 * @param arena     Borrowed allocator for builder-owned data (must not be NULL)
 * @param out       Output handle (must not be NULL)
 * @return Error or NULL on success
 */
error_t ignore_rules_create(
    git_repository *repo,
    const config_t *config,
    const gitignore_ruleset_t *cli_rules,
    arena_t *arena,
    ignore_rules_t **out
);

/**
 * The ruleset for `profile`: the four layers, composed.
 *
 * The returned pointer is borrowed from the builder's arena and stays valid for
 * the arena's life. Repeated calls with the same profile name return the same
 * pointer — the ruleset is built on first use and cached.
 *
 * `profile` may be NULL or empty to request the baseline-only ruleset
 * (baseline/builtin + config + CLI, no per-profile layer).
 *
 * A non-existent profile branch is not an error: the profile layer simply
 * contributes no rules. Callers that need "profile exists" semantics ask
 * `profile_require` first.
 *
 * The profile's .dottaignore is the one layer read here, and its refusal names
 * the profile ("Failed to load .dottaignore for profile '<name>'"). A caller
 * returns it as it stands, and adds nothing to it.
 *
 * @param rules   Builder (must not be NULL)
 * @param profile Profile name (may be NULL or "")
 * @param out     Output ruleset pointer (must not be NULL)
 * @return Error or NULL on success
 */
error_t ignore_ruleset(
    ignore_rules_t *rules,
    const char *profile,
    const gitignore_ruleset_t **out
);

/**
 * The source layer, as the builder opened it: a filter over the rules of the
 * repositories the paths stand in (sys/source.h), or NULL where the configuration
 * turns the layer off. The builder's, for its arena's life, and shared by every
 * question the command asks, so every directory and rule file it reads is read
 * once.
 *
 * @param rules Builder (must not be NULL)
 * @return The filter, or NULL
 */
source_filter_t *ignore_source(ignore_rules_t *rules);

/**
 * The ladder's verdict on one path: the four layers on its name, and where they
 * exclude nothing, the source layer on where it physically stands. Each climbs
 * its subject's rungs from the top, as git asks its lists (dir.c prep_exclude,
 * last_matching_pattern_from_lists): the first rung a rule excludes is the verdict,
 * final, and a `!` settles its own rung and nothing beneath it. The four are
 * the higher layers — one program, the last rule to match winning across them
 * (base/gitignore.h gitignore_eval) — so an exclusion of theirs is the answer,
 * and the source layer is not asked. A `!` of theirs re-opens the rung it names
 * against the source's rules too, that rung and no other, so the source's rules
 * beneath it still speak. The source layer asks each rung of its own directory's
 * repository, and keeps each directory's answer with the directory (sys/source.h
 * source_directory_rule): a path pays for its own entry, and reads the rungs
 * above it.
 *
 * One path, two subjects, their rungs counted up from the path itself. The name's
 * tail ends `filesystem_path`, component for component (cmds/add.h, THE KEY
 * INVARIANT) — a contract, checked where the place is read. The source layer
 * reads the place in the kernel's spelling (sys/source.h source_filter_directory),
 * so a place spelled through a link is read where the link leads — and a `!` of
 * the four re-opens the directory its rung names as the kernel spells it, wherever
 * the place stands beneath it: at the height its rung has in the name or at
 * another, since a link the spelled place passes through can set one directory
 * at two. At the path it re-opens the path itself. A rung of the place no rung
 * of the name is — above the name's top, the root it lies under and what contains
 * it, or behind a link the name passes through — is the source layer's alone.
 * The verdict speaks the name's rungs either way: a directory of the place by
 * the first rung of the name that is it, and one no rung is by IGNORE_RUNG_UNNAMED.
 *
 * `source` NULL — the configuration turned the layer off, or the reader asks a
 * layer alone, add's -e of a claim — or `filesystem_path` NULL — a name no binding
 * places on this machine — asks the four alone, and cannot fail.
 *
 * A rung the source layer cannot read is no verdict: a rung beneath it that a
 * rule excludes excludes the path whatever the unread one says, and a `!` of
 * the four at it re-opens it as it re-opens a rung the source excludes — the
 * user's word at that rung, whatever the source says or cannot say there, and
 * the rungs beneath it still asked. The failure is the answer only where no rung
 * is excluded — the topmost such failure, the one git meets first, and `*out`
 * no exclusion — and so is the failure of a place whose directory resolves to
 * nothing, which leaves the layer no rung to ask. A path the four exclude asks
 * the source layer nothing, so no failure of its reaches it.
 *
 * A failure is never read as no exclusion — what could not be read may be what
 * git excludes — and each reader decides what it does about it: cmds/add.c refuses
 * the path, named or walked, collection preceding capture so the refusal costs
 * nothing; core/workspace.c workspace_scan withholds what it could not judge, a
 * file not offered and a directory not entered, and says it at the path, an
 * unscanned item that keeps the failure's class alone; cmds/ignore.c ignore_test
 * says the asker could not tell, and why.
 *
 * Readers: cmds/add.c add_verdict (a claim with the -e layer alone, anything
 * else with every layer), core/workspace.c workspace_scan, cmds/ignore.c
 * ignore_test.
 *
 * @param rules           The layers the path meets, composed (ignore_ruleset), or
 *                        the -e layer alone (can be NULL: no rules)
 * @param source          The source layer (ignore_source; can be NULL: not asked)
 * @param storage_path    The path's name (must not be NULL)
 * @param filesystem_path Where it stands, absolute (can be NULL: the layers alone)
 * @param kind            What stands there — a directory-only rule matches a
 *                        directory alone
 * @param out             The verdict (must not be NULL)
 * @return The source layer's failure, where no rung is excluded; NULL otherwise
 */
error_t ignore_verdict(
    const gitignore_ruleset_t *rules,
    source_filter_t *source,
    const char *storage_path,
    const char *filesystem_path,
    path_kind_t kind,
    ignore_verdict_t *out
);

/**
 * A verdict for the screen: the layer and the rule as written — `baseline
 * .dottaignore: '*.log'` — and for the source layer's rule, the file and line
 * it was read at before it, as git's check-ignore -v names a rule: `Git's ignore
 * rules: /home/u/proj/.gitignore:1: 'gen/'`. "not ignored" where no rule excludes
 * the path.
 *
 * The one producer of the layers' words on a screen. The file is printed as the
 * verdict holds it, absolute: the kernel's spelling for a tree's own lists, the
 * configuration's for core.excludesFile (sys/source.h), so no one home abbreviates
 * the three. Readers: cmds/add.c add_collect (the walk's VERBOSE line) and
 * add_refuse_excluded (the refusal), cmds/ignore.c ignore_test (each asker's
 * verdict line).
 *
 * @param arena   Arena the words live in (must not be NULL)
 * @param verdict The verdict (must not be NULL)
 * @return The words; never NULL
 */
const char *ignore_verdict_describe(arena_t *arena, const ignore_verdict_t *verdict);

/**
 * The negation that re-opens the rung a verdict names: `!` and the rule naming
 * that rung of the path's name and nothing else (base/gitignore.h
 * gitignore_literal) — what -e takes to let the path past it.
 *
 * Appended to the rules the verdict was asked of, it re-opens that rung in the
 * four and against Git's rules, and closes nothing (ignore_verdict): asked again,
 * the verdict names another rung, or none. So each verdict's negation in turn,
 * appended and the path asked again, meets every rung that closes the path, each
 * once — the four's, then Git's, which answer only where the four exclude nothing,
 * so a rung met later may stand above one met earlier — until the path stands
 * open, or a verdict names a rung no negation reaches.
 *
 * NULL where no pattern reaches the rung: IGNORE_RUNG_UNNAMED, a root's own rung
 * (its tail is empty, and no rule reaches it), or a name no line of the grammar
 * holds (a newline in it, or a file's final carriage return). Reader: cmds/add.c
 * add_refuse_excluded, which offers every rung's.
 *
 * @param arena        Arena the negation lives in (must not be NULL)
 * @param verdict      A verdict that excludes the path (must not be NULL)
 * @param storage_path The name the verdict was asked of (must not be NULL)
 * @param kind         What stands there: the path's own rung is marked a directory
 *                     where it is one, and every rung above it is one
 * @return The negation, the arena's; NULL where no pattern reaches the rung
 */
const char *ignore_verdict_negation(
    arena_t *arena,
    const ignore_verdict_t *verdict,
    const char *storage_path,
    path_kind_t kind
);

/**
 * Read a `.dottaignore` blob from a tree into a buffer: its bytes, as Git holds
 * them — as sys/filesystem's fs_read_file reads a file into one.
 *
 * The editor's read (cmds/ignore.c ignore_edit), of the tree its stage opened
 * at, which hands the bytes to a human and reads them back — the one reader that
 * interprets nothing, and so the one that can mend a file the others refuse.
 * Every reader that interprets the file, its rules or its lines, reads
 * ignore_blob_text.
 *
 * Leaves `out` empty, without error, when the file is absent:
 *   - The tree has no `.dottaignore` at the root
 *   - The blob is empty
 *
 * Only I/O failures, malformed trees, or the 1 MB size cap produce an error,
 * the cap asked before a byte is copied; on failure `out` is empty too. Each
 * names the ref the tree was read from — the `.dottaignore` at it — so no reader
 * names the layer again.
 *
 * `out` is written, never read (base/buffer.h): its bytes may hold a NUL of their
 * own, so the size is their length, never strlen. The caller owns them.
 *
 * @param repo    Repository (must not be NULL)
 * @param tree    The tree a ref's head holds — a stage's (sys/stage.h stage_tree),
 *                or a head read by the ref (must not be NULL)
 * @param refname The ref the tree was read from, named by every refusal —
 *                BASELINE_REF, or a profile's through gitops_branch_refname (must
 *                not be NULL or empty)
 * @param out     The bytes; empty when the file is absent (must not be NULL)
 * @return Error or NULL on success
 */
error_t ignore_blob_read(
    git_repository *repo,
    const git_tree *tree,
    const char *refname,
    buffer_t *out
);

/**
 * Read a `.dottaignore` blob from a tree as text: ignore_blob_read's bytes, refused
 * when a NUL stands among them (ERR_VALIDATION, naming the ref).
 *
 * A NUL would end every string reading of the file — the rules the builder
 * compiles, the lines `dotta ignore --add` and `--remove` rewrite — and whatever
 * stood behind it would be lost without a word. Its readers: ignore_rules_create
 * (the baseline) and the per-profile composition behind ignore_ruleset, each of
 * a ref's head read by the ref, where a ref that does not stand reads as no file;
 * and cmds/ignore.c ignore_modify, of the tree its stage opened at. The editor
 * reads the bytes, so a file refused here is mended by `dotta ignore`.
 *
 * Absent — no entry, an empty blob — as ignore_blob_read answers it: `out` empty.
 * On failure `out` is empty too.
 *
 * @param repo    Repository (must not be NULL)
 * @param tree    The tree a ref's head holds (must not be NULL)
 * @param refname The ref the tree was read from, named by every refusal (must
 *                not be NULL or empty)
 * @param out     The text, NUL-terminated and owned by the caller; empty when the
 *                file is absent (must not be NULL)
 * @return Error or NULL on success
 */
error_t ignore_blob_text(
    git_repository *repo,
    const git_tree *tree,
    const char *refname,
    buffer_t *out
);

/**
 * Write `content` as the `.dottaignore` blob onto a stage
 *
 * The write's half of cmds/ignore's edits, which open the stage on the ref before
 * they read the file and commit it after: a blob identical to the ref's then
 * commits nothing (the stage's own rule), and a commit another writer made to
 * the ref since the open refuses this one (sys/stage.h stage_commit). Refuses
 * up front what ignore_blob_text refuses — content past the 1 MB cap, or holding
 * a NUL (ERR_VALIDATION) — so an editor buffer that grew past the cap or took a
 * NUL fails cleanly, instead of committing a blob its readers would refuse.
 *
 * @param stage   The stage on the file's ref (must not be NULL)
 * @param content Blob content (must not be NULL; may be empty)
 * @param size    Size in bytes (at most 1 MB, and no NUL among them)
 * @return Error or NULL on success
 */
error_t ignore_blob_write(stage_t *stage, const char *content, size_t size);

/**
 * Seed the baseline `.dottaignore` at BASELINE_REF.
 *
 * Called by `dotta init` and `dotta clone` so every store has a visible, editable
 * starting point for this machine's ignore extensions: the defaults, as a root
 * commit on a ref that did not exist.
 *
 * Seed, not set: the ref's presence is the seed. It is made here and nowhere
 * else, and once it stands its tree is the user's — a pattern removed, the file
 * emptied, even the entry taken away by hand — and `dotta ignore` is how it
 * changes. `dotta init` is idempotent by re-running its steps, and this step's
 * idempotence is "the ref stands → nothing to do", never "rewrite with the
 * defaults", which is what `ignore_blob_write` does (its stage commits nothing
 * only over *identical* content) and which once silently discarded a customised
 * baseline on every re-init. A ref that appears between the look and the seed's
 * commit — two inits racing — is refused by the stage, not seeded over.
 *
 * Every refusal names BASELINE_REF, or the `.dottaignore` the stage puts on it
 * (sys/stage.h), so its two readers — cmds/init.c cmd_init and cmds/clone.c
 * cmd_clone — say nothing over one. The seed's commit names its reader's action
 * (infra/commit.h commit_action_word).
 *
 * @param repo Repository (must not be NULL)
 * @param action The command the seed's commit names: the caller's
 * @return Error or NULL on success
 */
error_t ignore_seed_baseline(git_repository *repo, commit_action_t action);

/**
 * Default baseline `.dottaignore` content.
 *
 * Used as the init/clone seed and as the implicit fallback when the baseline
 * blob is missing or empty.
 *
 * @return Static NUL-terminated string (never to be freed)
 */
const char *ignore_baseline_defaults(void);

/**
 * Profile `.dottaignore` template.
 *
 * Minimal starter content documenting the layering model and baseline inheritance.
 * Put on the profile's draft by `dotta add` when it creates a profile branch,
 * and used by `dotta ignore` when seeding an editor session for an empty profile.
 *
 * @return Static NUL-terminated string (never to be freed)
 */
const char *ignore_profile_template(void);

#endif /* DOTTA_IGNORE_H */
