/**
 * input.h - The readings of a CLI argument: the refspec it spells, the key it names
 *
 * A filesystem path keys across profiles — the view's rows, the record, every
 * screen — and a storage path keys within one (infra/label.h). The resolver answers
 * in the one the user named and manufactures neither from the other: what a profile
 * calls a filesystem path is a claim the profile holds, and a command asks the
 * profile (core/manifest.h: the view by filesystem path, and manifest_claim_name,
 * one profile's own); where a profile's name stands is the table's join, asked
 * at the call site whose act is there (infra/mount.h mount_resolve). There is
 * no exception left: nothing here manufactures one key from the other, and no
 * surface below offers to.
 *
 * Each key is named for its medium wherever it is held — `filesystem_path` and
 * `storage_path`, parameter, field or local, at every layer. A function marked
 * for one carries that medium alone as a tail (core/manifest.h
 * manifest_lookup_storage, infra/label.h label_validate_storage), and one that
 * can mean only this key needs no mark (manifest_lookup). Every other word in
 * the vocabulary names a *role* and takes its medium from that: a name is what
 * a profile calls a claim (core/profiles.h), and a rung and a destination are
 * what their own readers say. A second word for a key is not a register — it is
 * a translation the next reader has to carry.
 *
 * There is no third key: a label alone is a name like any other, the one that
 * names the namespace's own directory (infra/label.h), and it reads in the storage
 * vocabulary as `home/x` does. Where a namespace lands is a root, and a root is
 * a place the table finds for an asker (infra/mount.h) — nothing this module reads.
 *
 * The single chokepoint for input-shape dispatch. It reads the grammar of a name
 * (infra/label.h: label_prefixes, label_validate_storage) and nothing of the
 * table of roots: no root's spelling is read to make a key and no root's noun
 * to refuse one, so the answer is the argument, HOME and the working directory
 * and nothing else. That is what lets the argument's reading stand beside
 * mount_resolve's join as a producer of one key (infra/mount.h, the four
 * producers), and why no caller hands a topology down to read an argument.
 *
 * Four questions stand before any reading, over the spelling alone and the caller's
 * to ask first: whether a word opens as a place does, where a verb's slot holds
 * a profile and nothing else (input_announces_place); whether a positional
 * announces a path at all, where the slot could hold either (input_announces_path);
 * whether it sets a profile apart at its first ':' (input_announces_profile);
 * and whether a word spells a path, where the slot holds a rule
 * (input_spells_path). None resolves anything, and none is the resolver's own
 * reading, which is wider.
 *
 * A positional of the refspec family, `[profile:]<path>[@commit]`, is read once,
 * here, before any key is read from its path (input_refspec): its commit is the
 * lexer's to find (base/refspec.h refspec_commit), and the ':' that sets its
 * profile apart is input_announces_profile's, which only a layer that knows what
 * a path looks like can answer — so a path holding a ':' keeps it in every verb.
 */

#ifndef DOTTA_INPUT_H
#define DOTTA_INPUT_H

#include <types.h>

/**
 * The key an argument names.
 */
typedef enum {
    INPUT_KEY_FILESYSTEM,        /* a filesystem shape: absolute, tilde, relative */
    INPUT_KEY_STORAGE,           /* a storage shape: home/…, root/…, custom/…, or the word alone */
} input_key_t;

/**
 * A CLI path argument, read: the key, and the one name it is in.
 *
 * A sum type, spelled the way C spells one: the tag says which member is set,
 * and the member keeps its vocabulary at the use site — a reader that switches
 * on the key reads `filesystem_path` in one arm and `storage_path` in the next,
 * and no second pointer promises to be NULL.
 *
 * The union holds two members of one type on purpose. It states "one of these,
 * never both" where a struct would state "both, one of them NULL", and it keeps
 * each key's own word at the site that reads it; collapsing the two to a `name`
 * would save eight bytes nobody spends and lose the vocabulary that tells a reader
 * which machine's answer it holds.
 *
 * Both members are the arena's.
 */
typedef struct {
    input_key_t key;
    union {
        const char *filesystem_path; /* INPUT_KEY_FILESYSTEM: absolute, normalized */
        const char *storage_path;    /* INPUT_KEY_STORAGE: validated, the directory spelling shed */
    };
} input_path_t;

/**
 * A positional read as a refspec: each part the arena's, a part it does not carry
 * NULL.
 */
typedef struct {
    const char *profile;    /* the profile its first ':' sets apart, or NULL */
    const char *path;       /* after that ':', or the word whole */
    const char *commit;     /* the commit it carries, or NULL */
} input_refspec_t;

/**
 * Does the word open as a place does: absolute (`/x`), tilde (`~/x`) or
 * dot-relative (`./x`, `../x`, `.rc`)?
 *
 * Git makes no branch whose name opens with one of the three (lib/git/refs.c
 * check_refname_component), so the word is a path even in a slot that holds a
 * profile and nothing else. A label opens a profile's name as well as a path's
 * (`home`, `custom/web`), and says nothing here.
 *
 * @param input The word (may be NULL, which announces nothing)
 * @return true iff the word opens with '/', '~' or '.'
 */
bool input_announces_place(const char *input);

/**
 * Does the positional announce a path, or is it a name?
 *
 * The grammars' question, asked of a token whose slot is still undecided: the
 * leading positional of list, diff, apply, update and revert may be a profile
 * or a path, and this tells the two apart with no repository in hand. A path
 * announces itself — as a place does (input_announces_place), under a storage
 * label (infra/label.h label_prefixes), by a '!' first, or by a byte the matcher
 * reads as more than itself, wherever it stands (base/wildmatch.h
 * wildmatch_literal_length). A name announces nothing, and neither does a name
 * with a separator in it: the layering convention spells profiles `<os>/<variant>`
 * and `hosts/<host>/<variant>`, so `darwin/work` and `src/config` are one shape
 * and only the profile reading has no other spelling — `./src/config` is the
 * path's. A profile whose own name announces a path is named with -p, which is
 * what each of them calls that flag at its own slot.
 *
 * Whatever announces a path the resolver reads (input_resolve), so no token lands
 * in a bucket that cannot read it. The resolver's own reading is wider by that
 * one shape, its caller having decided the slot: `src/config` there is the working
 * directory's.
 *
 * Reads the grammar and no table of roots, as the resolver does (this file's
 * banner). The other classifier a positional meets — whether it announces a commit
 * — reads Git's vocabulary and is spelled where that syntax lives (base/refspec.h
 * refspec_announces_commit); diff asks that one first, and the two meet only in
 * a revision whose pattern holds a glob's bytes, which is never a path.
 *
 * @param input The positional (may be NULL, which announces nothing)
 * @return true iff the input announces a path
 */
bool input_announces_path(const char *input);

/**
 * Does the positional set a profile apart at its first ':'?
 *
 * The refspec's question (input_refspec: the profile is what precedes the first
 * ':' of the word its commit leaves), asked of a token whose slot is undecided
 * and before a pattern is read in it — so `p:*.conf` is p's pattern, never a
 * path holding a ':'. The first ':' sets a profile apart unless the token announces
 * a path before it: a place or a '!' in its first byte, a label opening it, or
 * a pattern's byte ahead of the ':', one after it being the profile's own pattern.
 * So a path holding a ':' keeps its reading — `~/a:b`, `home/a:b`, `*a:b*`,
 * `./a:b`, `!a:b` — and a ':' opening the token sets apart a profile it does
 * not name, which the reading refuses: `:x` names no profile before its ':'. A
 * label's word alone before the ':' is a profile's name, the one spelling a
 * positional has for a profile so named (`home:~/.x`), `home` alone being the
 * namespace's own directory (input_announces_path).
 *
 * A pattern holding a ':' ahead of its first wildcard reads as a profile and
 * its path (`foo:*.conf`), as a path does (`foo:a`), and `./` before either says
 * the path was meant.
 *
 * @param input The positional (may be NULL, which sets none apart)
 * @return true iff the input's first ':' sets a profile apart, a name before it
 *         or none
 */
bool input_announces_profile(const char *input);

/**
 * Does a word typed where a rule is read spell a path of this machine: `/x`,
 * `~/x`, `./x`, `../x`?
 *
 * `/x` is a rule's spelling too, the one anchored at the top, and which was meant
 * is the caller's to tell. The others open with a component no rule holds. A
 * dotfile's name and a lone `~` are a rule's (base/gitignore.h) and spell no
 * path here, where input_announces_place reads a place in each. Nor does `app/x`,
 * a rule read from the directory a profile deploys under: completed from the
 * files here, it would name none of them.
 *
 * @param word The word, past its '!' (may be NULL, which spells none)
 */
bool input_spells_path(const char *word);

/**
 * The refspec a positional spells, `[profile:]<path>[@commit]`
 *
 * The commit first, the one the token carries (base/refspec.h refspec_commit):
 * an '@' no commit follows is the name's own, and a ':' or a glob's bytes the
 * commit holds — `HEAD^{/fix: typo}` — are the commit's. Then the profile, at
 * the first ':' of the word the commit leaves, where that ':' sets one apart
 * (input_announces_profile): a path announced before its ':' keeps it, so
 * `~/cfg/a:b@C` is that path at C and never the profile `~/cfg/a`, while `cfg:a`
 * is the profile cfg's `a` and `./cfg:a` the path. A profile whose own name opens
 * like a path — under a label (`home/x`), or with a place's byte or a negation's
 * — has no refspec spelling, and is named by -p or by export's two words. The
 * path is what follows the profile's ':', or the word whole where none is set
 * apart: a path, or a profile's name in a slot that takes one (`p@C`), its reader's
 * to decide.
 *
 * A side the ':' or the commit sets apart and leaves empty is refused, quoted
 * as it was read, the path's side first: `p:`, `p:@C` and `@HEAD` name no file,
 * and so do `:` and `:@HEAD`, which name neither; `:x` names no profile before
 * its ':'. A token with no profile's ':' and no commit is its caller's, the empty
 * one among them.
 *
 *   home/.bashrc                  -> NULL          home/.bashrc       NULL
 *   global:home/.bashrc@a4f2c8e   -> global        home/.bashrc       a4f2c8e
 *   darwin/work:~/.bashrc         -> darwin/work   ~/.bashrc          NULL
 *   home:~/.x                     -> home          ~/.x               NULL   (a label's word alone)
 *   ~/cfg/foo:a.conf@HEAD~1       -> NULL          ~/cfg/foo:a.conf   HEAD~1
 *   p:*.conf                      -> p             *.conf             NULL
 *   work@HEAD~1                   -> NULL          work               HEAD~1
 *   home/.x@HEAD^{/fix: typo}     -> NULL          home/.x            HEAD^{/fix: typo}
 *   foo@bar.txt                   -> NULL          foo@bar.txt        NULL
 *   p:@HEAD                       -> refused: names no file
 *   :home/.x                      -> refused: names no profile before its ':'
 *
 * `*out` is zeroed on entry: after a refusal it is no answer.
 *
 * Readers — a reader not on this list is a bug: core/scope.c scope_build;
 * cmds/apply.c apply_post_parse; cmds/show.c show_post_parse; cmds/revert.c
 * revert_post_parse, revert_holder; cmds/export.c export_post_parse,
 * export_complete; cmds/completion.c completion_profile_of,
 * completion_path_history, completion_commits_at.
 *
 * @param input The positional (must not be NULL)
 * @param arena Arena that owns the answer's strings (must not be NULL)
 * @param out   The profile, the path and the commit (must not be NULL)
 * @return Error or NULL on success
 */
error_t input_refspec(const char *input, arena_t *arena, input_refspec_t *out);

/**
 * Read a CLI path argument: the shape dispatch, and nothing else.
 *
 * A storage shape is the name as typed, the directory spelling shed (the UI's
 * listings print directory claims slash-marked, and the filesystem arm sheds
 * its own in its fold; the two surface forms resolve alike): a name beneath a
 * label, or the word alone, which is the namespace's own directory and a key
 * like any name. A filesystem shape is read as the shell reads it
 * (input_filesystem_path: tilde, the working directory, `.`/`..`/`//` folded),
 * and that spelling is the key: a filesystem path is a string of its own, a link
 * in it a component, so the answer keys against the view's rows by strcmp when
 * it was spelled the way the rows were (infra/mount.h). No profile, no name, no
 * stat, no table: the argument need not exist, and a root named by its own spelling
 * (`~`, a target's path) is a filesystem path like any other, where the same
 * root named by its label's word is a name — two keys for one place, and the
 * verb decides what to do with each. A plain word standing alone, which announces
 * no path (input_announces_path), is refused, because a caller's path slot may
 * hold a profile and the resolver cannot see whose does: add's grammar reads
 * one as the jail's or the working directory's and reads it through
 * input_filesystem_path too (cmds/add.c add_spell).
 *
 *   ~/.bashrc                 -> FILESYSTEM $HOME/.bashrc   (HOME as the identity spells it)
 *   ./config    (in /etc)     -> FILESYSTEM /etc/config
 *   .bashrc     (in $HOME)    -> FILESYSTEM $HOME/.bashrc
 *   a[1].md     (in $HOME)    -> FILESYSTEM $HOME/a[1].md   (no byte is a pattern's here)
 *   ~/link/x    (~/link -> ~/real, bound or not)
 *                             -> FILESYSTEM $HOME/link/x    (the link is a component)
 *   ~/link/../x               -> FILESYSTEM $HOME/x         ('..' pops the link's spelling)
 *   ~                         -> FILESYSTEM $HOME           (a root is a path; the verb decides)
 *   home/.config/nvim/        -> STORAGE    home/.config/nvim
 *   custom/                   -> STORAGE    custom          (the namespace's own directory)
 *   home                      -> STORAGE    home
 *   home/../x                 -> refused    (label_validate_storage)
 *   config                    -> refused    (a plain word standing alone)
 *
 * `*out` is zeroed on entry: after an error it is no answer, and a reader that
 * ignores the error meets a NULL rather than a stale string — the zeroed key is
 * INPUT_KEY_FILESYSTEM, whose member is then NULL.
 *
 * Readers, and what each does with the two keys — a reader not on this list is
 * a bug. A verb that admits only some of them says so in a switch, where -Wswitch
 * owns the completeness claim: a third key becomes a compile error at each verb
 * that has to decide rather than a fallthrough read of a member the tag does
 * not name. The two heads that read the input's shape before the key state their
 * domain the same way, over the keys their own predicate can hand them, and the
 * key it cannot says so in its arm (cmds/add.c, cmds/ignore.c):
 *
 *   - the filter (infra/pathspec.c pathspec_compile) takes either: a name matches
 *     against a claim's name and a filesystem path against where it stands, and
 *     the word alone is the name every name of its namespace is beneath.
 *   - remove (cmds/remove.c remove_resolve) takes either: the claims at and beneath
 *     the subject, matched by name or by place, a blob at the subject alone;
 *     the name being the one form that reaches a profile with no binding here.
 *   - export (cmds/export.c) takes either, one arm each: a name selects what
 *     the profile claims at and beneath it, a filesystem path the profile's rows
 *     there.
 *   - revert (cmds/revert.c) takes either, and reads both by place, since each
 *     claim it restores is written under the name the profile holds its place
 *     by: a filesystem path is one, and a name the place this machine puts it
 *     at under the profile's binding — every claim there, whichever label names
 *     it — while a name it places nowhere reaches the claims named beneath it.
 *     Its restore reads one profile so (revert_restore_path), and with no profile
 *     named its search reads every local profile so (revert_select_profile): a
 *     place by the rows the profile's view stands at or beneath it, a name placed
 *     nowhere by either of its documents holding it.
 *   - show and list (cmds/) take either: a name the user typed is Git's key
 *     already, and a filesystem path is the profile's to name (core/scope.h
 *     scope_resolve_name). Without a profile, they hand either to the enabled
 *     set (core/scope.h scope_resolve_claim): a path is the row standing there,
 *     a name its one holder — standing, else the one enabled profile holding it.
 *   - completion's commit slot after a path (cmds/completion.c changes_emit)
 *     takes either, as show and list do with a profile named: the profile names
 *     the argument (core/scope.h scope_resolve_name), and one the resolver refuses
 *     offers nothing.
 *   - add's storage head (cmds/add.c) takes the name alone: its own predicate
 *     dispatched on the storage shape, so a filesystem path arriving there is
 *     its bug and says so.
 *   - `ignore --test` (cmds/ignore.c) takes either, per asker: a name's subject
 *     is its tail — "" at the namespace's own directory, which no rule reaches
 *     — and a filesystem path's is the name each asker has for it.
 *
 * @param input User-provided path string (must not be NULL)
 * @param arena Arena that owns the answer's string (must not be NULL)
 * @param out   The key and its name (must not be NULL)
 * @return Error or NULL on success
 */
error_t input_resolve(const char *input, arena_t *arena, input_path_t *out);

/**
 * The filesystem path a filesystem-shaped argument names, in the arena
 *
 * The shell's reading, with the working directory spelled for a key: a tilde
 * path expands under $HOME, an absolute one stands, and a relative one — `./x`,
 * `../x`, a dotfile's `.x`, `path/to/file` — is the working directory's, which
 * the shell spelled as the user reached it ($PWD, pwd -L's rule) or the kernel
 * spelled physically (getcwd, where the shell set none — sudo, cron, env -i —
 * or a stale one). A working directory beneath HOME is spelled under HOME as
 * the identity spells it whichever of the two spelled it: the argument spelled
 * no directory, and a key under HOME is HOME's spelling (infra/mount.h). The
 * argument's own tail is the user's and stands, so `home/../c` typed above HOME's
 * directory is the shell's `<parent>/c` and never HOME's parent. Then `.`, `..`,
 * a run of slashes and the directory spelling fold lexically. No symlink is
 * resolved and the path need not exist: the fold is string work over the spelling,
 * so a symlink argument stays the link, and a `..` after one pops the link's
 * spelling, not the directory it reaches. A working directory reached through a
 * link no root names — beneath HOME, or above it through a link that is not HOME's
 * own — keeps the kernel's spelling of that link's target, as a typed absolute
 * path through it would.
 *
 *   ~/file                    -> $HOME/file
 *   /etc/foo                  -> /etc/foo
 *   rel/file                  -> $CWD/rel/file
 *   ./a/../b/                 -> $CWD/b
 *   ./x         (in ~/sub, however the shell spelled it, or spelled nothing)
 *                             -> $HOME/sub/x
 *   ~/link/../x               -> $HOME/x       ('..' pops the link's spelling)
 *   home/../c   (in HOME's parent, spelled physically)
 *                             -> <parent>/c    (the tail is the user's)
 *
 * The one producer of this key from an argument, standing beside mount_resolve's
 * join (infra/mount.h, the four producers of one). `*out` is the path on success
 * and NULL after an error, so a reader that ignores the error meets a NULL rather
 * than a stale string.
 *
 * One grammar, not three: every input is read as a filesystem spelling, so `home/x`
 * is the working directory's `home/x` and never a name, and a bare `config` is
 * the working directory's too where input_resolve refuses it. Which of the two
 * a verb asks is its own positional grammar's answer — one whose first positional
 * may be a profile reads the key, and one that has ruled the storage vocabulary
 * out already, or never had one, reads the path here — so a name handed here
 * comes back as a filesystem reading of itself, which is the whole reason the
 * two are named apart. Storage-path inputs ("home/", "root/", "custom/") are
 * not this function's — they are validated and placed at the call site
 * (infra/label.h label_validate_storage, infra/mount.h mount_resolve). add's
 * re-rooting under --target is add's own grammar, spelled around this function
 * (cmds/add.c add_spell). A target given as an absolute or tilde path is the
 * user's own; one given relatively is spelled by the rule above like any other
 * relative argument.
 *
 * Readers, and why each reads the path here and not the key — a reader not on
 * this list is a bug:
 *
 *   - input_resolve's own filesystem arm: this is that arm.
 *   - add's argument grammar (cmds/add.c add_spell) and `ignore --test`'s
 *     filesystem arm (cmds/ignore.c): both dispatched on the storage shape
 *     themselves, and both read a bare name as a path where the resolver will not.
 *   - a word that spells a path where a rule is typed, an -e's (core/scope.c
 *     scope_spell_exclude) and --add's or --remove's (cmds/ignore.c ignore_spell):
 *     the slot holds a rule, and a rule names no label, so `home/x` is none here.
 *   - the binders' targets, through input_target — the two --target flags and
 *     the target the editor's save reads — and the root the completion offers
 *     beneath (cmds/completion.c): a target names a directory on this machine
 *     and has no storage vocabulary to dispatch on.
 *
 * @param input User-provided path (filesystem or tilde; must not be NULL; the
 *              empty string is refused)
 * @param arena Arena that owns the answer (must not be NULL)
 * @param out   The filesystem path: absolute, folded, the arena's (must not be
 *              NULL)
 * @return Error or NULL on success
 */
error_t input_filesystem_path(const char *input, arena_t *arena, const char **out);

/**
 * Where the pattern opens in the path a word was read as
 *
 * At the first byte typed that the matcher reads as more than itself
 * (base/wildmatch.h wildmatch_literal_length). What home or the working directory
 * put before the word is no pattern: `./x*` typed in a[b] opens one at its `*`.
 *
 * @param input The word as typed (must not be NULL or empty)
 * @param path  The path it was read as, in either key (input_resolve,
 *              input_filesystem_path; must not be NULL)
 * @param arena Arena for the scratch (must not be NULL)
 * @return The pattern, the end of `path`; "" where it holds none
 */
const char *input_pattern(const char *input, const char *path, arena_t *arena);

/**
 * The target a typed argument binds: its spelling, held to the target's rules
 *
 * The one reading of a target for the binders that read one: the spelling
 * input_filesystem_path makes of it — absolute, folded, the key the row stores
 * — then the directory infra/mount.h mount_validate_target says it must be. A
 * refusal is the step's own, in its own words: the spelling's (an empty path, a
 * user this system does not know) or the rules' (nothing there, a link to nothing,
 * not a directory). `*out` is the spelling on success and NULL after an error.
 *
 * Readers: the three binders — the two --target flags (cmds/add.c cmd_add,
 * cmds/profile.c profile_enable) and the editor's save, which reads the text a
 * session typed when the save writes it (cmds/interactive.c plan_classify).
 *
 * @param input User-provided target (must not be NULL; the empty string is refused)
 * @param arena Arena that owns the answer (must not be NULL)
 * @param out   The target: absolute, folded, a directory that stands, the arena's
 *              (must not be NULL)
 * @return Error or NULL on success
 */
error_t input_target(const char *input, arena_t *arena, const char **out);

#endif /* DOTTA_INPUT_H */
