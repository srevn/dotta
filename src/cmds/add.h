/**
 * add.h - Add files and directories to profiles
 *
 * Captures paths onto a profile's draft (core/profiles.h profile_draft_t) and
 * commits it: nothing is checked out, nothing is written under $TMPDIR.
 */

#ifndef DOTTA_CMD_ADD_H
#define DOTTA_CMD_ADD_H

#include <git2.h>
#include <runtime.h>
#include <types.h>

/**
 * Command options
 *
 * `profile` and `paths` are populated from the raw positional bucket by
 * `add_post_parse`. Consumers read only the user-facing fields.
 */
typedef struct {
    /* User-facing (read by cmd_add). */
    const char *profile;     /* Profile name (required) */
    char **paths;            /* The paths to add, each a file or a directory (required) */
    size_t path_count;       /* Number of paths */
    const char *target;      /* Target (optional, for custom/ storage) */
    const char *message;     /* Commit message (optional) */
    char **exclude_words;    /* -e's words, each a pattern or a path - read-only */
    size_t exclude_count;    /* Number of them */
    bool force;              /* Re-capture what the profile holds, from disk */
    bool dry_run;            /* Preview without writing */
    int verbosity;           /* dotta_verbosity_t (int for ARGS_FLAG_SET) */
    int encrypt_mode;        /* encryption_request_t (int for ARGS_FLAG_SET) */

    /* Raw positional bucket (engine-populated; interpreted in post_parse). */
    char **positional_args;
    size_t positional_count;
} cmd_add_options_t;

/**
 * Add files and directories to a profile
 *
 * Captures onto the profile's branch what is new to it, and commits once: a path
 * the profile already holds — a file, a directory it tracks — is left as it stands,
 * its bytes, its claim and its record, unless --force re-captures it from disk:
 * no other flag reaches it, --encrypt among them. An argument that comes to nothing
 * so is said, with the flag that takes it; a held path met by a walk is not,
 * nor one named again after that walk. Creates the profile branch if it doesn't
 * exist; an add that finds nothing new ends at its selection, and a --force
 * re-capture of what the profile already holds commits nothing; each says so.
 *
 * What the walk lists: every regular file and symlink it finds, and every directory
 * it enters. A special file — a FIFO, a socket, a device — is no entry a profile
 * can hold, so a walked one is skipped and a named one refused by its noun. A
 * path the walk cannot look at — a directory that will not list, an entry past
 * the kernel's PATH_MAX — refuses the command, since collection precedes capture
 * and a subtree silently omitted is one the profile never says it lacks. The
 * walk has no depth of its own to stop at (sys/filesystem.h fs_listing_t).
 *
 * **The name a capture lands under** is never composed here. A storage-shaped
 * argument is the user's own choice of contract and is written as typed; every
 * other path is named by the claim kept at it — this command's own where it has
 * listed one there, else the profile's, else the composition beneath the nearest
 * directory claim above it, else the label of the root it lies under
 * (core/manifest.h manifest_name) — the word alone at the root itself, so `add
 * p ~` and `add p home/` name one claim. So a re-capture lands on the name the
 * profile already has, whatever binding arrived since, and a fresh path beneath
 * a tracked directory takes that directory's name. A typed name is refused where
 * it would give the profile a second name for one path, which is the one place
 * a second name could be born. The receipt says, on its line, the label each
 * captured path's name landed under: which label a name keeps is the profile's
 * history, and no argument says it.
 *
 * **What the ignore rules reach** is what this add discovers: a path the profile
 * does not claim. A claim — a file the profile holds, a directory it tracks —
 * meets the command's own `-e` alone, as apply and update ask it of what they
 * hold, so no rule of discovery refuses it or skips it in a walk (core/ignore.h).
 * What a walk finds beneath a tracked directory that the profile does not claim
 * is discovered like any other path, and a directory the profile only passes
 * through claims nothing: naming one makes a new claim. It holds the claims beneath
 * it all the same, so a walk that finds one excluded enters it for them wherever
 * the command's own `-e` admits it — and lists it nowhere, every entry beneath
 * but a claim meeting the rule that closed it. A path Git's rules cannot be read
 * for refuses the add, named or walked: what git would exclude there is unknown,
 * and collection precedes capture.
 *
 * **The chosen name is the subject of two matchers**, its label stripped: the
 * `.dottaignore` layers and the auto-encryption patterns (core/ignore,
 * core/policy). A path beneath a tracked `home/jail/etc` is matched as `jail/etc/x`
 * and not as `etc/x`, whichever root it physically lies under. The source tree's
 * own `.gitignore` keeps reading where the path stands, that repository's rules
 * being relative to its own root. A prior seal is preserved by the profile's
 * own — its stamp or its committed bytes (core/profiles.h profile_sealed) — and
 * not by a pattern, so a re-capture under a name no pattern matches stays sealed.
 * The encryption verdict is decided with the name, before any capture runs: a
 * verdict that seals on a machine with encryption turned off refuses the command
 * before a byte of it is stored, and a link — whose entry is its target — is
 * never sealed, nor keeps a name sealed (infra/content.h), so one the line names
 * under --encrypt is refused, where one a walk meets goes in as a link.
 *
 * **What the selection promises**: a command that succeeds captures every path
 * it listed, files and directories alike, each as the kind it was listed as — a
 * path whose kind changed after its listing is refused by its capture, never
 * read as the other — but a claim, which it leaves as the profile holds it unless
 * --force re-captures it. That is what lets the listing stand in for the commit
 * while the command is still naming, a claim listed there as the profile holds
 * it — and it is load-bearing, since a directory this command lists is the name
 * its walk composed beneath. So one refusal is owed by the completed selection
 * and cannot be reached path by path: where the command's own directory claims
 * would move which of a profile's two names is kept at a path, the name that
 * will be kept must be a name this command captured.
 *
 * What the commit guarantees: its two documents name one namespace. The tree
 * holds every blob and the sheet holds the directories a tree cannot — an empty
 * one has no entry — and a blob leaves no room for a directory at its name or
 * for anything beneath it. Every path is admitted by the profile's draft as it
 * is listed, before a byte is read — against the tree as this command has chosen
 * it so far and the claims the commit carries, the directories this command listed
 * among them (core/profiles.h profile_admit) — so a walked entry the commit has
 * no room for, or whose name Git will not hold, is skipped with its subtree and
 * a named one is refused, and of a pair this command makes, a blob and a directory
 * beneath it, the name that came second is. A contradiction the branch arrived
 * with is carried, as every write carries it — `dotta remove <profile> <path>`
 * gives the claim up — and a file captured at a directory claim's own name takes
 * the claim's place, under --force the one its profile's own blob contradicts
 * there included. The kind a profile's own claim gives a path is that path's
 * question and is asked of the view: a path whose kind changed under a claim is
 * refused by name and skipped by a walk, and so is a path beneath one of the
 * profile's own files, whichever label names either — a walk meets the file's
 * place first — and `--force` lifts neither: overwriting bytes under a name the
 * profile holds is not re-shaping the tree.
 *
 * **What a capture reads through**: every directory above it, as the kernel
 * resolves the path — so a link at a place an enabled profile claims refuses
 * the capture: the bytes it reaches would be committed as the claim's, and the
 * next apply would convert the link. One such link is read through, the user's
 * own at a rung of the captured name's own chain, every claim there the capturing
 * profile's derived one, which the capture's climb retires under every name the
 * profile holds the place by. A link no enabled profile claims is the machine's,
 * and read through — but dotta's own above a row of the view, the link its record
 * describes, which the rows' landing replaces with a directory: nothing beneath
 * it is captured, as nothing there is looked at, until that apply. The refusal
 * names the claim standing at the link, or the paths beneath dotta's, and the
 * verb that clears it, and the walk enters no link, so an argument's ancestors
 * are every listed path's.
 *
 * **THE KEY INVARIANT**: for every path this command lists, `mount_resolve` of
 * the claim it was listed under is the filesystem path it was read at. A typed
 * name is resolved into its path by construction; a walked one is named from
 * the claim kept at the path the walk reached. That is what lets the record join
 * by the filesystem path without a round trip through the name. It holds by
 * construction and nothing moves it: a run holds the store's write lock from
 * dispatch, so the rows its table was built from are the rows the record's view
 * is built from, and a key is a string of those rows' own (infra/mount.h), which
 * the disk cannot move. What can move is the name, which is Git's: the lock is
 * the store's, and another writer's commit can land between this command's and
 * its record phase.
 *
 * **What the record keeps**: a capture's record is what the capture committed,
 * and writing it is an ownership event — the path was put there from disk, so
 * the record binds the blob the stage wrote to the stat the capture took (the
 * next status takes its fast path), beside the node the capture read and the
 * claim it authored. Every path the command captured earns one, a directory
 * included, whose record carries no content; a claim it left keeps the record
 * it had, and the ancestry's rungs, claims the command only passes through, earn
 * none. The view the record phase builds says whose each path is, and nothing
 * the record says: a capture whose path another profile's row wins, or another
 * name of this profile's own, takes no ownership event, and neither does one
 * whose name another writer's commit removed since; the receipt says which. Bytes,
 * a claim or a kind another writer committed since are Git's move past the capture,
 * which the next load reads as [stale] — never as bytes dotta put there. The
 * record phase is not the command: a failure leaves Git's commit standing, leaves
 * the record exactly as it was, says so, and names the retry — `--force`, over
 * a profile that now holds the name, re-capturing every claim the arguments reach,
 * because an apply re-earns the event for a file it adopts and never for a
 * directory.
 *
 * **-n previews the add and writes nothing of dotta's.** Every decision this
 * command makes runs and no capture does, so an add refused over a name is a
 * preview refused in the same words and with the same status: the listing — what
 * is new to the profile, and what it holds and the add leaves, so an add that
 * finds nothing new says so in the run's words — the admission of every name
 * together, what each argument is read through, the name a directory claim would
 * abandon, and each file's encryption verdict. What only a source or a later
 * writer can say is the run's alone — bytes that cannot be read, the key a seal
 * needs, an owner a claim cannot name, a kind that changed since its listing,
 * the chain above each path, whether the commit moves anything, and the record.
 * Its lines are the capture's in the future tense; it captures no file's contents,
 * writes no object, ref, row or database, and takes no write lock
 * (include/runtime.h), so it neither blocks a run nor waits for one. The pre-add
 * hook runs under DOTTA_DRY_RUN=1 and the post-add hook does not (utils/hooks.h).
 *
 * @param ctx Dispatch context (must not be NULL)
 * @param opts Command options (must not be NULL)
 * @return Error or NULL on success
 */
error_t cmd_add(const dotta_ctx_t *ctx, const cmd_add_options_t *opts);

/**
 * Spec-engine command specification for `dotta add`.
 *
 * Registered in main.c's static `dotta_commands[]`; defined in add.c beside the
 * post_parse and dispatch wrappers.
 */
extern const args_command_t spec_add;

#endif /* DOTTA_CMD_ADD_H */
