/**
 * stage.h - One ref's next commit, staged in memory
 *
 * The one way dotta turns a tree edit or a merge into a commit. Open a ref: its
 * head is the commit's first parent, and its tree the one every move is measured
 * from and the index's seed (stage_open); open its absence, a root's
 * (stage_orphan); or open it over a merge with another commit (stage_merge):
 * the head and that commit are the two parents, the opened tree is still the
 * head's, and the index is seeded from Git's three-way merge of the two trees
 * over their merge base, each name the merge could not compose held at its stages
 * until it is settled (stage_settle, stage_compose). Put and remove entries.
 * Commit: the index is written as a tree; a tree equal to the opened one is not
 * committed — no writer wants an empty commit, so none can make one — save a
 * merge's, whose second parent records the integration whatever its tree, and
 * which no conflict may stand in; otherwise one commit, the opened head its first
 * parent and a merge's other commit its second, its writer's action in its header,
 * written apart from its ref, and the ref written only from that head — under
 * the ref's own lock, which refuses the write where another writer got there
 * first. Four spellings of this answer lived in the tree before (a temp worktree,
 * an index primitive, a recursive treebuilder, the epoch's own mint), and every
 * one looked the parent up at commit time, so a tree built from one head could
 * be committed on top of another and discard its change; only one of the four
 * declined an empty commit. Both properties are the stage's, once.
 *
 * A writer says what it expects of the ref, and the open refuses the other state:
 * stage_open wants the ref (a profile the view listed, the branch a command
 * resolved) and is refused ERR_NOT_FOUND without it; stage_orphan wants its absence
 * (a profile being created, the epoch's mint, the machine's baseline) and is
 * refused ERR_EXISTS by its presence; stage_merge wants the ref as stage_open
 * does, and a commit the store holds. Whether a merge is owed is its caller's:
 * a commit the head already holds, or one holding the head, merges all the same,
 * its tree the one Git's merge gives. An orphan's stage stands on the empty tree
 * — Git's own, which every repository answers for without holding it — so every
 * reader of the opened tree sees a tree, and a ref that does not exist yet reads
 * as one with nothing in it. The expectation is checked once more where it matters,
 * at the commit's write: a head that moved, or a ref that appeared where the
 * open found none, reads as ERR_CONFLICT; a head deleted since is refused in
 * Git's words; and nothing is committed. A deletion is another writer's act as
 * a commit is, and the stage writes over neither.
 *
 * A put never removes another path. libgit2's add would, or would leave two:
 * `git_index_add` of `a/x` over blob `a` drops `a`, and of blob `a` over `a/x`
 * drops `a/x` — before libgit2 2.0 only by where `a` sorts, standing beside it
 * elsewhere, a tree written from the two keeping the directory alone
 * (lib/libgit2/src/libgit2/index.c has_file_name; libgit2#7160). So the stage
 * refuses both collisions itself, and no verb but four takes an entry away:
 * stage_remove the one it names, stage_settle a name's at and beneath it,
 * stage_compose a conflict's, the file it composed in their place, and
 * stage_read_tree every entry, a tree's in their place. Nor does a put or a removal
 * settle a name a merge left in conflict: libgit2's add replaces only the entry
 * of its own stage, setting the staged one beside the conflict's
 * (lib/libgit2/src/libgit2/index.c index_existing_and_best, index_insert), a
 * removal takes the staged entry alone, and the commit's tree write refuses a
 * conflict standing (tree.c git_tree__write_index). Paths are canonical tree
 * paths (no leading or trailing slash, no empty component): libgit2 refuses `..`,
 * `.` and `.git` components at the put — a verdict about the name, as a collision
 * is, so both are ERR_CONFLICT — and `a//b` at the tree write, but writes `/a`
 * as a tree with an empty-named component, so the stage checks the shape itself,
 * before libgit2 is asked.
 *
 * And a put of what the index already holds — the entry at its path, its id under
 * its mode, the two facts a tree records — is no put: the entry stands as it
 * stood, and the tree cache the index was read with beside it, so the commit's
 * tree write reuses every subtree no other edit touched. libgit2's add replaces
 * an entry with its twin as with any other and invalidates the subtrees above
 * it (lib/libgit2/src/libgit2/index.c git_index_add); Git's own add leaves an
 * unchanged entry standing (lib/git/read-cache.c add_to_index).
 *
 * That rule is askable before a byte is read, of the tree one writer intends
 * (stage_admission_t): the ref's own entries, and every blob the writer has
 * admitted since. stage_admit_blob and stage_admit_subtree are its two halves —
 * a blob at N leaves no room for a subtree at N or for anything beneath it, and
 * another blob at N replaces it — and a blob is recorded as it is admitted, so
 * a writer that chooses several names learns whether they can stand together
 * before it reads any of them. The put asks again, of the index it writes, and
 * is the authority there; an admission reserves nothing in the stage and is never
 * committed.
 *
 * Every entry names a blob the ODB holds by commit time: stage_put writes it,
 * stage_put_unwritten keeps its bytes and the commit's tree write writes them,
 * stage_put_blob trusts the caller (a restore's blob is looked up from a commit,
 * a merge's is the one its entry names already), and the tree write refuses an
 * id the ODB lacks. *By commit time* is the whole of the promise: the put itself
 * does not check, so an id whose object is not written yet is admitted and refused
 * only if the commit still lacks it. A writer that must decide before it writes
 * puts its bytes unwritten, the stage's to write at its commit — a restore's
 * reseal, made before its writer's preview (core/profiles.h profile_restore_file),
 * and a conflict's composed file (stage_compose) — so a stage freed first, a
 * dry run's, leaves the database as it found it. Bytes are stored as given — no
 * clean filter, no autocrlf, no filemode config — the way apply writes them back;
 * the mode is the caller's word.
 *
 * Nothing here touches HEAD, a working directory, or the repository's own index,
 * and neither an open nor an admission writes anything — the ref is resolved
 * and its tree read, an orphan's empty tree included — but a merge's open, which
 * writes the blobs Git's clean content merges compose as Git composes them
 * (lib/libgit2/src/libgit2/merge.c merge_conflict_invoke_driver). So a stage
 * freed before its first put leaves the repository as it found it, those blobs
 * aside, loose. A put admits its path before it writes a byte, so a refused put
 * writes nothing; one admitted writes its blob at once, where an unwritten put
 * writes its own only at the commit's tree write, and only while the index still
 * names it there. A stage freed after a put without a commit, or whose commit
 * was refused, leaves loose objects and no ref. A put whose blob write fails
 * leaves its entry at the null id, which the commit's tree write refuses, and
 * an entry it replaced is gone from the index: a writer abandons a stage whose
 * put failed, as one whose settle failed. One commit per stage: after it the
 * ref names the commit and the stage still describes the tree it opened on, so
 * a second commit is refused by the head check — a writer with more to write
 * opens another.
 *
 * A merge is Git's, under three options of the stage's own, whatever the
 * configuration says: no rename paired — dotta has no rename verb, so a pairing
 * could only read a hand's rename against a removal as a conflict nothing explains;
 * Git's text driver for a name both sides changed, never merge.default's — libgit2
 * reads it only where the options name none (lib/libgit2/src/libgit2/merge.c
 * merge_normalize_opts), and its union is the union favor (merge_driver.c
 * git_merge_driver__union); and no favor, ever: a conflict is its caller's to
 * settle — from a tree (stage_settle), or its three files composed under a favor
 * (stage_compose), each at its caller's word — never the merge's. And the index
 * Git answers is kept to the rule every put keeps. libgit2 pairs a file one side
 * holds with the directory the other holds at its name only where the first entry
 * either side moved after the name lies beneath it and was added or changed
 * (merge.c merge_diff_detect_df_conflict), and stages both everywhere else, its
 * index asking no collision as it fills (index.c git_index__fill), a tree written
 * from the two keeping the directory and losing the file (tree.c write_tree).
 * So an entry Git staged with an entry beneath it is set at its side's stage:
 * the conflict a pair libgit2 finds is. Nor is a seal ever composed: every seal
 * holds a NUL in its header (crypto/cipher.h), so Git reads each as binary
 * (merge_file.c merge_file__is_binary), and its binary merge takes a side whole
 * under ours' or theirs' favor and leaves the conflict under any other
 * (merge_file__binary). Two answers stay Git's, stated: a merge attribute in
 * git's attributes files — the system's, the user's, the store's info/attributes
 * (attr.c attr_setup) — outranks the driver, and no option keeps it from the
 * merge (merge_driver.c merge_driver_name_for_path), so a name it matches merges
 * by its driver, a union composing two plaintexts, both standing in the merge's
 * parents; and two heads with several best common ancestors — a criss-cross,
 * which two remotes swapped by `dotta remote set-url` reach — merge over the
 * first of them (merge.c git_merge_base), so a name two earlier merges settled
 * apart takes one of the two settles in silence, both standing in the history.
 *
 * Layer: sys/. The module knows libgit2 and sys/gitops' signature, its object
 * writer, its ref writer and its merge base, nothing of mounts, content or dotta's
 * vocabulary: a commit's action is the word its writer hands, carried as it is.
 * Called by the commands that write a branch's internal files (bootstrap, ignore),
 * by a profile's draft — every claim writer's: add's, remove's, revert's and
 * update's (core/profiles.h profile_draft_t), and a profile's merge
 * (profile_draft_merge) — by core/metadata's sheet writer, by core/ignore — a
 * .dottaignore put onto the stage its edit opened, and the machine's baseline
 * seeded on a stage of its own — and by infra/epoch's mint; a profile's draft
 * alone creates an admission, for add.
 */

#ifndef DOTTA_STAGE_H
#define DOTTA_STAGE_H

#include <git2.h>
#include <stdbool.h>
#include <stddef.h>
#include <types.h>

/**
 * A stage: one ref, its head at open — and a merge's other commit — and the tree
 * being made for it (opaque)
 */
typedef struct stage stage_t;

/**
 * Open a ref that exists: the head's tree in a private index, the head as the
 * parent-to-be
 *
 * A ref that is absent is refused (ERR_NOT_FOUND): the writer expected it there.
 * A ref that names no commit — a tree or a tag a hand put there — or one that
 * cannot be read is refused as every reader of a head refuses it (sys/gitops.h
 * gitops_reference_commit). `refname` is a full reference name
 * (refs/heads/<profile>, refs/dotta/epoch) and is copied.
 *
 * @param repo Repository (must not be NULL; borrowed for the stage's lifetime)
 * @param refname Full reference name (must not be NULL)
 * @param out Stage (must not be NULL; freed with stage_free)
 * @return Error or NULL on success
 */
error_t stage_open(git_repository *repo, const char *refname, stage_t **out);

/**
 * Open a ref that does not exist: the empty tree in a private index, and no parent
 * — the commit will be a root
 *
 * A ref that is present is refused (ERR_EXISTS): the writer expected to create
 * it. One that cannot be read is an error in Git's words, and so is a packed-refs
 * that will not parse: the absence is proven on a fresh read of the store
 * (sys/gitops.h gitops_reference_find), and the root commit's write decides the
 * name free again, under the ref's lock (stage_commit). `refname` is copied.
 *
 * @param repo Repository (must not be NULL; borrowed for the stage's lifetime)
 * @param refname Full reference name (must not be NULL)
 * @param out Stage (must not be NULL; freed with stage_free)
 * @return Error or NULL on success
 */
error_t stage_orphan(git_repository *repo, const char *refname, stage_t **out);

/**
 * Open a ref that exists over a merge with another commit: the head the first
 * parent, `theirs` the second, and the index Git's three-way merge of their trees
 * over their merge base
 *
 * The ref is read and refused as stage_open reads it, and `refname` copied.
 * `theirs` is any commit the store holds: one it lacks, or an object that is no
 * commit, is refused in Git's words. The merge base is the first of the two heads'
 * best common ancestors (sys/gitops.h gitops_find_merge_base), and two histories
 * that share no commit merge over Git's empty tree, as git merges unrelated
 * histories. Each name the merge could not compose stands at its stages until
 * it is settled — the merge base's entry there, ours' and theirs', each where
 * that side holds an entry (stage_conflicts), an entry Git staged with an entry
 * beneath it among them, at its side's stage (the header) — and every other name
 * stands as Git composed or took it. The opened tree is the head's (stage_tree):
 * what the merge brings is measured from it, and an admission is seeded from
 * it. The open writes the blobs Git's clean content merges compose, and nothing
 * else (the header).
 *
 * Reader: core/profiles.c profile_draft_merge.
 *
 * @param repo Repository (must not be NULL; borrowed for the stage's lifetime)
 * @param refname Full reference name (must not be NULL)
 * @param theirs The commit merged into the head (must not be NULL)
 * @param out Stage (must not be NULL; freed with stage_free)
 * @return Error or NULL on success
 */
error_t stage_merge(
    git_repository *repo,
    const char *refname,
    const git_oid *theirs,
    stage_t **out
);

/**
 * The head the stage opened at, by its id: its commit's first parent — over a
 * merge's stage, ours; NULL for an orphan's stage, which opened at Git's empty
 * tree and commits a root
 *
 * Reader: core/profiles.c profile_draft_seed, the commit a draft's base names
 * over every failure it words. Borrowed; valid until stage_free.
 *
 * @param st Stage (must not be NULL)
 * @return The head's id, or NULL
 */
const git_oid *stage_head(const stage_t *st);

/**
 * The tree the stage opened at — the ref's own bytes at open
 *
 * Over a merge's stage, the head's, whatever the merge composed: what the merge
 * brings is measured from it.
 *
 * Readers: the base of a profile's draft (core/profiles.c profile_draft_seed),
 * whose claims remove's arguments are matched against, of which a restore and
 * revert's preview read the branch as it stood — its view, and every claim it
 * holds — update a capture's prior, and add its view and its prior; the file an
 * edit session opens on (cmds/ignore.c ignore_edit, ignore_modify, cmds/bootstrap.c
 * bootstrap_edit), read from the tree the session commits on; and the tree a
 * merge settles a name from for ours — its sheet's own name (core/profiles.c
 * profile_merge_tree), a name theirs changed the executable bit of alone
 * (profile_merge_name), and a content conflict kept whole for ours
 * (profile_merge_settle); and the tree the sheet's own name is settled back from
 * past a commit's whole tree read (profile_restore_tree). Never NULL: an orphan's
 * stage stands on the empty tree, and a profile's draft — the one reader that
 * opens one, for add — reads it as a profile with nothing in it yet, no entry
 * and no sheet. Borrowed; valid until stage_free.
 *
 * @param st Stage (must not be NULL)
 * @return The opened tree
 */
const git_tree *stage_tree(const stage_t *st);

/**
 * The tree of the commit a merge's stage merged into the head — theirs; NULL
 * over no merge
 *
 * Readers: core/profiles.c profile_draft_merge, the profile at theirs; and the
 * tree a merge settles a name from for theirs (stage_settle) — a name ours changed
 * the executable bit of alone (profile_merge_name), and a content conflict kept
 * whole for theirs (profile_merge_settle). Borrowed; valid until stage_free.
 *
 * @param st Stage (must not be NULL)
 * @return Theirs' tree, or NULL
 */
const git_tree *stage_theirs(const stage_t *st);

/**
 * The tree a merge's stage merged over: its two heads' merge base's, or Git's
 * empty tree where they share no commit; NULL over no merge
 *
 * Reader: core/profiles.c profile_draft_merge, the profile at the merge base.
 * Borrowed; valid until stage_free.
 *
 * @param st Stage (must not be NULL)
 * @return The merge base's tree, or NULL
 */
const git_tree *stage_merge_base(const stage_t *st);

/**
 * The tree one writer intends: the ref's own entries, and every blob admitted
 * since (opaque)
 *
 * A writer that chooses several names — add, whose arguments and walk can reach
 * one place twice through a link — asks here before it reads a byte for any of
 * them. A blob is recorded as it is admitted, so the next question is asked of
 * a tree that already holds it: that is the whole of what makes a set admissible
 * rather than each name on its own. A subtree records nothing. The tree holds
 * no directory claim, and a writer that keeps one (the sheet, core/metadata.h)
 * asks its own document about a blob chosen above it.
 *
 * Seeded from the tree the stage opened at — Git's empty tree for an orphan's,
 * read and never written (stage_orphan), and the head's for a merge's — and never
 * from the stage's index: what a merge composed, and the stage's puts and removals,
 * made before the admission or after, move no answer it gives.
 *
 * An index and never a stage: ownerless, as the stage's own is, so libgit2 skips
 * the entry's object check (index.c index_insert), and every admitted entry names
 * the null id. Nothing here writes an object, moves a ref or can be committed:
 * an admission that is freed leaves the repository as it found it.
 */
typedef struct stage_admission stage_admission_t;

/**
 * An admission over the tree the stage opened at
 *
 * @param st Stage (must not be NULL; read by the call, not borrowed — the admission
 *           holds its own entries and may outlive it)
 * @param out Admission (must not be NULL; freed with stage_admission_free)
 * @return Error or NULL on success
 */
error_t stage_admission_create(const stage_t *st, stage_admission_t **out);

/**
 * Can a blob stand at this path, beside every name admitted before it? Recorded
 * when it can
 *
 * What stage_put_blob refuses before it adds an entry, asked of the admission
 * so a writer can find out before it reads a file's bytes:
 *   - the tree-path shape, which libgit2 would reject later with a worse message
 *     (ERR_INVALID_ARG);
 *   - a proper prefix that names an entry — a file, or a submodule, where a
 *     directory is needed;
 *   - an entry beneath the path — a directory where the file goes;
 *   - a name Git will not hold at all — `.git` as a component, in every spelling
 *     libgit2 protects — which is libgit2's own rule, asked through the add the
 *     put makes (sys/stage.c stage_put_entry).
 * The last three are ERR_CONFLICT: a verdict about the name, which a caller that
 * walks skips (add's walk reads it, through core/profiles.h profile_admit) and
 * a caller that was named refuses. An entry at the path itself is the upsert
 * every writer wants, and is admitted.
 *
 * The mode is not asked. libgit2 validates a path with mode 0 whatever the entry
 * carries (index.c index_entry_dup passes no stat), so nothing a mode could change
 * is reachable through this admission or the put.
 *
 * Reader: a profile's admission of a blob (core/profiles.c profile_admit), for
 * add's walk and its argument arm, before either lists a name. A profile's restore
 * deliberately does not read it (core/profiles.c profile_restore_file) — it holds
 * the entry, an id or a reseal's bytes, and the mode, so it puts the entry itself
 * before its writer's preview and needs the actual index operation's refusal
 * there, not a question about it.
 *
 * @param adm Admission (must not be NULL)
 * @param path Storage path (must not be NULL)
 * @return Error naming the obstruction, or NULL when the blob stands, recorded
 */
error_t stage_admit_blob(stage_admission_t *adm, const char *path);

/**
 * Can a subtree stand at this path — the shape, and the one collision?
 *
 * The other half of the index's file/directory rule, for the caller that has no
 * put to make: dotta's empty directories live in the sheet alone (core/metadata.h),
 * so a profile can claim a directory the tree holds no entry for. An entry at
 * the path, or at any proper prefix of it — a blob, the ref's own or one admitted
 * since, or a gitlink the ref holds — leaves no room for entries beneath it,
 * nor for a claim about the directory itself, and the refusal names it a file
 * or a submodule. Entries beneath the path are the subtree already standing,
 * and are admitted.
 *
 * Nothing is recorded, which is what the const says: the tree holds no directory
 * claim, so a subtree admitted here moves no answer this admission gives. A blob
 * chosen above it later is the claiming document's to refuse: a profile's draft
 * claims the directory in the sheet it carries as it admits it (core/profiles.h
 * profile_admit). libgit2's own path rule is not asked here: a claim needs no
 * entry, and a blob beneath a name Git will not hold is refused at its own
 * admission.
 *
 * Reader: a profile's admission of a directory (core/profiles.c profile_admit),
 * for add's walk and its argument arm, before either lists a directory.
 *
 * @param adm Admission (must not be NULL)
 * @param path Storage path (must not be NULL)
 * @return Error naming the collision, or NULL when a subtree may stand there
 */
error_t stage_admit_subtree(const stage_admission_t *adm, const char *path);

/**
 * Free the admission
 *
 * Safe with NULL. Nothing in the repository is touched: an admission never wrote
 * anything.
 *
 * @param adm Admission (can be NULL)
 */
void stage_admission_free(stage_admission_t *adm);

/**
 * The entry at `path`, admitted, then its blob from bytes
 *
 * `mode` is the caller's — a capture's own stat mapped where it was taken, never
 * a re-stat here — and one of GIT_FILEMODE_BLOB, GIT_FILEMODE_BLOB_EXECUTABLE
 * or GIT_FILEMODE_LINK; a link's bytes are its target. An entry already at the
 * path is replaced. A file where a directory is needed, a directory where the
 * file goes, or a name Git will not hold, is refused (ERR_CONFLICT) and the index
 * is unchanged; a mode or a path shape outside the contract is refused
 * (ERR_INVALID_ARG).
 *
 * Every refusal comes before a byte is written, and the blob is written once:
 * the entry is put under the null id first — the ownerless index asks for no
 * object (index.c index_insert) — then pointed at the blob the bytes became.
 * The blob is answered to the caller that asks, and only once the entry stands:
 * a refused put answers none, and wrote none. Reader: a profile's capture
 * (core/profiles.c profile_capture_file), whose claim carries the id to add's
 * and update's records — the id is their evidence of what the commit holds at
 * the name, where the branch, read after it, is another writer's to move — and
 * its put of an internal file (profile_put_internal_file), which asks for none.
 *
 * @param st Stage (must not be NULL)
 * @param path Tree path (must not be NULL; canonical, see the header)
 * @param data The bytes (may be NULL when size is 0)
 * @param size Byte count
 * @param mode The entry's filemode
 * @param out_blob The blob's id, written once the entry stands (optional, can
 *                 be NULL)
 * @return Error or NULL on success
 */
error_t stage_put(
    stage_t *st,
    const char *path,
    const void *data,
    size_t size,
    git_filemode_t mode,
    git_oid *out_blob
);

/**
 * The entry at `path` for a blob already in the ODB
 *
 * The same rules as stage_put over a blob the caller wrote or looked up; an id
 * the ODB lacks is refused at the tree write, not here. An entry the index already
 * holds as given is left as it stands (the header): a restore of what the head
 * holds moves nothing, and costs the commit's tree write no subtree.
 *
 * @param st Stage (must not be NULL)
 * @param path Tree path (must not be NULL; canonical, see the header)
 * @param blob The blob's id (must not be NULL)
 * @param mode The entry's filemode
 * @return Error or NULL on success
 */
error_t stage_put_blob(
    stage_t *st,
    const char *path,
    const git_oid *blob,
    git_filemode_t mode
);

/**
 * The entry at `path` for bytes whose blob the commit's tree write writes, and
 * nothing before it
 *
 * The same rules as stage_put, its entry put at the id the bytes hash to
 * (git_odb_hash) and the bytes kept, the stage's copy: so a writer that decides
 * before it writes — a preview, a hook or a prompt between — leaves the database
 * as it found it where the stage is freed first. The commit writes each kept
 * blob the index still names at its path, before its tree (stage_commit); one a
 * later put or removal there displaced is never written. A refused put keeps
 * nothing, and neither does an entry the index already holds as given (the header):
 * its blob is the store's, or one an earlier put kept.
 *
 * Readers: core/profiles.c profile_restore_file, a seal restored under another
 * name than it was made under; and stage_compose, the file it composes.
 *
 * @param st Stage (must not be NULL)
 * @param path Tree path (must not be NULL; canonical, see the header)
 * @param data The bytes (may be NULL when size is 0)
 * @param size Byte count
 * @param mode The entry's filemode
 * @return Error or NULL on success
 */
error_t stage_put_unwritten(
    stage_t *st,
    const char *path,
    const void *data,
    size_t size,
    git_filemode_t mode
);

/**
 * Remove the entry at `path`
 *
 * A path the stage lacks is an error (ERR_NOT_FOUND): the caller's model of the
 * tree is wrong, and the mismatch surfaces instead of silently no-op'ing.
 *
 * @param st Stage (must not be NULL)
 * @param path Tree path (must not be NULL)
 * @return Error or NULL on success
 */
error_t stage_remove(stage_t *st, const char *path);

/**
 * The names a merge left in conflict, in path order, each once
 *
 * A name both sides moved apart that Git could not compose — two edits of one
 * blob, an edit beside a deletion, a blob beside a directory, wherever the merge
 * left the two (stage_merge) — held at its stages: the merge base's entry there,
 * ours' and theirs', each where that side holds an entry. The iterator steps
 * past a name's stages at once (lib/libgit2/src/libgit2/index.c
 * git_index_conflict_next), and the index is sorted, so each name comes once
 * and in order, byte by byte as strcmp reads it. None over no merge, and none
 * once each is settled. Nothing is written.
 *
 * Reader: core/profiles.c profile_merge_tree, each name composed by a rule or
 * noted as a content conflict.
 *
 * @param st Stage (must not be NULL)
 * @param arena The arena the names live in (must not be NULL)
 * @param out The names (must not be NULL; written on success alone)
 * @return Error or NULL on success
 */
error_t stage_conflicts(const stage_t *st, arena_t *arena, string_array_t *out);

/**
 * A name settled from a tree: what `tree` holds at and beneath `path`, in place
 * of whatever the index holds there
 *
 * The index's entries at the name and beneath it go, at every stage — a conflict's
 * among them — and the tree's take their place: a blob at the name, a subtree's
 * blobs beneath it, or nothing where the tree holds nothing at the name. So a
 * blob beside a directory settles whole either way, and a name Git composed or
 * took cleanly is settled as one in conflict is; and what stood goes first, the
 * tree cache along the name with it, whatever the settle puts back
 * (lib/libgit2/src/libgit2/index.c index_remove_entry), so the commit's tree
 * write rebuilds every tree above the name. Each entry is put as every entry is
 * (stage_put), so a gitlink's is refused, its mode the tree's as libgit2 reads
 * one — a hand's 100664 Git's regular 100644 (tree.c git_tree_entry_filemode);
 * the blobs are the tree's, held already, so a settle writes nothing. In path
 * order a name precedes everything beneath it, so a name's settle and the settles
 * beneath it, made in that order from one tree, leave what the tree holds there;
 * made from two, the one beneath says what stands at its own name, and is refused
 * as any put is where the one above put a blob in its way. A settle that fails
 * leaves the name half settled: a writer abandons the stage.
 *
 * Readers: core/profiles.c profile_merge_tree, the sheet's own name from the
 * opened tree, the base's; profile_merge_name, a name one side changed the
 * executable bit of alone, from the other side; profile_merge_settle, a content
 * conflict kept whole, from its side; and profile_restore_tree, the sheet's own
 * name from the opened tree, past a commit's whole tree read.
 *
 * @param st Stage (must not be NULL)
 * @param path Tree path (must not be NULL; canonical, see the header)
 * @param tree The tree to settle the name from (must not be NULL; one the stage's
 *             repository holds — the opened tree, theirs, or any other)
 * @return Error or NULL on success
 */
error_t stage_settle(stage_t *st, const char *path, const git_tree *tree);

/**
 * The index the commit's tree is written from becomes `tree`'s: every entry the
 * tree's, in place of whatever the index held, at every stage — a merge's conflicts
 * among them — and its cache the tree's
 *
 * One read of the whole tree (lib/libgit2/src/libgit2/index.c git_index_read_tree),
 * never a settle per name, which would put every entry again and leave the tree
 * write to rebuild each subtree: the write reuses every subtree no later edit
 * touches, and a commit of the tree untouched records the tree's own id. The
 * modes are the tree's as it spells them, read unchecked (index.c read_tree_cb):
 * one Git's tree writer refuses fails the write only where it rebuilds the tree
 * holding it (tree.c check_entry). The opened tree, the head and the parents
 * are unchanged, so the commit is measured from the head and made on it; an
 * unwritten put the tree does not name at its path is displaced, its bytes never
 * written (stage_put_unwritten). Nothing is written.
 *
 * Reader: core/profiles.c profile_restore_tree.
 *
 * @param st Stage (must not be NULL)
 * @param tree The tree read (must not be NULL; one the stage's repository holds)
 * @return Error or NULL on success: a tree that will not read whole
 */
error_t stage_read_tree(stage_t *st, const git_tree *tree);

/**
 * A name left in conflict composed: Git's text merge of the three files the
 * conflict holds at `path`, `favor` saying what stands where both sides changed,
 * in place of the conflict — or none composed, and the conflict as it stood
 *
 * Git's text driver asked of one name (lib/git/merge-ll.c ll_xdl_merge; libgit2's
 * git_merge_file_from_index). A change one side made stands, whichever side's;
 * where both changed — a run of the two sides' changes that touch — ours' lines
 * stand or theirs', by the favor, and under the union ours' then theirs', none
 * dropped, so a line one side removed beside a line the other added returns.
 * Two files added apart, no merge base under them, are one such run: a side's
 * favor gives its file whole. So it does where Git reads a version as binary —
 * a NUL in its first 8,000 bytes — which has no lines
 * (lib/libgit2/src/libgit2/merge_file.c merge_file__binary). The file is staged
 * under Git's filemode for the three (lib/libgit2/src/libgit2/merge.h
 * git_merge_file__best_mode): the one a side moved, of two files added apart
 * the executable one where either is, and a binary one's its side's; and its
 * bytes are the commit's to write (stage_put_unwritten). Which name is composed,
 * and by which favor, is its caller's. No attribute is asked: a name one keeps
 * from every merge (-merge, binary) composes by its lines as any other does,
 * where git's own favor takes the side's file whole (lib/git/merge-ll.c ll_merge,
 * ll_binary_merge).
 *
 * None is composed, and nothing moves, where a version is no regular file: a
 * side holding nothing there, a link or a gitlink on one, and either at the merge
 * base, where a link's target, read as lines, is text a side's file can hold
 * whole and so seem unchanged. Nor where Git composes none under the favor: a
 * binary version under the union, and two changes that touch under no favor.
 * Nor where no conflict stands at the name, a settle above it having taken its
 * stages.
 *
 * Readers: core/profiles.c profile_merge_name, the profile's .dottaignore, by
 * the union: one it does not compose is the content conflict it is; and
 * profile_merge_settle, a content conflict by the favor of its side, where no
 * path names it: one that does not compose is that side's whole name.
 *
 * @param st Stage (must not be NULL)
 * @param path Tree path (must not be NULL)
 * @param favor What stands where both sides changed
 * @param out_blob The id of the file composed; Git's null id where none was (must
 *                 not be NULL)
 * @return Error or NULL on success: a version that will not read, in Git's words
 */
error_t stage_compose(
    stage_t *st,
    const char *path,
    git_merge_file_favor_t favor,
    git_oid *out_blob
);

/**
 * What the tree the commit would record holds at one name, by value — as
 * core/profiles.h profile_held_t is a profile's, so no index entry outlives the
 * call that read it
 */
typedef struct {
    git_object_t type;          /* Git's type for its mode; GIT_OBJECT_INVALID where none stands */
    git_oid oid;                /* A blob's id, or a gitlink's commit; zero where none stands */
    git_filemode_t filemode;    /* The mode word the tree would record; 0 where none stands */
} stage_held_t;

/**
 * What the tree the commit would record holds at `path`: a blob — bytes, an
 * executable, a link — or a gitlink, by its type, its id and its mode word; none
 * where nothing stands at the name, where a subtree does, or where only a
 * conflict's stages do
 *
 * The twin of stage_holds_beneath, asked at the name itself of the same tree —
 * the one the puts and removals so far leave, a merge's settles and composed
 * files among them — by one lookup in the index's own map
 * (lib/libgit2/src/libgit2/index.c git_index_get_bypath), which finds an entry
 * or none and fails no other way. The lookup is at stage 0, the staged entry's:
 * a conflict's stages are no tree's, so a name a merge left in conflict holds
 * none until it is settled, while its twin, the put's search, counts them beneath
 * a name. Its type is read as libgit2 reads a tree entry's (tree.c
 * git_tree_entry_type), off the mode word the index holds — so a blob a hand's
 * tree spells 100664 is a blob, as stage_changes reads one — and none is said
 * by the type, never by a mode word, which a hand's tree can spell 0 (tree.c
 * parse_mode). Nothing is written.
 *
 * Readers: core/profiles.c profile_merge_file, the blob a file's claim stands
 * with, and profile_merge_contradicted, a blob at a rung of a directory claim's
 * name, and profile_restore_directory, an entry at the name a directory restores
 * or at a rung above it; core/metadata.c metadata_save_to_stage, the sheet a
 * sheet claiming nothing takes, where one stands; and stage_compose, the id of
 * the file it composed.
 *
 * @param st Stage (must not be NULL)
 * @param path Tree path (must not be NULL)
 * @return What stands at the name, by value: one lookup, which cannot fail
 */
stage_held_t stage_holds(const stage_t *st, const char *path);

/**
 * Whether the tree the commit would record holds anything beneath `path`: an
 * entry the name and a separator begin, at any depth
 *
 * The question every put asks before it adds an entry — a directory where the
 * file goes — and a merge's open asks of each entry Git staged, here asked of
 * the tree the puts and removals so far leave, by the one search all three make,
 * so this answer, the put's refusal and the merge's conflict cannot part. An
 * entry at the name itself is not beneath it — its twin, stage_holds, answers
 * what stands there — nor one at a sibling the name merely prefixes ("x.bak"
 * and "x0" beside "x"). A conflict's stages are entries to it: the search asks
 * every stage (lib/libgit2/src/libgit2/index.c git_index_find_prefix), so a name
 * a merge left in conflict stands beneath until it is settled. Nothing is written.
 *
 * Reader: core/profiles.c profile_prune_ancestors, whether anything a tree can
 * hold stands beneath a derivation.
 *
 * @param st Stage (must not be NULL)
 * @param path Tree path (must not be NULL)
 * @param out Whether an entry stands beneath it (must not be NULL; written on
 *            success alone)
 * @return Error or NULL on success: a search of the tree that could not be made
 */
error_t stage_holds_beneath(const stage_t *st, const char *path, bool *out);

/**
 * Whether the commit would move the ref: over a merge always, and otherwise where
 * the puts and removals so far move the tree from the one the stage opened at
 *
 * stage_commit's question, asked without its write. A merge's second parent records
 * the integration whatever the tree, so a merge's stage has always moved. Over
 * one parent or none, libgit2 diffs the opened tree against the index through
 * two iterators, an entry unmodified where its id and its mode agree, and writes
 * no object (lib/libgit2/src/libgit2/diff_generate.c git_diff_tree_to_index,
 * maybe_modified — the arms that hash reach a workdir side alone). So a dry run
 * may ask it and leave the database as it found it, and an id put before its
 * object is written is compared by the id alone. An entry put back as the tree
 * holds it moves nothing; an orphan's stage is compared against the empty tree.
 * About 0.1 µs an entry. The comparison is stage_changes' too, which keeps the
 * entries, so over one parent the two cannot part, and over a merge they part
 * there alone; that it reads a type change as one entry moves no answer here.
 *
 * Reader: core/profiles.c profile_changed, the sheet's comparison beside it.
 *
 * @param st Stage (must not be NULL)
 * @param out Whether the commit would move the ref (must not be NULL; written
 *            on success alone)
 * @return Error or NULL on success: a tree the comparison could not read, which
 *         needs a store that changed beneath the stage
 */
error_t stage_changed(const stage_t *st, bool *out);

/**
 * One entry the puts and removals moved: its name, and what stood at it before
 * and after
 *
 * Each is Git's type for what stands at the name there: GIT_OBJECT_BLOB for a
 * blob of any mode its tree spells — bytes, an executable, a link — and
 * GIT_OBJECT_COMMIT for a gitlink; GIT_OBJECT_INVALID where nothing stands. Never
 * a tree: the comparison descends into every one.
 */
typedef struct {
    const char *path;       /* The entry's name */
    git_object_t before;    /* What stood at it in the tree the stage opened at */
    git_object_t after;     /* What stands at it in the tree the commit would record */
} stage_change_t;

/**
 * The entries the puts and removals moved, in path order: stage_changes' answer
 */
typedef struct {
    const stage_change_t *entries;
    size_t count;
} stage_changes_t;

/**
 * The entries the puts and removals so far move, each with what stood at it before
 * and after
 *
 * stage_changed's comparison with its entries kept, so over one parent the list
 * and the bool cannot part; over a merge, the entries the merge and the settles
 * since bring to the head, none where the merged tree is the head's, which the
 * bool calls moved all the same. A type change — a blob become a link, a gitlink
 * a blob — is one entry, where libgit2 would split it in two
 * (lib/libgit2/src/libgit2/diff_generate.c maybe_modified,
 * GIT_DIFF_INCLUDE_TYPECHANGE). Each type is read as libgit2 reads a tree entry's
 * (tree.c git_tree_entry_type), off the mode the comparison hands on as the tree
 * spelled it (iterator.c tree_iterator_set_current), so a blob a hand's tree
 * spells 100664 is a blob as the profile's walk reads it. In path order, byte
 * by byte as strcmp reads it: the index is ownerless, so case-sensitive, and
 * the comparison walks it and the tree — a tree as Git writes one, its names
 * sorted — in that order, re-sorting only an ignore-case index's deltas
 * (diff_generate.c git_diff_tree_to_index). Nothing is written, so a dry run
 * may ask it; an id put before its object is compared by the id alone.
 *
 * Reader: core/profiles.c profile_changes, the tree's half of a commit's changes.
 *
 * @param st Stage (must not be NULL)
 * @param arena The arena the entries and their names live in (must not be NULL)
 * @param out The entries (must not be NULL; written on success alone)
 * @return Error or NULL on success: a tree the comparison could not read, which
 *         needs a store that changed beneath the stage
 */
error_t stage_changes(const stage_t *st, arena_t *arena, stage_changes_t *out);

/**
 * The tree, and — when it differs from the opened one, or a merge records it —
 * one commit
 *
 * The blobs the unwritten puts kept are written first, each the index still names
 * at its path (stage_put_unwritten), a failure the commit's and nothing committed;
 * then the index is written as a tree, and a conflict a merge left standing refuses
 * the write in Git's words (lib/libgit2/src/libgit2/tree.c git_tree__write_index),
 * nothing committed. A tree equal to the opened one is not committed — nothing
 * moves, and the commit answered is Git's null id — save a merge's, whose second
 * parent records the integration whatever its tree. Otherwise one commit with
 * the opened head as its first parent (a root for an orphan's stage), a merge's
 * other commit as its second, and the action in its header (sys/gitops.h
 * gitops_create_commit), written apart from the ref, then the ref written to it
 * only from what the open read (gitops_write_reference): a head that moved, or
 * a ref that appeared, reads as ERR_CONFLICT naming the ref; a head deleted since,
 * and every other refusal of the write, in Git's words; each says nothing was
 * committed, and the object stays loose. The reflog line is "dotta <action>:
 * <summary>", the action the header's and the summary the commit's, a root's
 * and a merge's alike (gitops_write_reference).
 *
 * The commit is answered to the caller that asks, and only once its ref names
 * it: the id the object was written under, never the ref read again, which another
 * writer may move the moment the write lets its lock go.
 *
 * @param st Stage (must not be NULL)
 * @param message Commit message (must not be NULL)
 * @param action The word its writer names the commit's action by, in its header
 *               and its reflog line (must not be NULL: every commit a stage writes
 *               names one; the words are infra/commit.h commit_action_word's)
 * @param out_commit The commit made; Git's null id where none was — the tree
 *                   the opened one, or a refusal — so a caller that must say
 *                   "nothing changed", and cannot know before staging, reads it
 *                   here (optional, can be NULL)
 * @return Error or NULL on success
 */
error_t stage_commit(
    stage_t *st,
    const char *message,
    const char *action,
    git_oid *out_commit
);

/**
 * Free the stage
 *
 * Safe with NULL. Nothing in the repository is undone: what was committed stands,
 * what was not is loose objects, and the bytes an unwritten put kept for a commit
 * that never came go unwritten.
 *
 * @param st Stage (can be NULL)
 */
void stage_free(stage_t *st);

#endif /* DOTTA_STAGE_H */
