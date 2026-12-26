/**
 * workspace.c - Workspace abstraction implementation
 *
 * The join of the view (Git), the record (the store's dotta.db) and the filesystem.
 * Detects and categorizes divergence to prevent data loss and enable safe
 * operations.
 *
 * The expected side is computed, never stored: every load builds the manifest
 * (core/manifest.h) from the enabled profiles, each at a revision of its branch
 * — both kinds, one row per path, precedence resolved — so an external commit,
 * a pull, a revert or a scope change is simply in the next view. Nothing repairs
 * a cache because there is none. The record dotta keeps of each path (the
 * path_records table: what it deployed or observed there, when, with what stat)
 * is loaded beside the view and paired with it by path. It is dotta's own and
 * nothing repairs it either: the analyses read it as the base of every three-way
 * question, and as how far an earlier load read disk and the branch's history,
 * to read on from there (core/state.h state_record_t's reads). Its writers here
 * (the load's flush, workspace_anchor, workspace_learn) write it only on disk's
 * word — a live look there, or the run's own write: the claim its write landed,
 * save the mode of a directory a run could not narrow back (core/deploy.h
 * deploy_working_mode, stated) — and on its branch's: a blob the history held
 * at the name, or the head it was read to with nothing found that changes the
 * record. Each writes a record whole and publishes it: the item at the path holds
 * the record the store holds, and the one it held before is never written. A
 * record whose path the view lacks is an orphan, and the orphan analysis asks
 * its profile's history — the only authority that knows — why it is one.
 *
 * Each path the join holds is an item (core/workspace.h workspace_item_t): one
 * per active path and one per record the view lacks, made at the partition with
 * the record at its path paired onto it, before anything is looked at. The
 * filesystem side is looked at once, into the item (workspace_look), which notes
 * the squatters it finds as it goes. One walk takes the looks, over every row
 * and every record in path order, a parent before every path beneath it: each
 * row analyzed as its kind asks, each record looked at for the phases after it
 * — and measured where it is dotta's own node above a row, for the class every
 * path beneath it reads. Every phase after a look reads the item rather than
 * looking again. The entries index holds the items whose look found their claim's
 * kind, the orphan analysis measures the copy off the item's own stat, or reads
 * the fault the look wrote where it failed, the scan's roots take their kind
 * and identity off the directory item's look. So no two phases can disagree about
 * what stands somewhere, and the load's cost is one look per active path and
 * per orphan record. The one look taken after the join is the untracked walk's,
 * at a child no claim settles — the one path the load holds no fact about at all.
 */

#include "core/workspace.h"

#include <config.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "base/arena.h"
#include "base/error.h"
#include "base/path.h"
#include "core/ignore.h"
#include "core/manifest.h"
#include "core/metadata.h"
#include "core/policy.h"
#include "core/profiles.h"
#include "infra/compare.h"
#include "infra/content.h"
#include "infra/label.h"
#include "sys/filesystem.h"
#include "sys/gitops.h"
#include "sys/history.h"

/**
 * Workspace structure
 *
 * Holds the view, the record and the divergence analysis over both, joined in
 * the items: one per active path and one per record the view lacks, each with
 * its sources, its look and its verdict (workspace_item_t).
 */
struct workspace {
    git_repository *repo;                        /* Borrowed reference */
    arena_t *arena;                              /* Borrowed; backs every workspace-lifetime string */

    /* The view: every enabled profile at a revision of its branch, built at
     * dispatch and borrowed here — the run's, ctx->run.manifest, at the revisions
     * the line names; rows and index alike are the command arena's, and nothing
     * frees a view. Rows are read-only for the whole run — the record a writer
     * patches is the one its item holds (workspace_item_t), never a row. The
     * view's own index answers the scan at each child it lists (workspace_scan):
     * a path is one row, and each asks row->type for the kind it wants. A reader
     * outside the module asks for the path's item instead, which carries its
     * row (workspace_find). */
    const manifest_t *manifest;                  /* Borrowed */

    /* The active items: one per row of the view, the directories and then the
     * files, each in strcmp order (workspace_kind_order) — each half the order
     * the partition walks the record's read beside (workspace_partition) and
     * the join's walk merges with the orphans in (workspace_load), the one a
     * path is found by (workspace_find) and the paths beneath one
     * (workspace_active_beneath), and the one they are lent in, whole and by
     * kind (workspace_active, workspace_directories, workspace_files). Pointers
     * into one arena block, never moved. Never NULL (workspace_partition). */
    workspace_item_t **active;                   /* Arena; active[0 .. dir_count) the directories */
    size_t dir_count;                            /* The directory items */
    size_t file_count;                           /* The file items, active[dir_count ..] */

    /* The orphan items: the records whose path the view lacks, in the snapshot's
     * strcmp order, which the join's walk, the release's walk back over them
     * (workspace_analyze_orphans) and their searches (workspace_find_item,
     * workspace_items_beneath) rest on. No row names an orphan's path, so neither
     * an ownership event nor a learning reaches one: the orphan analysis asks
     * each one's profile's history why it is here, and the one write an orphan
     * takes is the head that history was read to (workspace_flush). Each is looked
     * at by the join on every load (workspace_load), and no reader is lent one
     * the load did not analyze: the diverged items list, and a path finds, the
     * analyzed prefix and no other, which is every orphan or none (workspace_list,
     * workspace_find). Never NULL (workspace_partition). */
    workspace_item_t **orphans;                  /* Arena; singles, never moved */
    size_t orphan_count;                         /* Number of orphans */
    size_t analyzed_count;                       /* orphans[0 .. analyzed_count): the ones the load analyzed */

    /* The record's handle: the store's database, borrowed from the caller
     * (workspace_load). Read once at the partition — the record, which the items
     * hold — then written through by the three writers (the load's own flush,
     * last, and workspace_anchor and workspace_learn after it), each publishing
     * the record the store then holds. */
    state_t *state;                              /* The record's handle (borrowed from caller) */

    /* Content cache for encrypted blob reads during divergence analysis */
    content_cache_t *content_cache;              /* Borrowed */

    /* The diverged items: every item the analyses left with something to say,
     * derived once every verdict is in (workspace_list), then the scan's
     * discoveries — the arena's, beside the items it lists, grown where each is
     * noted (workspace_note_diverged). */
    const workspace_item_t **diverged;           /* Arena; active, analyzed orphans, discoveries */
    size_t diverged_count;
    size_t diverged_capacity;

    /* The squatted directories: every path a claim names as a directory that
     * the load's look found occupied by anything else, every path where dotta's
     * own file or link stands with a row beneath it, and every path it looked
     * at where a link stands with an orphan beneath it, with the claim. Noted
     * by the look that found one and asked before every look after it, which
     * keeps the answer on the item it withholds the look from (workspace_look,
     * workspace_squatter_above); asked at an item's own path for the orphans
     * its note displaces (workspace_squatted, workspace_displaced_orphans); paths
     * borrowed from the rows and the records. Items point into it, so it is never
     * grown. Almost always empty, which is what makes every ask free. */
    workspace_squatted_t *squatted;              /* Arena; sized by the partition, never grown */
    size_t squatted_count;

    /* The entries: every item whose look found its claim's kind standing at its
     * key — an active item at its row's, an orphan at its record's — by the (dev,
     * ino) that look found: the load's one look at the disk by identity, for
     * the two verbs that act on an entry through a string: cleanup's unlink (the
     * orphan analysis's guard) and the scan's offer (the leaf probe). Sorted by
     * identity; built by workspace_index_entries only on a load one of the two
     * may ask in, else NULL and none. */
    const workspace_item_t **entries;            /* Arena; sorted by (dev, ino) */
    size_t entry_count;
};

/**
 * The active items' order: the directories, then the files, each in strcmp order
 *
 * The split is the directory items and the file items every kind-specific reader
 * walks (workspace_directories, workspace_files), deploy's directories before
 * its files. strcmp within each puts a parent before everything beneath it, a
 * parent's path being a prefix of its child's: it is deploy's parent-before-child
 * walk within each kind; the record's own read order (core/state.h state_records),
 * so the partition pairs each record with its item by one walk of the read beside
 * both halves (workspace_partition); the order of each half the join's walk merges
 * with the orphans, a parent before every path beneath it whichever kind
 * (workspace_load); what the untracked scan's registration reads for the tie
 * among one profile's rows standing at one directory; and the one each kind's
 * searches rest on (workspace_find_item, workspace_items_beneath). The view holds
 * one row per path, so the order is total.
 */
static int workspace_kind_order(const void *a, const void *b) {
    const workspace_item_t *ia = *(const workspace_item_t *const *) a;
    const workspace_item_t *ib = *(const workspace_item_t *const *) b;

    if (ia->item_kind != ib->item_kind) {
        return ia->item_kind == PATH_KIND_DIRECTORY ? -1 : 1;
    }

    return strcmp(ia->filesystem_path, ib->filesystem_path);
}

/* bsearch's: a path against an item's (strcmp) — the order of every array it
 * searches: each kind's active items by workspace_kind_order, the orphans by
 * the snapshot's own (core/state.h state_records) */
static int workspace_path_order(const void *key, const void *elem) {
    const workspace_item_t *const *item = elem;

    return strcmp(key, (*item)->filesystem_path);
}

/* Does `a`'s path sort before `b`'s — or is there no `b`? The one comparison
 * the join's walk makes over its three heads, each in strcmp order
 * (workspace_load) */
static bool workspace_path_precedes(const workspace_item_t *a, const workspace_item_t *b) {
    return !b || strcmp(a->filesystem_path, b->filesystem_path) < 0;
}

/**
 * The item at a path in one sorted array — one kind's active items, or the orphans
 * — or NULL
 *
 * Three askers search the orphans, each to a bound of its own: workspace_find
 * to the analyzed prefix it lends, the scan's leaf guard to every record, analyzed
 * or not (workspace_scan), and the release's readdir to every orphan, the ladder
 * done and the bound not yet set (workspace_transient). No such array is ever
 * NULL (workspace_partition), so an empty one is searched as it stands.
 */
static workspace_item_t *workspace_find_item(
    workspace_item_t *const *items,
    size_t count,
    const char *path
) {
    workspace_item_t *const *found = bsearch(
        path, items, count, sizeof(*items), workspace_path_order
    );

    return found ? *found : NULL;
}

/**
 * The items of one sorted array — one kind's active items, or the orphans —
 * strictly beneath `path`
 *
 * The array is in strcmp order, so the keys beneath the path sort in one block
 * of it (base/path.h path_beneath_order), never "the items after the path": strcmp
 * puts a sibling the path merely prefixes ("d-x", "d.conf") between the path
 * and them. Two lower bounds find the block — workspace_find_item's search, asked
 * of the paths beneath a path rather than of the path: one past every key the
 * order puts before it, where it opens, and one past every key in it, where it
 * ends. An empty block is the answer that nothing lies beneath.
 *
 * Readers: workspace_look, over the orphans, of a path a link stands at — a row's
 * or a record's — whether a record beneath it would be looked at through the
 * link; workspace_active_beneath, over each kind's active items;
 * workspace_orphans_beneath, over the analyzed orphans, the block it lends.
 *
 * @param items One sorted array of the workspace's (never NULL:
 *              workspace_partition)
 * @param count Its items
 * @param path The directory asked about (must not be NULL)
 * @return The block, a sub-slice of `items`: valid as long as the array is
 */
static workspace_items_t workspace_items_beneath(
    workspace_item_t *const *items, size_t count, const char *path
) {
    const size_t len = strlen(path);
    size_t lo = 0;
    size_t hi = count;

    /* Past every key the order puts before the block */
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;

        if (path_beneath_order(items[mid]->filesystem_path, path, len) < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    const size_t first = lo;

    /* Then past every key in it: no key from its first on sorts before it, so
     * the first that is not beneath the path sorts past them all */
    hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;

        if (path_beneath_order(items[mid]->filesystem_path, path, len) == 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    return (workspace_items_t){
        .entries = (const workspace_item_t *const *) (items + first),
        .count = lo - first,
    };
}

/**
 * The ownership axis of a claim against a look
 *
 * The one compare for a row's claim (workspace_analyze_claim, both kinds) and a
 * record's (workspace_claims_left): the pair the claim resolves to on this host
 * (core/metadata.h metadata_ownership) against the node's, id to id.
 * DIVERGENCE_OWNERSHIP where the owner differs, or a group the claim names; NONE
 * where the node stands on the pair. Whether this run could chown does not enter:
 * the lstat needs no privilege, and a claim the disk contradicts is a fact about
 * the path whoever looks.
 *
 * A claim naming someone this host cannot resolve is the one input no move of
 * disk's can satisfy, so it is Git's to bring whatever the record says:
 * DIVERGENCE_OWNERSHIP, with DIVERGENCE_CLAIM_MOVED beside it. A record has no
 * Git side, so its reader keeps the axis alone.
 *
 * @param owner The claimed owner, or NULL
 * @param group The claimed group, or NULL
 * @param st The path's lstat (must not be NULL)
 * @return DIVERGENCE_OWNERSHIP — with DIVERGENCE_CLAIM_MOVED where the claim
 *         names someone this host cannot resolve — or DIVERGENCE_NONE
 */
static divergence_type_t workspace_compare_ownership(
    const char *owner,
    const char *group,
    const struct stat *st
) {
    /* The claim as this host's ids: its names, the invoker where it names no
     * owner, no change where it names no group. A name this host cannot resolve
     * is one no node here stands on — unknown is not expected — and one no move
     * of the user's could make disk stand on, since no uid here is it: Git's to
     * bring, so the route sends it to apply, which warns of the name, and never
     * to update, whose capture of disk would put this host's want of the name
     * in place of another machine's word. Which half did not resolve is the
     * landing's to say (core/deploy.c resolve_deployment_ownership), never a
     * look's. */
    uid_t uid;
    gid_t gid;
    if (metadata_ownership(owner, group, &uid, &gid) != METADATA_OWNERSHIP_RESOLVED) {
        return DIVERGENCE_OWNERSHIP | DIVERGENCE_CLAIM_MOVED;
    }

    /* Id to id, so an account this host knows by two names satisfies both and a
     * node's uid with no name compares as the number it is; a group the claim
     * does not name constrains nothing */
    return st->st_uid != uid || (gid != (gid_t) -1 && st->st_gid != gid)
           ? DIVERGENCE_OWNERSHIP
           : DIVERGENCE_NONE;
}

/**
 * The claims disk's side holds otherwise than the record
 *
 * core/workspace.h workspace_claims_moved's twin on the frame's other side: the
 * look against the record's claim, axis by axis, in the divergence's words. The
 * record's claim is the one dotta last saw the path stand on, or put there
 * (core/state.h state_record_t), so an axis answered here is one the user moved
 * since. Its mode is total for every kind that carries one, and a link is asked
 * none.
 *
 * @param record The record of the node the look found (must not be NULL)
 * @param st The path's lstat (must not be NULL)
 * @return DIVERGENCE_MODE and DIVERGENCE_OWNERSHIP, each where disk stands off it
 */
static divergence_type_t workspace_claims_left(
    const state_record_t *record, const struct stat *st
) {
    divergence_type_t left = DIVERGENCE_NONE;
    if (record->kind != FS_OCCUPANT_SYMLINK && (st->st_mode & 0777) != record->mode) {
        left |= DIVERGENCE_MODE;
    }
    left |= workspace_compare_ownership(record->owner, record->group, st) & DIVERGENCE_OWNERSHIP;
    return left;
}

/**
 * Class a failed look by whose remedy it is
 */
workspace_fault_t workspace_code_fault(error_code_t code) {
    switch (code) {
        case ERR_LOCKED:
            return WORKSPACE_FAULT_LOCKED;

        case ERR_PERMISSION:
            return WORKSPACE_FAULT_UNREADABLE;

        case ERR_INVALID_ARG:
        case ERR_NOT_FOUND:
        case ERR_EXISTS:
        case ERR_GIT:
        case ERR_FS:
        case ERR_STATE_INVALID:
        case ERR_CONFLICT:
        case ERR_VALIDATION:
        case ERR_MEMORY:
        case ERR_CRYPTO:
        case ERR_INTERNAL:
            return WORKSPACE_FAULT_UNVERIFIED;

        case OK:
            break;
    }

    /* A failed look has a code: OK, or a value no enumerator names, is its caller's
     * (base/error.h CHECK_ARG) */
    CHECK_ARG(false, "a failed look classed from no failure");
}

/**
 * Class a look's outcome by its error
 *
 * The class is all the item keeps: the message is the failing verb's to print,
 * and this analysis is not failing — it is reporting a path it could not read.
 * The error is dropped, one per path a look could not read. WORKSPACE_FAULT_NONE
 * where the look succeeded and there is no error to class — total over the
 * convention every verb in the tree returns by, so a fold can be written at the
 * call itself rather than through a local whose only job is to outlive the test
 * (workspace_measure).
 *
 * Called at the four folds that hold an error of the look they just made —
 * workspace_analyze_file's look at the content, workspace_measure's compare,
 * workspace_scan's listing and its ignore verdict. The three that hold an errno
 * instead reach workspace_code_fault directly: workspace_look at its lstat,
 * workspace_measure at a directory's access check, workspace_scan at an entry's
 * lstat.
 */
static workspace_fault_t workspace_error_fault(error_t err) {
    if (!err) return WORKSPACE_FAULT_NONE;

    return workspace_code_fault(error_code(err));
}

/**
 * The squatted directory that reaches an item, or NULL — the reach rule as a scan
 *
 * Proper ancestors only (path_beneath is strict), so a squatter is never its
 * own answer, and the outermost among those that reach the asker: the shortest
 * match, because the true offender is the one whose fate settles every claim
 * beneath it. The list is in the order the load looks, which is path order
 * (workspace_load), so its first hit is the outermost too; the scan asks for
 * the minimum all the same, which reads no order, so all the walk owes the notes
 * is that a parent's is made before any look beneath it. Whose claims reach the
 * asker is the rule's one input, the item's row: what the view requires — a
 * directory row's claim, or dotta's node above a row — reaches every path beneath
 * it, a record's memory (WORKSPACE_DISPLACED_RECORD) the orphans alone
 * (workspace_displaced_t). That is the one class read inside the walk, and no
 * refinement moves a note to or from it (workspace_look_orphan,
 * workspace_analyze_directory), so the scan reads it final.
 *
 * Nothing beneath a squatter that reaches it is looked at, so nothing there is
 * ever noted: the list holds nothing beneath what the view requires, and no
 * orphan's note beneath any. It can hold a row's note beneath a record claim —
 * a row beneath a path only a record remembers is looked at, the record's memory
 * not reaching it, and its look may find a squatter of its own: a directory row's,
 * or a link over another orphan — so the minimum is the note an orphan beneath
 * both keeps, the one its block answers by (workspace_displaced_orphans), and
 * costs the same scan either way.
 *
 * Empty on every healthy load, which is what makes every ask free.
 *
 * Readers: workspace_look, before every look the load takes — it takes them all,
 * and keeps the answer on the item it withholds the look from (workspace_item_t's
 * squatter_above). A reader not on this list is a bug.
 *
 * @param ws Workspace (must not be NULL)
 * @param item The asker, not yet looked at: a row's item, or an orphan's — the
 *        one item a record's memory reaches (must not be NULL)
 */
static const workspace_squatted_t *workspace_squatter_above(
    const workspace_t *ws, const workspace_item_t *item
) {
    const workspace_squatted_t *outermost = NULL;

    for (size_t i = 0; i < ws->squatted_count; i++) {
        const workspace_squatted_t *dir = &ws->squatted[i];

        if (dir->claim == WORKSPACE_DISPLACED_RECORD && item->row) continue;
        if (path_beneath(item->filesystem_path, dir->filesystem_path, dir->len) &&
            (!outermost || dir->len < outermost->len)) {
            outermost = dir;
        }
    }

    return outermost;
}

/**
 * The squatted directory an item's own look noted, or NULL
 *
 * The note at the item's own path (workspace_look), which no other item's look
 * makes, a path being one item: the twin of workspace_squatter_above, which answers
 * the notes above the item. A scan of the list, empty on every healthy load.
 *
 * Readers: workspace_displaced_orphans. A reader not on this list is a bug.
 *
 * @param ws Workspace (must not be NULL)
 * @param item The item asked about (must not be NULL)
 */
static const workspace_squatted_t *workspace_squatted(
    const workspace_t *ws, const workspace_item_t *item
) {
    for (size_t i = 0; i < ws->squatted_count; i++) {
        if (strcmp(ws->squatted[i].filesystem_path, item->filesystem_path) == 0) {
            return &ws->squatted[i];
        }
    }

    return NULL;
}

/**
 * Note an item among the diverged items, after every one noted before it
 *
 * The list grows in the workspace's arena, beside the items it lists: derived
 * once every verdict is in (workspace_list), then extended by the scan's items
 * (workspace_add_untracked, workspace_add_unscanned). No reader is lent it before
 * the load returns, so none holds an array a later note outgrows
 * (workspace_diverged).
 *
 * @param ws Workspace (must not be NULL)
 * @param item The item, the workspace's own (must not be NULL)
 */
static void workspace_note_diverged(workspace_t *ws, const workspace_item_t *item) {
    ws->diverged = arena_grow(
        ws->arena, ws->diverged, &ws->diverged_capacity, ws->diverged_count + 1,
        sizeof(*ws->diverged)
    );
    ws->diverged[ws->diverged_count++] = item;
}

/**
 * Add an untracked item — a discovery, the scan's first answer
 *
 * The untracked scan found a new file inside a tracked directory: no row (the
 * view does not claim the path), no record (dotta has no memory of having managed
 * it). The walk's leaf guard asks the view and the record, by string and by entry,
 * so a path either of them holds under any spelling never reaches here. State,
 * divergence and kind are the constants of the state.
 *
 * This and its unscanned twin (workspace_add_unscanned) are the only two the
 * walk's strings leave its scratch through, and each copies them rather than
 * aliasing: the path the walk joined and the name the namer answered live in
 * the walk's scratch, which the frame's next entry reclaims (sys/filesystem.h
 * fs_listing_t), and the item outlives the walk. The profile is the owner's —
 * the row's own, whose tracked directory the walk began at — and is the view's
 * arena's already.
 *
 * No earlier item stands at the path: the view's and the record's paths were
 * skipped at the leaf guard, and no directory is enumerated twice (one scan root
 * per directory, workspace_analyze_untracked), so the diverged items list the
 * path once. Stated rather than guarded, and pinned by the exactly-once fixtures
 * (tests/test-scan.sh).
 *
 * The look is the scan's own: the occupant and the stat its lstat found, so a
 * discovery's `st` is meaningful as every present item's is (workspace.h).
 *
 * @param ws Workspace context (must not be NULL)
 * @param filesystem_path The path the walk joined (must not be NULL)
 * @param storage_path The name the namer answered (must not be NULL)
 * @param profile The owner's, the view's row's (must not be NULL)
 * @param occupant What the scan's lstat found at the path (workspace.h)
 * @param st The scan's lstat of the path (must not be NULL)
 */
static void workspace_add_untracked(
    workspace_t *ws,
    const char *filesystem_path,
    const char *storage_path,
    const char *profile,
    fs_occupant_t occupant,
    const struct stat *st
) {
    CHECK_NULL(ws);
    CHECK_NULL(filesystem_path);
    CHECK_NULL(storage_path);
    CHECK_NULL(profile);

    workspace_item_t *item = arena_alloc(ws->arena, sizeof(*item));
    *item = (workspace_item_t){
        .filesystem_path = arena_strdup(ws->arena, filesystem_path),
        .storage_path = arena_strdup(ws->arena, storage_path),
        .profile = profile,
        .item_kind = PATH_KIND_FILE,
        .occupant = occupant,
        .st = *st,
        .state = WORKSPACE_STATE_UNTRACKED,
    };

    workspace_note_diverged(ws, item);
}

/**
 * Add an unscanned item — where the scan could not look, at or beneath a path
 *
 * The scan's other answer: a place its walk stopped, so nothing at or beneath
 * it is offered — a directory it could not list or look into, an entry it could
 * not look at, a rule it could not judge (workspace_scan). Said at the path
 * whatever the join holds there: a tracked root, a rung or a directory the record
 * remembers keeps its own item beside this one, which says what stands at the
 * directory where this says what the walk could not see beneath it. The walk
 * says no failed look the join already says, and no directory is enumerated twice
 * (one scan root per directory), so the scan says each path once.
 *
 * The look is the scan's own where it answered, and the kind follows it: a
 * directory where the walk could not look beneath one, a file otherwise — an
 * entry whose look failed included, its occupant UNKNOWN and its stat none. The
 * fault is the failed look's class (workspace.h workspace_fault_t), never NONE
 * and never LOCKED: the scan reads no content. The strings are copied out of
 * the walk's scratch, the profile is the view's, as for an untracked item
 * (workspace_add_untracked).
 *
 * @param ws Workspace context (must not be NULL)
 * @param filesystem_path The path where the walk stopped (must not be NULL)
 * @param storage_path The name the namer answered for it (must not be NULL)
 * @param profile The owner of the walk, the view's (must not be NULL)
 * @param occupant What the scan's lstat found there; UNKNOWN where it failed
 * @param st The scan's lstat of the path, or NULL where it failed
 * @param fault Whose remedy the failed look is
 */
static void workspace_add_unscanned(
    workspace_t *ws,
    const char *filesystem_path,
    const char *storage_path,
    const char *profile,
    fs_occupant_t occupant,
    const struct stat *st,
    workspace_fault_t fault
) {
    CHECK_NULL(ws);
    CHECK_NULL(filesystem_path);
    CHECK_NULL(storage_path);
    CHECK_NULL(profile);

    workspace_item_t *item = arena_alloc(ws->arena, sizeof(*item));
    *item = (workspace_item_t){
        .filesystem_path = arena_strdup(ws->arena, filesystem_path),
        .storage_path = arena_strdup(ws->arena, storage_path),
        .profile = profile,
        .item_kind = occupant == FS_OCCUPANT_DIRECTORY ? PATH_KIND_DIRECTORY : PATH_KIND_FILE,
        .occupant = occupant,
        .state = WORKSPACE_STATE_UNSCANNED,
        .fault = fault,
    };
    if (st) item->st = *st;

    workspace_note_diverged(ws, item);
}

/**
 * Does this record's own node stand above a row of the view?
 *
 * Dotta's node in a landing's way: an orphan record of a file or a link whose
 * look found the node the record knows, standing where the view's rows beneath
 * it need a directory. A directory record with a row beneath is no such node —
 * a directory squats nothing, and the load releases it, the row's ancestor
 * (workspace_analyze_orphans) — and neither is another node in the record's place,
 * which dotta has no record of (the orphan analysis's retyped arm), nor one whose
 * look failed: the rows beneath are looked at then, and meet the same cause where
 * it lies on their way, and the record takes the scope exit's arms (stated).
 *
 * The one producer of the fact for the join's note, taken before any look beneath
 * (workspace_look), and the ladder's state, taken after the walk
 * (workspace_analyze_orphans): both ask it of one look, so they part only where
 * an arm between them answers first — the entry's guard, which reads the index
 * the walk builds last. Where no item is, add's ancestry refusal spells the same
 * fact off the record, its own lstat and the view (cmds/add.c add_refuse_ancestry,
 * core/manifest.h manifest_active_beneath): a drift between the two is a defect.
 *
 * Readers: workspace_look, workspace_analyze_orphans. A reader not on this list
 * is a bug.
 *
 * @param ws Workspace (must not be NULL)
 * @param item An item whose look was taken, a row's or an orphan's (must not be
 *        NULL)
 */
static bool workspace_obstructs(const workspace_t *ws, const workspace_item_t *item) {
    return !item->row && item->item_kind == PATH_KIND_FILE &&
           item->occupant == item->record->kind &&
           workspace_active_beneath(ws, item->filesystem_path);
}

/**
 * The load's one look at an item's path, and the squatter it finds
 *
 * Every look the load takes at a path it knows is taken here — the join's, at
 * each row by its kind's analysis and at each record by the walk itself
 * (workspace_load) — so both halves of the reach rule (core/workspace.h
 * workspace_displaced_t) live here: no look is taken beneath a squatter, and
 * every squatter is noted by the look that found it. The note is the squatted
 * fact's one producer, as the look is the occupant's (core/cleanup.h), and it
 * cannot fail: the partition made room for every note. A look that fails is classed
 * here too, at the one moment its errno is in hand: the item's fault
 * (core/workspace.h workspace_fault_t), which every phase after it reads and
 * none classes again.
 *
 * Readers of the notes: workspace_squatter_above, asked here before each look,
 * its answer kept on the item it withholds the look from (core/workspace.h
 * workspace_item_t's squatter_above, whose readers are listed there); and
 * workspace_squatted, asked at an item's own path for the orphans its note
 * displaces (workspace_displaced_orphans). The note is handed back to the caller
 * whose look made it, which alone may refine its class before any look beneath
 * reads it: the directory analysis a view row's, from the record, and the join's
 * look at a record dotta's node's, from its measure (workspace_look_orphan).
 * The file analysis has nothing to refine, and drops it.
 *
 * @param ws Workspace (must not be NULL)
 * @param item The item to look at (must not be NULL)
 * @return The squatted directory this look noted at the item's own path, or NULL
 *         where it noted none
 */
static workspace_squatted_t *workspace_look(workspace_t *ws, workspace_item_t *item) {
    /* No look beneath a squatter: it would answer for the squatter — a link's
     * target, a file's ENOTDIR — and nothing it said would be this path's. The
     * item keeps the squatted directory instead, and UNKNOWN, a look nobody took.
     * An orphan (no row) is reached by a record's memory as well as by the view's
     * claims; an active item by the view's claims alone. */
    item->squatter_above = workspace_squatter_above(ws, item);
    if (item->squatter_above) return NULL;

    /* One lstat into the item, and a look that failed classed off its errno at
     * once: it is lstat's until anything else runs (fs_lstat_occupant's
     * contract). */
    item->occupant = fs_lstat_occupant(item->filesystem_path, &item->st);
    if (item->occupant == FS_OCCUPANT_UNKNOWN) {
        item->fault = workspace_code_fault(error_errno_code(errno));
    }

    /* A directory squats nothing, whatever claim it stands in the place of: a
     * look beneath it is the path's own. Absence squats nothing, and a look that
     * failed proves nothing */
    if (item->occupant == FS_OCCUPANT_DIRECTORY || item->occupant == FS_OCCUPANT_NONE ||
        item->occupant == FS_OCCUPANT_UNKNOWN) {
        return NULL;
    }

    /* Whose claim holds what stands here, if it squats, in the order the claims
     * outrank one another. A directory claim with another kind of node in its
     * place: a view row's class — the user's squatter until the analysis that
     * asked for this look reads the record (workspace_analyze_directory) — or a
     * directory record's memory. Dotta's own file or link at no row, where the
     * view's rows beneath it need a directory (workspace_obstructs): a squatter
     * of every path beneath it, rows and records alike, CONFLICT until its measure
     * finds it untouched (workspace_look_orphan). And, for the orphans alone, a
     * link at any other path the load looks at — a record's, or a row's of another
     * kind, beneath which no row stands (core/manifest.c manifest_layer) — with
     * an orphan beneath it: the orphan's node stood in a directory there, and a
     * link is the one node a key beneath resolves through — a file or a device
     * answers ENOTDIR, absence. Dotta's node reaches those orphans as well, so
     * it outranks the link's memory, which is noted only where an orphan would
     * be looked at so, since links are no rarity the way squatted directories
     * are. Any other node squats nothing: a link no record of dotta's stands
     * for, at a path no enabled claim names, is the machine's, and every look
     * beneath it is taken through it. */
    workspace_displaced_t claim;
    if (item->item_kind == PATH_KIND_DIRECTORY) {
        claim = !item->row ? WORKSPACE_DISPLACED_RECORD : item->row->tracked
                           ? WORKSPACE_DISPLACED_TRACKED : WORKSPACE_DISPLACED_DERIVED;
    } else if (workspace_obstructs(ws, item)) {
        claim = WORKSPACE_DISPLACED_CONFLICT;
    } else if (item->occupant == FS_OCCUPANT_SYMLINK &&
        workspace_items_beneath(ws->orphans, ws->orphan_count, item->filesystem_path).count > 0) {
        claim = WORKSPACE_DISPLACED_RECORD;
    } else {
        return NULL;
    }

    /* Noted where it was found, for every later look to ask: the walk takes a
     * parent before every path beneath it (workspace_load), so every look the
     * note withholds is taken after it. */
    workspace_squatted_t *squatted = &ws->squatted[ws->squatted_count++];
    *squatted = (workspace_squatted_t){
        .filesystem_path = item->filesystem_path,
        .len = strlen(item->filesystem_path),
        .claim = claim,
    };
    return squatted;
}

/**
 * Absence classification — the single decision for every absent active path,
 * file or directory.
 *
 * DELETED is a statement of intent: the user removed the content dotta confirmed
 * there, which the view still holds, and update's job is to commit that removal
 * and propagate it to every machine. Three facts have to hold before absence
 * can be read that way, two of them the record's words against the view — its
 * content's and its binding's; its claim's is not asked.
 *
 * The claim has to assert the path. Every kind does but one: an ancestor claim
 * says what the rung is to be if dotta has to create it, never that the rung
 * stands, so its absence is the condition the claim exists to serve rather than
 * a contradiction of it. Reading that as a deletion would let a machine which
 * never deployed the profile commit the claim's removal for every machine that
 * will — and the sheet has an authority for when a derived claim's reason is
 * gone (metadata.h's residue rule: when the last tracked path beneath it goes),
 * which this would answer over the top of.
 *
 * And what dotta confirmed there has to be what the view still holds — the record's
 * content word (core/workspace.h workspace_stale): the kind of node, which every
 * record names, and a file's bytes, which a base alone confirmed (workspace_base);
 * a directory claims no content, so its kind is the whole of it. A record exists
 * iff dotta has seen at the path in scope the node its kind names, or put it
 * there — an observation is made only where the row's own kind stands, so a node
 * of another kind the user removes leaves no witness — so no record means there
 * was no filesystem obligation to break: absence is UNDEPLOYED, apply's to create.
 * A record of another kind (the kind rung, core/workspace.h
 * workspace_type_occupant) saw a node that is gone — a file where the claim is
 * now a directory, a link where it is now a file — and the node the claim asserts
 * was never here to be removed. A file's record holding no base confirmed none
 * of the bytes the user removed, so the removal deletes nothing dotta knew of:
 * a landing into absence loses nothing. And a base Git moved past confirmed bytes
 * the view no longer holds, so their removal deletes nothing of the row's, whose
 * newer version apply lands — as git's own checkout writes the incoming version
 * of a tracked file the work tree lacks, unasked (lib/git/unpack-trees.c
 * verify_uptodate_1). Each is UNDEPLOYED, never a removal for update to commit,
 * and where the view moved past what the record describes — another kind, or
 * other bytes — [stale] rides its line (workspace_item_line). The claim is not
 * asked: a claim Git moved beside the user's deletion is the deletion's, its
 * move kept in Git's history.
 *
 * And the node dotta confirmed has to be the claim's profile's. A record follows
 * the claim dotta last saw or put its node under, a directory's as much as a
 * file's (core/state.h state_record_t, the binding) — one dotta never owned,
 * the row a load last learned its content under, wherever its look finds that
 * row's content standing (core/workspace.h workspace_unlearned) — so another
 * profile's record witnessed that profile's node, and its absence deletes nothing
 * of this claim's: update would commit the removal into a profile whose node
 * never stood here, and every machine would lose the claim at its next sync.
 * The move needs a node standing, which no absence has: a removal update committed
 * leaves the record at the path, bound to the profile it removed from, where
 * another profile's claim of the same bytes may stand, and that claim reads
 * UNDEPLOYED rather than a second deletion. The row is UNDEPLOYED, apply's to
 * land, and the record its history — where dotta owns it, a reassignment that
 * landing acknowledges (core/workspace.h workspace_reassigned) — so the user's
 * deletion over such a record, under a reassignment apply has not acknowledged,
 * or of a node no load found standing under the row since the row came to stand
 * there (stated: a removal between an enable and the next load), is theirs to
 * commit once that landing has written the row's record. The profile alone, as
 * the reassignment asks it: another of the profile's names for the path is the
 * same profile's node.
 *
 * The witness ends where a commit reconciled the node's absence: a commit that
 * changed the claim at a path whose node was gone retires the record there, the
 * reclaim (cmds/update.c update_write_record, cmds/remove.c remove_write_record,
 * cmds/revert.c revert_write_record), so a claim that returns — a revert's, a
 * pull's re-add — starts from its first look and reads UNDEPLOYED. What no commit
 * reconciled stays (stated): a claim returning by a route no verb writes — profile
 * enable, a pulled re-add — with the bytes the record confirmed, to a path whose
 * node the user removed after its record was last written, before any apply,
 * reads DELETED for its own profile, and update would commit the removal of the
 * claim that returned. The screens list it under the update they offer, and a
 * plain apply lands the file again. Returning with other bytes, it reads UNDEPLOYED
 * by the content's word above.
 *
 * Why nothing stands is no fact of the path (stated): a user's rm, a bound target
 * moved, renamed or unmounted, a link on the way removed or replaced — each empties
 * the path alike, and update commits each as the user's deletion, which every
 * machine's next apply prunes where its copy is unchanged, Git holding the bytes;
 * at the place's return its files are strangers, and an add of them puts the
 * claims back. A look that fails is no absence, whatever the mount
 * (workspace_look).
 *
 * The record still answers "has dotta seen this path" for an ancestor claim —
 * the ownership gate reads it. Only a claim that asserts the path may read that
 * answer as intent.
 */
static workspace_state_t classify_absent(
    const manifest_row_t *row,
    const state_record_t *record
) {
    if (manifest_is_derived(row)) return WORKSPACE_STATE_UNDEPLOYED;

    return record && !workspace_stale(row, record) &&
           (row->type == PATH_TYPE_DIRECTORY || workspace_base(record)) &&
           strcmp(record->profile, row->profile) == 0
           ? WORKSPACE_STATE_DELETED
           : WORKSPACE_STATE_UNDEPLOYED;
}

/**
 * The claim's half of a row's verdict: what differs, who moved it, and what the
 * record learns
 *
 * Axis by axis — DIVERGENCE_MODE, DIVERGENCE_OWNERSHIP — where the look stands
 * off the row's claim, with DIVERGENCE_CLAIM_MOVED beside them where the claim
 * is Git's to bring — the record of this node holds it otherwise
 * (workspace_claims_moved), no record of this node holds it at all, or the owner
 * claimed is one this host cannot resolve (workspace_compare_ownership) — all
 * added to the item's divergence; and each such axis of Git's that the look already
 * stands on, added to its confirmation for the record to learn. Asked only of a
 * look standing at the row's kind, the one whose stat says anything of the row:
 * each analysis rules out absence and another kind before it asks.
 *
 * One rule for the two analyses of an active item (workspace_analyze_file,
 * workspace_analyze_directory). The orphan analysis asks the same compare of
 * the record's claim, and learns nothing (workspace_compare_orphan).
 *
 * @param item The active row's item, a file's or a tracked directory's, its look
 *             standing at the row's kind (must not be NULL); the claim's bits
 *             are added to its divergence, the verdict so far, and what the record
 *             is to learn to its confirmation
 */
static void workspace_analyze_claim(workspace_item_t *item) {
    const manifest_row_t *row = item->row;
    const state_record_t *record = item->record;

    /* The mode, where the kind carries one. The row's is total — the claim, or
     * the filemode floor manifest_build resolved absence into — so one full-bit
     * compare answers, the executable bit riding in it; a link row is never asked
     * (its 0 is a don't-care, not a value), and a directory row is never a link. */
    divergence_type_t claims = DIVERGENCE_NONE;
    if (row->type != PATH_TYPE_SYMLINK && (item->st.st_mode & 0777) != row->mode) {
        claims |= DIVERGENCE_MODE;
    }

    /* The ownership, its own axis, links included: the sheet's word as this host's
     * ids against the look, by the rule the orphan analysis asks of the record
     * too (workspace_compare_ownership) — Git's already where the claim names
     * someone this host cannot resolve, whom no disk here stands on. */
    claims |= workspace_compare_ownership(row->owner, row->group, &item->st);

    /* Who moved it. An axis the record of this node holds otherwise than the
     * row — Git moved it since, or the record holds it as a first look found
     * it, never reconciled (workspace_claims_moved) — and, where no record of
     * this node stands, every axis: none reconciled any, a gone node's record
     * of another kind saying nothing of the row's. Where disk stands off such
     * an axis it is Git's to bring, whoever else moved it: apply converges every
     * claim, and update's capture would commit disk's over a claim nobody
     * reconciled. The bit rides beside the axis it attributes, never alone — so
     * a link's mode, which no link row is asked, rides in the mask and attributes
     * nothing. */
    divergence_type_t moved = record && record->kind == workspace_type_occupant(row->type)
        ? workspace_claims_moved(row, record) : DIVERGENCE_MODE | DIVERGENCE_OWNERSHIP;
    if (claims & moved) {
        claims |= DIVERGENCE_CLAIM_MOVED;
    }
    item->divergence |= claims;

    /* Such an axis that disk already stands on is the record's to learn, in the
     * row's words, whoever owns the path — a directory dotta never owned learns
     * it too: the record follows every agreement, so the user's next move on
     * that axis reads as the user's, and an orphan is measured against the claim
     * disk stood on. Where no record of this node stands that is every axis disk
     * stands on, learned onto the observation the same flush writes, so the first
     * load reads as every later one. As it comes, whichever row the record's
     * binding names, and that binding kept: a claim opens nothing, where a learning
     * of the content writes the row's binding with it because an encrypted blob
     * opens under one (workspace_learning) — moved by a claim, a base the record
     * confirmed under another binding would be read under one it was never sealed
     * at. Onto the record of this node, or the observation the flush writes in
     * its place: over a gone node's record whose place the observation does not
     * take, the flush learns nothing (workspace_flush). */
    item->confirmation |= moved & ~claims;
}

/**
 * Is disk the record's own pair? — the one question a record asks of the look
 * it meets
 *
 * Asked by the file analysis's second question (ours against the base), by the
 * directory analysis's under a squatter (the frame across kinds), and by an
 * orphan's comparison (its copy against its record), of one record under one
 * look, so the three cannot answer it apart — two have before, on the kind (the
 * second question once read the base under the row's) and on the order of the
 * rungs. Every rung is put to the record's own kind, bytes and binding, never
 * the row's.
 *
 * The verdict is the ladder's (infra/compare.h): CMP_EQUAL where disk is the
 * pair, CMP_DIFFERENT where other content of the record's kind stands,
 * CMP_TYPE_DIFF where another kind does, CMP_MISSING where the path left between
 * the look and the read. A read that fails is the error, and what a failure to
 * look means is each caller's: the active item's base vouches for nothing, the
 * orphan reads unverified.
 *
 * @param ws Workspace (its content reader)
 * @param item The item whose record is asked (must not be NULL): the record carries
 *             a confirmed blob — every caller's gate — and the look found something
 *             standing there
 * @param out The verdict, set wherever NULL is returned
 * @return The read's error, or NULL
 */
static error_t workspace_compare_base(
    workspace_t *ws,
    const workspace_item_t *item,
    compare_result_t *out
) {
    const state_record_t *base = item->record;

    /* The stat: a look of the record's kind standing behind the triple taken at
     * its last confirmation is the node dotta confirmed, unwritten since — disk
     * is the pair, nothing loaded and nothing hashed (core/state.h
     * state_stat_matches). The file analysis's fast path has found it wanting
     * already, and asks it again here for a few integer compares, so the question
     * stays whole. */
    if (state_stat_matches(base, &item->st)) {
        *out = CMP_EQUAL;
        return NULL;
    }

    /* The kind, off the look before any read — the ladder's first rung, the
     * record's kind being a look's word already: another kind than the record's
     * stands, which no byte can change, so no blob is opened and no key asked
     * to learn what the look already tells. Read first, a sealed base would read
     * [locked] without the key where the look finds another node. */
    if (item->occupant != base->kind) {
        *out = CMP_TYPE_DIFF;
        return NULL;
    }

    /* The length, off the look too: a regular file at another size than the
     * triple's holds other bytes (core/state.h state_stat_disproves) — the stat's
     * disproof, where the first rung was its proof — so an edit that moved the
     * length reads as one with no blob opened and no key asked. */
    if (state_stat_disproves(base, &item->st)) {
        *out = CMP_DIFFERENT;
        return NULL;
    }

    /* One read of the record's blob, as the entry its own kind names, under its
     * own binding — the pair its blob opens under (core/state.h state_record_t)
     * — judged against the caller's look, which is forwarded: the seam reads,
     * the pair judges, and neither takes a look of its own (infra/content.h
     * content_compare_blob_to_disk). The kind and the reference both come off
     * the blob whose comparison this is, never a stamp: the record carries none,
     * and the blob dotta confirmed may sit on the other side of an
     * encryption-policy flip from what Git holds now. Routed on the row's stamp,
     * a sealed base read as plaintext never matched, and a plaintext base read
     * as sealed was refused. */
    return content_compare_blob_to_disk(
        ws->content_cache,
        &base->base_oid,
        item->filesystem_path,
        base->kind == FS_OCCUPANT_SYMLINK ? GIT_FILEMODE_LINK : GIT_FILEMODE_BLOB,
        &item->st,
        base->storage_path,
        base->profile,
        out
    );
}

/**
 * Analyze divergence for a single active file row
 *
 * All expected state (blob_oid, type, mode, etc.) is in the view row — no database
 * queries, no Git; the record dotta keeps of the path is the item's, paired onto
 * it at the partition.
 *
 * The content's verdict is three-way, with the record as base — the kind it names,
 * and the bytes it confirmed (see the content and type analysis below):
 * DIVERGENCE_STALE says Git moved past what dotta last saw, DIVERGENCE_CONTENT
 * says disk is not it — not the row's, where the record confirmed no bytes, and
 * no base proves whose move that is — DIVERGENCE_TYPE where another kind than
 * the row's stands, the kind being the content's axis across kinds. Each is a
 * verdict in its own right — STALE without CONTENT is apply-side work that
 * overwrites nothing of the user's; CONTENT without STALE is a local edit Git
 * has not raced where a base of the row's profile confirmed the bytes, and over
 * none, bytes neither verb takes by default (core/workspace.h workspace_item_route:
 * UNCONFIRMED, or a reassignment's conflict, below); both together is a conflict.
 * Over no base the bytes have a second witness, the row's own branch, asked of
 * them once the join is done: a blob it held at the row's name is a base both
 * sides held, and the verdict STALE (workspace_ask_bases), the answer kept either
 * way, so the bytes a load kept unconfirmed are read again only once disk, the
 * binding or the head moves.
 *
 * The claim's verdict is one question per axis (workspace_analyze_claim): does
 * Git's side hold it otherwise than the record of this node, or did no record
 * of this node reconcile it? DIVERGENCE_CLAIM_MOVED says so, beside the axis
 * that differs, and is STALE's twin for the routes — a claim of Git's that disk
 * has not followed. Whether disk left the record's claim too, the content's second
 * question asked of a claim, is the route's to ask, and only beside an edit a
 * base proves (workspace_mergeable): alone, a claim is apply's to converge whoever
 * moved it.
 *
 * Reassignment is the same pairing read on the profile axis: the record says
 * who deployed the disk content, the row says who owns the path now, and the
 * two differing is a state — "disk holds what A deployed; B owns the path now"
 * — that apply acknowledges by rewriting the record (the adoption loop for a
 * clean row, the deployment itself for a stale one), and until it has, a change
 * of the content or of its claim is one of A's file and none of B's
 * (core/workspace.h workspace_item_route). Only an owned record qualifies: an
 * observed or confirmed record that dotta never deployed names the row a load
 * last learned its content under, or first saw the path under, never a deployer
 * — this analysis's notes move it onto the row (core/workspace.h
 * workspace_unlearned) — and apply adopts such a path rather than acknowledging
 * it. And across kinds only while the look finds the record's own node standing
 * — that is when disk holds what A deployed (workspace_reassigned). No bit of
 * this verdict says so: the route reads it off the item's sources and look, and
 * a clean reassignment is among the diverged items by that reading alone
 * (workspace_list).
 *
 * The blob bit, ENCRYPTION (workspace.h, divergence_type_t), is settled here
 * too, once per row, from the row and the config alone: row->encrypted is byte
 * truth by the write-boundary invariant (stamped from the blob's bytes at every
 * committing boundary — policy.h names them — projected onto the row at build),
 * so the audit costs one pattern match and inflates nothing. The filesystem is
 * not one of its operands, so every arm carries it — it survives absence and
 * rides beside TYPE and a failed look alike. A symlink row can never carry it:
 * the predicate answers only for content-bearing kinds (policy.h owns the
 * rationale), so a link whose path matches a pattern is not a violation the capture
 * could never resolve.
 *
 * @param ws Workspace (must not be NULL)
 * @param item The row's item, its record paired at the partition (must not be
 *             NULL). Its look is taken here, and the phases after the join read it
 * @param config Configuration for the auto-encrypt ruleset (can be NULL)
 */
static void workspace_analyze_file(
    workspace_t *ws,
    workspace_item_t *item,
    const config_t *config
) {
    const manifest_row_t *row = item->row;
    const char *filesystem_path = item->filesystem_path;
    const char *storage_path = item->storage_path;
    const char *profile = item->profile;

    /* The record dotta keeps of this path, if any. NULL means dotta has never
     * seen the row's kind standing here in scope, or has let the path go since,
     * which forgets it: absence reads UNDEPLOYED, and there is no base (below). */
    const state_record_t *record = item->record;

    /* The row's verdict, opened with the blob bit (see the doc above): is the
     * blob Git holds for this row stored plaintext where the auto-encrypt policy
     * claims the path? Git's alone, so every arm below carries it. The path bits
     * are written from the content's switch on, so an arm that returns before
     * the switch carries the blob bit alone. */
    item->divergence =
        encryption_policy_violation(config, storage_path, row->type, row->encrypted)
        ? DIVERGENCE_ENCRYPTION : DIVERGENCE_NONE;

    /* The load's one look at this path, taken into the item (workspace_look):
     * the existence question, the kind the comparisons verify, the mode and
     * ownership the metadata checks read — and, after this analysis has run,
     * the identity workspace_index_entries reads. Nothing below retakes it, and
     * nothing after the join does either. */
    workspace_look(ws, item);

    /* Beneath a squatter the view claims, no look was taken. A look here would
     * answer for the occupant — a symlink's target, a file's ENOTDIR — and no
     * such answer is this path's: not a byte, not a mode, not an absence. The
     * item stands as the partition made it, DEPLOYED-shaped with nothing measured:
     * UNKNOWN is the occupant every reader treats as "assumed present, nothing
     * read", and the look kept the squatter every verb resolves first
     * (workspace_displaced_t). The blob bit rides — it is Git's, and the filesystem
     * is not a party to it — and the record pairs as on every item, so a pending
     * reassignment still shows. Nothing is owed the record: a record is what
     * dotta saw, and dotta saw nothing here. */
    if (item->squatter_above) return;

    if (item->occupant == FS_OCCUPANT_NONE) {
        /* Absent: classify_absent decides (its claim gate is inert here — a file
         * row asserts its path by holding a blob for it). No path bit: properties
         * of what is not there cannot be compared, and none has been written.
         * The blob bit rides — the blob and the policy are both still here to
         * disagree ([undeployed] [unencrypted] is exactly this row). */
        item->state = classify_absent(row, record);
        return;
    }

    /* A look that failed, its fault the look's (workspace_look): inaccessible,
     * not absent (EACCES, ELOOP, EIO; ENOTDIR is absence — fs_lstat_occupant
     * reads it so). Same policy as the orphan path below: assume the path is
     * there and keep the uncertainty, rather than failing the load and taking
     * every other managed path down with one unreadable one. The content phase
     * honours the same policy for the look it makes: a blob it cannot load,
     * decrypt, or compare is the item's fault at the call, never out of the load.
     *
     * DEPLOYED is the load-bearing half — absence must never be inferred from a
     * failure to look, or update commits a deletion that never happened. The
     * fault keeps consumers conservative: apply plans the row and skips it rather
     * than write on a guess — the exit code says so — and cleanup's skip
     * (CLEANUP_SKIP_UNVERIFIED) blocks removal.
     *
     * Returns here because every phase below needs a valid stat. */
    if (item->occupant == FS_OCCUPANT_UNKNOWN) return;

    /* The path stands — the arms above returned for a look withheld, absence
     * and a failed look — and the verdict over what stands there follows. Where
     * what stands is the row's own kind and dotta holds no record of it — none,
     * or one of another kind, whose node the look found gone — the path is owed
     * its observation too, which the flush makes off this same look where this
     * host can name its owner and group, in the gone node's record's place wherever
     * the verdict below reads nothing from that record (workspace_flush).
     *
     * CONTENT AND TYPE ANALYSIS: the verdict is a three-way comparison with what
     * dotta last saw at the path as base:
     *
     *   theirs = the row            what Git expects now: a kind, and its blob
     *   base   = the record         what dotta last saw there: the kind, which
     *                               every record names; the bytes, where it
     *                               confirmed a blob (workspace_base)
     *   ours   = disk
     *
     *   git_moved   := base ≠ theirs   Git advanced since dotta last saw this path
     *   user_edited := ours ≠ base     disk is not the node dotta last saw there
     *
     * `base ≠ theirs` is a question about content, not about an id: another kind,
     * or another blob where the record confirmed one. Git hashes a link's target
     * exactly as it hashes a file's bytes, so one object stands behind both and
     * means a different thing under each, and a retype Git made under an untouched
     * copy keeps the id it had. core/workspace.h workspace_stale is where that
     * rule lives — a base's whole pair (workspace_compare_confirmed), any other
     * record's kind — and the two readings of it below, this bool and the fast
     * path's whole verdict, are its.
     *
     * When ours ≠ theirs: CONTENT iff user_edited — TYPE where ours is another
     * kind than theirs — and STALE iff git_moved. STALE without CONTENT means
     * "overwrite loses nothing"; CONTENT without STALE means "Git has not moved
     * the content since dotta last saw it" — whose file it saw, no bit says and
     * the route asks (core/workspace.h workspace_item_route); both means both
     * sides moved. Disk is at the base where it is the node dotta last saw there:
     * a file or a link by its confirmed pair — the stat, or a read — and a
     * directory by its kind alone, since it holds no bytes. Where the record
     * confirmed no bytes, nothing says disk's are the ones dotta saw: any
     * difference from theirs is CONTENT, or TYPE across kinds, whose mover no
     * base proves (core/workspace.h workspace_item_route, UNCONFIRMED), beside
     * Git's move where the record is of another kind — save the row's own branch,
     * asked of the bytes once the join is done, whose blob at the name is a base
     * both sides held (workspace_ask_bases).
     *
     * Source of truth for the base: the record (the path_records row). No record
     * is no base, and nothing for Git to have moved past — and where it holds
     * none, the entry an earlier load found disk's bytes to be, held nowhere in
     * the history it read (core/workspace.h workspace_unconfirmed). Cross-process
     * correct by construction — every invocation sees the same answer.
     */
    compare_result_t cmp_result;

    /* The base for the bytes: the record, where it carries a confirmed blob
     * (core/workspace.h workspace_base). It compares under its own binding, never
     * the row's: a blob opens under one (profile, storage path) pair and no other,
     * and the record carries the one its blob was confirmed under (core/state.h
     * state_record_t) — a row the binding does not name is one the record has
     * yet to follow, and reading the base under it authenticates a ciphertext
     * against a tree path it was never sealed at. */
    const state_record_t *base = workspace_base(record);

    /* Beside it, its twin: the record of bytes no base proves, where it is this
     * row's and its history read to the branch's head (core/workspace.h
     * workspace_unconfirmed). The two never stand on one record. */
    const state_record_t *unconfirmed = workspace_unconfirmed(ws->manifest, row, record);

    /* The first question of the three-way frame is answered from the row and
     * the record alone: did the view move past what dotta last saw here — the
     * kind every record names, or the bytes a base confirmed (core/workspace.h
     * workspace_stale)? The second (disk_at_base — ours == base) is answered by
     * whichever path below settles it, and only where it can change the verdict. */
    bool git_moved = record && workspace_stale(row, record);
    bool disk_at_base = false;

    /* BASE FAST PATH (safety-grade)
     *
     * The base binds the blob dotta last confirmed on disk, the kind it was read
     * as, and the stat triple captured at that confirmation. A live look of that
     * kind that still stands behind that triple proves disk is the base's pair
     * — why it proves rather than guesses is the stat's own to say (core/state.h
     * state_stat_matches) — so no blob is loaded and nothing is hashed, and the
     * second question is answered for free: ours == base. The first question is
     * then the whole of the comparison, because disk IS the base: what the row
     * is to the pair is what it is to disk, in the comparison's own words
     * (core/workspace.h workspace_compare_confirmed). A kind Git moved under an
     * untouched copy therefore answers CMP_TYPE_DIFF here and STALE below, the
     * same as the slow path reaches by reading — where an answer off git_moved
     * alone would have called one state clean and its mirror a mode change. A
     * path with no base has no base's triple; the bytes a load kept unconfirmed
     * have their own, below.
     *
     * Nothing of the content is noted for the record here: disk is the record's
     * own pair under its own stat, which the record already holds. A note would
     * buy nothing and cost two things: the flush's transaction on every clean
     * load, and — where the deploy wrote the stat this very second — the stat
     * itself, which a read in an open second demotes to its length alone
     * (core/state.h state_stat_from_read). The one thing such a record can lack
     * is the row's binding, noted below, once. */
    if (base && state_stat_matches(base, &item->st)) {
        /* the look stands behind the stat ⟹ disk == the base's pair */
        disk_at_base = true;
        cmp_result = workspace_compare_confirmed(row, base);

        /* Where the pair is the row's content, it is the content the verdict
         * found disk to be, its blob and the stat standing behind it
         * (workspace_item_t's base_oid and stat) */
        if (cmp_result == CMP_EQUAL) {
            item->base_oid = base->base_oid;
            item->stat = base->stat;

            /* The row's binding, owed with that content to a record dotta never
             * owned that another row's binding names (core/workspace.h
             * workspace_unlearned): the stat stands over the row's very blob,
             * which a read would have confirmed onto it under the row's — a
             * plaintext blob two profiles share, since a sealed one is sealed
             * under its own name's binding and never equal across two
             * (crypto/cipher.h). Its own blob and stat ride, nothing re-derived,
             * so the learning moves the binding alone and the next load finds
             * the record the row's. Only here: where Git moved past the base,
             * the base is no blob of the row's, and the row's binding written
             * beside it would name one it was never committed under. So a sealed
             * twin — one plaintext sealed under both bindings, two ids — reads
             * STALE while its stat stands, apply rewriting identical bytes; once
             * the stat moves, the slow path decrypts the row's blob and learns
             * it where a key is in reach, and reads [locked] where none is
             * (stated). */
            if (workspace_unlearned(row, base)) {
                item->confirmation |= DIVERGENCE_CONTENT;
            }
        }
    } else if (unconfirmed && state_stat_matches(unconfirmed, &item->st)) {
        /* UNCONFIRMED FAST PATH
         *
         * The record keeps disk's bytes as no base proves them, under the triple
         * the look still stands behind, and the history read to the branch's
         * head held them nowhere at the name — whichever commit of it the row
         * is read at, so the row is not them (core/workspace.h
         * workspace_unconfirmed). So the verdict is the one the read that kept
         * them gave, with nothing loaded, hashed or asked, and nothing noted:
         * the record holds it, under the row's own binding, so none is owed here
         * as the base fast path's may be. A node made unreadable since, or a
         * sealed row with no key in reach, reads so too, as a base whose stat
         * stands does (stated). */
        cmp_result = CMP_DIFFERENT;
    } else {
        /* SLOW PATH: ours vs theirs, rung by rung in the ladder's order — the
         * kind, then the length, each off the look with nothing read, then the
         * bytes (infra/compare.c compare_reference_to_disk asks them so)
         *
         * The bytes' strategy, by encryption status:
         * - Non-encrypted: Hash filesystem file and compare OID directly
         * - Encrypted: blob_oid is ciphertext hash; must load, decrypt, compare
         *
         * Both reads receive the load's look, which bounds a regular file's too:
         * each takes exactly its length (infra/compare.h), so the stat distilled
         * from it at CMP_EQUAL stands behind the row's blob's own length. A link's
         * target is read whole, its size never asked as a length.
         *
         * Asymmetry with the second question below, and it is the stamp's:
         * row->encrypted is *this* blob's own, made byte-true at the write boundary
         * (infra/content.h content_capture_file), so the plaintext arm hashes
         * disk against the id and opens nothing. The base has no such boundary
         * — no record carries a stamp — so its kind is read off its own bytes,
         * in the one read that also yields them.
         *
         * The sealed arm's entry is the one memoised read another reader in the
         * run asks back for: apply's deploy takes it from the cache for every
         * row it writes, diff's renderer for every row it draws (infra/content.h
         * content_cache_get_from_blob_oid). That is why this arm reads through
         * the memo where the base question, whose key no reader can name, does not.
         */
        error_t err = NULL;

        /* The row's own filemode, the kind both reads below are put under: the
         * ladder's expected kind for the plaintext read, one part of the memo's
         * key for the sealed one. The fast path needs none — the pair it answers
         * from carries its own kind — so the mapping is made here rather than
         * above the fork. */
        git_filemode_t expected_filemode = gitops_type_filemode(row->type);

        /* The ladder's first rung, asked of the look before anything is read:
         * another kind than the row's stands (core/workspace.h
         * workspace_type_occupant), and no byte can change that, so none is read
         * and no key is asked. The ladder asks the same rung first itself
         * (infra/compare.c compare_reference_to_disk), but only once it holds
         * the reference, and a sealed row's reference is a decrypt: asked there,
         * one node would read [locked] without the key and [type] with it. The
         * second question below still reads the base, under the base's own kind. */
        if (item->occupant != workspace_type_occupant(row->type)) {
            cmp_result = CMP_TYPE_DIFF;

            /* The second question too, where the node holds no bytes to read:
             * dotta's own directory, the node its record names, standing — at
             * its base by its kind alone, whoever owns the record. Stated: it
             * holds no stat, so a directory the user created anew in its place
             * reads as dotta's (L-S1), and one that matters by standing — a mount
             * point — goes with a plain apply where nothing in it stands in the
             * way (L-D13). What stands inside it is no part of this row's verdict,
             * but apply's, where it lands the row (core/deploy.c deploy_preflight's
             * type rung). */
            disk_at_base = record && record->kind == FS_OCCUPANT_DIRECTORY &&
                item->occupant == record->kind;
        } else if (base && !git_moved && state_stat_disproves(base, &item->st)) {
            /* The ladder's second rung, the length, asked of the look too where
             * Git has not moved past the base, the base then being the row's
             * own pair: its triple holds the length of the bytes it stands behind
             * (core/state.h state_stat_disproves), so a regular file of another
             * length holds other ones — nothing read and no key asked, as Git
             * reads its index (lib/git/read-cache.c ie_modified). The ladder
             * asks a buffer's size itself, but an id knows none and a sealed
             * row's buffer is a decrypt: asked there, one edit would read [locked]
             * without the key and [modified] with it. So a copy made unreadable,
             * or a sealed row with no key in reach, whose length moved reads
             * [modified], never opened, and update's capture then meets the refusal
             * over the node the load found and stops at the profile (stated).
             * Where Git moved past the base, its length is no length of the row's
             * — a copy set by hand to Git's new bytes is clean — so the bytes
             * are read, and the second question below asks the base's. */
            cmp_result = CMP_DIFFERENT;
        } else if (!row->encrypted) {
            err = compare_oid_to_disk(
                &row->blob_oid, filesystem_path, expected_filemode, &item->st,
                &cmp_result
            );
        } else {
            const buffer_t *expected_content = NULL;
            err = content_cache_get_from_blob_oid(
                ws->content_cache, &row->blob_oid, expected_filemode, storage_path,
                profile, &expected_content
            );

            if (!err) {
                err = compare_buffer_to_disk(
                    expected_content, filesystem_path, expected_filemode, &item->st,
                    &cmp_result
                );
            }
            /* Note: Don't free expected_content - cache owns it! */
        }

        if (err) {
            /* A failed look, not a verdict — the orphan analysis's cause list
             * (missing key, wrong passphrase, cipher-version skew, I/O error,
             * missing blob, a copy that shrank between the look and the read)
             * and the same word. The path is there (the lstat said so); only
             * the look at its content failed, and a failed look is never fatal
             * to the load. Written onto the item here, the unstattable arm's
             * shape: the fault beside the blob bit, the stat valid so the mode
             * checks below could run, but every consumer reads the fault first
             * and accumulated path bits would change nothing; the orphan analysis
             * answers a failed look this way, and one policy beats two. The two
             * gates below read EQUAL and DIFFERENT, so returning here skips only
             * what they would have skipped themselves. */
            item->fault = workspace_error_fault(err);
            return;
        }

        /* Slow path found disk == the row's pair: the row's blob and the stat
         * that stands behind it are the content the verdict found, whatever the
         * record (workspace_item_t's base_oid and stat). The stat is distilled
         * from the look here, where the comparison stood: whether its mtime second
         * had closed is asked of the clock now, never of a later writer's, which
         * would take for the record's stat a triple that a same-second rewrite
         * after the read could stand behind (core/state.h state_stat_from_read). */
        if (cmp_result == CMP_EQUAL) {
            item->base_oid = row->blob_oid;
            item->stat = state_stat_from_read(&item->st);

            /* The content half of the item's confirmation, for the flush to write
             * (workspace_flush) — the claim's half is workspace_analyze_claim's,
             * below. The content above — the row's blob, the one the look was
             * found equal to, and the stat behind it — so the next run can
             * short-circuit via the fast path. A path with no record is noted
             * like any other: the flush's first observation of it carries the
             * content, and the observation is this row's. So is a path whose
             * record is of another kind, the ladder's first rung (core/workspace.h
             * workspace_type_occupant), never path_type_kind, whose taxonomy
             * files a link beside the files: that record is a fact about a node
             * the look found gone — a link the user replaced, a directory where
             * the row's file now stands — and the flush writes the row's first
             * observation in its place, the content with it, disk being the row's
             * leaving that record nothing to decide. Each where this host can
             * name the look's owner and group, which an observation spells; where
             * it cannot, the note is dropped (workspace_flush). Never onto the
             * gone node's record itself: a confirmation there would carry the
             * ownership stamp dotta earned for that node onto one it never wrote,
             * where the observation is never owned, and apply adopts it as it
             * adopts a row with no record (cmds/apply.c).
             *
             * Onto a record of this row's kind too, whichever row its binding
             * names, but one an acknowledgement owes this row (core/workspace.h
             * workspace_unacknowledged). An encrypted blob opens under one binding
             * and no other, so a learning of the content writes the binding it
             * was confirmed under, the row's, with it (workspace_learning): a
             * record bound to the row keeps its own, and one dotta never owned
             * takes the row's — on such a record the binding names the row a
             * load last learned its content under, which its blob opens under
             * and an absence and an edit ask of it (classify_absent,
             * core/workspace.h workspace_item_route), and no reassignment reads
             * one (workspace_reassigned, workspace_unlearned). A record dotta
             * owns, bound to another row, is the reassignment or the rename an
             * ownership event moves onto this row: no learning moves it, so it
             * takes the slow path on every load until apply's acknowledgement
             * does, the stat above riding that ownership event. */
            if (!workspace_unacknowledged(row, record)) {
                item->confirmation |= DIVERGENCE_CONTENT;
            }
        } else if (cmp_result == CMP_DIFFERENT && !base && !git_moved) {
            /* Over no base, disk found none of the row's — no record, or one of
             * the row's kind that confirmed none, which was never owned
             * (core/state.h), so the record can take the answer whatever row it
             * names (workspace_learning) — and the record is owed the bytes'
             * answer: a blob the row's own branch held at its name, or the bytes
             * kept unconfirmed at the view's head. The bases' ask completes it
             * once the join is done, or drops it where no answer can be kept
             * (workspace_ask_bases). A record of another kind is Git's move
             * already, the kind's base, and owes no such answer. */
            item->confirmation |= DIVERGENCE_CONTENT;
        }

        /* Second question — ours vs base — asked once, where it can change the
         * verdict: Git moved past a base, and the first question found a difference
         * (of bytes or of kind) although the stat triple did not vouch for disk
         * (touch(1), an editor's rename-write, a fresh checkout) and disk may
         * still be the copy dotta last confirmed. The gate's two halves: a base,
         * whose bytes the question reads — a record that confirmed none answered
         * at the first rung, a directory by its kind, or answers not at all,
         * the edit taken as real — and Git's move past it, since a base equal
         * to theirs deduces the answer from the first.
         *
         * Put to the base's own kind and its own bytes (workspace_compare_base)
         * — each question is put to the side it compares against, where the first
         * is put under the row's. The kind is what makes the two verdicts one:
         * a base the row has since retyped is a link where a file now stands,
         * and reading disk as the row's kind hashes a regular file the user wrote
         * against the link's target — Git hashes a target exactly as it hashes
         * content — and calls it exactly what dotta deployed. A node of neither
         * kind is not the pair dotta confirmed whatever its bytes, and answers
         * as another kind with nothing read; nor is a file of the base's kind
         * at another length than its stat holds, which answers as other bytes,
         * with nothing read either.
         *
         * A failed look answers nothing and leaves disk_at_base false: the edit
         * is taken as real (CONTENT, or TYPE across kinds), the conservative
         * answer — STALE still holds, because git_moved is a fact about the row
         * and the record. Its error is dropped, at most one per path. */
        if (base && git_moved && (cmp_result == CMP_DIFFERENT || cmp_result == CMP_TYPE_DIFF)) {
            compare_result_t at_base;
            err = workspace_compare_base(ws, item, &at_base);

            disk_at_base = !err && at_base == CMP_EQUAL;
        }
    }

    /* Set divergence flags based on comparison result */
    switch (cmp_result) {
        case CMP_EQUAL:
            /* Content and type match - no divergence from content comparison.
             * The claim is checked below. */
            break;

        case CMP_DIFFERENT:
            /* ours ≠ theirs — name which side moved; both can have */
            if (!disk_at_base) item->divergence |= DIVERGENCE_CONTENT;
            if (git_moved) item->divergence |= DIVERGENCE_STALE;
            break;

        case CMP_TYPE_DIFF:
            /* The occupant is not the row's kind (file ↔ symlink, or a directory,
             * FIFO, socket or device standing on the row): ours ≠ theirs on the
             * kind, the content's axis across kinds — the frame across kinds,
             * which names which side moved as the bytes' arm above does, TYPE
             * in CONTENT's place. When Git moved the kind out from under the
             * node dotta last saw, untouched, the second question above answers
             * it: an occupant that is exactly what dotta confirmed, kind and
             * content — or dotta's own directory, which holds no content — diverges
             * by Git's move alone — STALE, and this is the arm the fast path
             * lands in for a confirmed copy, having answered the comparison off
             * the base's pair instead of a read. At the record's node Git moved
             * by construction: the record is then the occupant's kind, which is
             * not the row's. Git moved and disk left that node too — the base's
             * kind with other bytes, a node of the record's kind whose bytes
             * dotta never confirmed, a third kind of node, a read that failed —
             * is both sides moved: TYPE, the kind a capture would commit, beside
             * STALE, the move it would commit over (the route's CONFLICT). No
             * record, or one Git did not move past, is TYPE alone: the user's
             * kind where a base confirmed the node's bytes, of whichever profile's
             * file the route asks, and where none did a kind no base attributes
             * (the route's UNCONFIRMED, for the pair a capture commits). One
             * question, asked under the record's own kind, whichever path asked it.
             *
             * Either way the look stands at another kind than the row's, so the
             * claim is not asked of it; the sources ride along, the same shape
             * as every early return, so a pending reassignment does not vanish
             * behind a type change. */
            if (!disk_at_base) item->divergence |= DIVERGENCE_TYPE;
            if (git_moved) item->divergence |= DIVERGENCE_STALE;
            return;

        case CMP_MISSING:
            /* The look itself met ENOENT/ENOTDIR: the path vanished between the
             * lstat above and the content read. The verdict is absence, and the
             * look follows the verdict — the one retraction of a look in the
             * whole load, its one writer beside look: a read that met absence
             * against a look that said a file stood there is the truer answer
             * about the path. So a path with no record is owed no observation
             * here, the flush observing off the look — the record follows the
             * run's verdict, never a moment the run itself outlived — and the
             * phases after the join read absence and index nothing, where an
             * identity left standing would vouch for a vanished file and could
             * meet a reused inode. Absence is then classified as the lstat's
             * is, above, and the claim is not asked. */
            item->occupant = FS_OCCUPANT_NONE;
            item->state = classify_absent(row, record);
            return;
    }

    /* CLAIM CHECKING (workspace_analyze_claim)
     *
     * The look stands at the row's kind: the switch returned on absence and on
     * another kind, the two verdicts under which the stat says nothing about
     * the row. The claim reads the load's one look — the stat the content verdict
     * was made from — for no extra syscalls.
     */
    workspace_analyze_claim(item);
}

/**
 * Compare an orphan's copy against its record
 *
 * The file analysis's comparison (workspace_analyze_file), asked of an orphan:
 * filesystem state against what dotta last confirmed there.
 *
 * An orphan asks one question — is disk still what dotta put there? — so prune
 * safety is measured against the record, never against a view blob: Git may have
 * moved on after the deployment and before the path left scope, and that move
 * is not the user's edit. The record is the honest reference on every axis —
 * its kind, blob and stat for the content, its mode, owner and group for the
 * claim — the claim dotta last saw the path stand on or put there (core/state.h
 * state_record_t), which follows every agreement a load finds or a fix makes
 * (core/workspace.h workspace_load, workspace_learn), so a claim Git moved and
 * disk followed while the path was active is measured as the one disk stands
 * on, not as an edit. Never what the row later came to claim, after the path
 * left scope. DIVERGENCE_STALE is therefore never written here, nor
 * DIVERGENCE_CLAIM_MOVED: no row stands to have moved, and prune safety turns
 * on whether disk left what the record holds (workspace_claims_left).
 *
 * Precondition: the record carries a confirmed blob, and the look found the
 * record's own kind standing. Its one caller, workspace_measure, compares only
 * a file whose record confirmed one — a copy dotta owns, an overridden one, or
 * dotta's node above a row — and leaves the rest unmeasured; and each of its
 * own callers measures a look of the record's kind alone — the orphan analysis
 * releases another node before any measure (workspace_analyze_orphans), and the
 * join measures a node only where its own kind stands (workspace_obstructs) —
 * so the copy measured here is always of its record's kind.
 *
 * Architecture:
 * - Uses the record alone (kind, base_oid, stat, mode, owner, group)
 * - The content against the record's own pair, the question the file analysis's
 *   second question asks too (workspace_compare_base): the stat — a match means
 *   the exact node dotta wrote, no hashing — else the length off the look, which
 *   needs no read, else one read of the record's blob
 * - The claim checked against the record's (workspace_claims_left)
 * - Single-stat-per-file (the caller's look, which nothing below retakes)
 *
 * A measure that can fail says so: the look's error is returned and the caller
 * decides what a failure to look means, which is the rule the file analysis already
 * keeps for its own (never fatal to the load; the item holds the class and the
 * bit). Nothing is guarded here — the one caller cannot pass a NULL, and a break
 * that reached this would rather crash than be read as a silent [unverified].
 *
 * @param ws Workspace (provides the run's content reader)
 * @param item The orphan's item: its record, with a non-zero base_oid, and the
 *             look taken at the record's path, which found the record's own kind
 *             standing (must not be NULL). The path bits the compare finds are
 *             added to its divergence, which the ladder hands in with none —
 *             only where the compare was made, so a failed look leaves it as it
 *             came
 * @return The look's error when the compare could not be made; NULL otherwise
 */
static error_t workspace_compare_orphan(workspace_t *ws, workspace_item_t *item) {
    const state_record_t *record = item->record;

    /* Step 1: Content comparison
     *
     * The record's own pair under the caller's look (workspace_compare_base):
     * the stat first, so the exact node dotta wrote is recognised without loading
     * or hashing anything, then the length off the look, then one read of the
     * record's blob, the one dotta last confirmed disk against. The kind rung
     * between them passes, the look being of the record's kind (the precondition).
     * The caller guarantees a base, and the store holds none of another size
     * (CHECK).
     */
    compare_result_t cmp_result;
    error_t err = workspace_compare_base(ws, item, &cmp_result);
    if (err) {
        /* Cannot classify, load, decrypt, or compare — no key in reach, a blob
         * a held key refuses, an unsupported cipher version, an I/O error, a
         * blob missing from the repository. Handed back whole: the caller folds
         * its class onto the item and the orphan reads unverified, which is what
         * the file analysis does with the same causes at the same step
         * (workspace_analyze_file). */
        return err;
    }

    /* Step 2: Interpret comparison result
     *
     * Use switch statement (not if-else) for exhaustive handling.
     */
    switch (cmp_result) {
        case CMP_EQUAL:
            /* Content and kind match - continue to the claim */
            break;

        case CMP_DIFFERENT:
            /* Disk left the blob dotta deployed */
            item->divergence |= DIVERGENCE_CONTENT;
            break;

        case CMP_MISSING:
            /* The look itself met ENOENT/ENOTDIR: the file was removed after
             * the caller's single lstat but before the comparison function read
             * its contents.
             *
             * Report as DIVERGENCE_NONE — the orphan was already removed by hand.
             * The copy reads as the prune candidate its look said it was, and
             * cleanup's execute re-probes presence before it unlinks
             * (core/cleanup.c cleanup_execute): nothing is removed, and the record
             * retires as a reclaim — or, dotta's node above a row, as the untouched
             * copy its landing replaces, whose unlink finds nothing, which is
             * its success (core/deploy.c clear_occupant). The claim is not asked:
             * a mode question over what is not there answers nothing.
             *
             * The look is not retracted, where the file analysis retracts its
             * own (its CMP_MISSING arm): what was built from it stands — the
             * entries index (workspace_load), and a node's note, which withheld
             * every look beneath it before this read — so a retraction could
             * take back neither. A stale entry can only keep a new file standing
             * on the reused inode from being offered for one run — the direction
             * every false answer of the index takes (workspace_index_entries). */
            return NULL;

        case CMP_TYPE_DIFF:
            /* Never: the look is of the record's kind (the precondition), and
             * both of the compare's kind rungs read that one look */
            CHECK_ARG(false, "a measured orphan stands as its record's kind");
    }

    /* Step 3: Claim checking
     *
     * The look stands at the record's kind: the switch returned on absence, and
     * another kind is never measured. Read off the caller's look, the one stat
     * the content verdict was made from, for zero extra syscalls.
     */
    item->divergence |= workspace_claims_left(record, &item->st);

    return NULL;
}

/**
 * The order of two looks by the entry each found: device, then inode
 *
 * The pair one lstat names. Compared and never subtracted: dev_t is signed on
 * some platforms and unsigned on others, and a difference is not an order. The
 * one rule entry_order sorts by and workspace_find_entries searches by.
 */
static int identity_order(const struct stat *a, const struct stat *b) {
    if (a->st_dev != b->st_dev) return a->st_dev < b->st_dev ? -1 : 1;
    if (a->st_ino != b->st_ino) return a->st_ino < b->st_ino ? -1 : 1;

    return 0;
}

/**
 * The entries' order (qsort's): by the identity each item's look found
 *
 * An entry is an item, standing where its look found it (workspace_index_entries),
 * so every entry standing on one file is adjacent and workspace_find_entries
 * reads the run.
 *
 * No axis in the name, where workspace_kind_order carries one: an item can be
 * ordered by any of the things it holds, and an entry by its identity alone.
 */
static int entry_order(const void *a, const void *b) {
    const workspace_item_t *const *ea = a;
    const workspace_item_t *const *eb = b;

    return identity_order(&(*ea)->st, &(*eb)->st);
}

/**
 * The entries standing on one file: the first, and how many
 *
 * The lower bound of the identity the caller's lstat gave, then the run of equals
 * — two rows on one file through a hard link, or two spellings of one entry both
 * enabled (the two-writers class, infra/mount.h), are adjacent by the sort, in
 * an order within the run the sort does not fix (qsort is not stable, and the
 * comparator reads identity alone) and no reader may depend on.
 *
 * An empty answer is the empty index's and never a mode: the gate that builds
 * the index is the two readers' own preconditions spelled once (workspace_load),
 * so every ask is made on a load it exists in. A reader outside that gate would
 * read "nothing stands here" for "nobody looked", which on the orphan arm means
 * prunable. workspace_find_root's verb, for the same question over the other
 * (dev, ino) array.
 *
 * @param ws    Workspace (must not be NULL)
 * @param st    The subject's own lstat; its identity is the key (must not be NULL)
 * @param count Receives how many entries stand there (must not be NULL)
 * @return The first of the run, or NULL when none stands there
 */
static const workspace_item_t *const *workspace_find_entries(
    const workspace_t *ws, const struct stat *st, size_t *count
) {
    size_t lo = 0;
    size_t hi = ws->entry_count;

    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;

        if (identity_order(&ws->entries[mid]->st, st) < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    size_t n = 0;
    while (lo + n < ws->entry_count &&
        identity_order(&ws->entries[lo + n]->st, st) == 0) {
        n++;
    }

    *count = n;
    return n > 0 ? &ws->entries[lo] : NULL;
}

/**
 * The directory a path is an entry of, by identity
 *
 * stat(2) of the parent, through a link standing at any rung — the chain two
 * spellings of one entry differ in (cleanup's cleanup_refused takes the parent
 * the same way). The one bound is the buffer's: a key that was just lstat'ed
 * fits in PATH_MAX, the kernel's own bound on a path, and so does its parent —
 * one that would not answers as a look that did not happen, which is its one
 * caller's rule for it.
 *
 * @param path A key (must not be NULL)
 * @param st Receives the parent's stat (must not be NULL)
 * @return true when the parent was stat'd
 */
static bool stat_parent(const char *path, struct stat *st) {
    size_t len = path_parent_len(path);
    char parent[PATH_MAX];

    if (len >= sizeof(parent)) {
        return false;
    }

    memcpy(parent, path, len);
    parent[len] = '\0';

    return fs_stat(parent, st) == 0;
}

/**
 * Do two spellings that reach one file name one directory entry?
 *
 * Asked only once the file is one: the caller met `other` among the entries
 * standing on the (dev, ino) `st` names. A file with one name is one entry however
 * it is spelled — st_nlink counts the names — and so is a directory, whatever
 * its st_nlink says (2 + children: the '.' and '..' links, never a second name,
 * POSIX forbidding user-created directory hard links). So a link no binding names,
 * a target bound through a link, the dangling link under two spellings and a
 * name the volume folds (case, Unicode normalization: one entry at two strings,
 * measured deleting an active file through a name compare) all pair here.
 *
 * A multiply-linked regular file has several names, and two of its spellings
 * are one entry only when they name it the same way in one directory: the names
 * by bytes, the directories by identity. Two hard links are two entries — unlinking
 * one leaves the other — so the one that is this name in this directory is this
 * path, and no other is. A parent that cannot be stat'd pairs nothing: the orphan
 * stays an orphan, the leaf stays an offer, the way every failed look in this
 * file is the item's and never the load's.
 *
 * The one shape the bytes cannot see: a multiply-linked file spelled two ways
 * in one directory by the volume's own fold. Two hard links cannot bear such
 * names in one directory — the volume refuses the second — so it takes a hard
 * link elsewhere as well, and the pair reads as two entries. Stated, not closed.
 *
 * @param path The subject's key (must not be NULL)
 * @param other A key standing on the same (dev, ino) (must not be NULL)
 * @param st The subject's lstat — nlink and the mode are the inode's, which both
 *           spellings share (must not be NULL)
 */
static bool same_entry(const char *path, const char *other, const struct stat *st) {
    if (st->st_nlink == 1 || S_ISDIR(st->st_mode)) {
        return true;
    }

    struct stat parent;
    struct stat other_parent;

    /* The names by bytes, each read from its key's last separator on — a key is
     * absolute (base/path.h path_folded), so it holds one — then the directories
     * by identity */
    return strcmp(strrchr(path, '/'), strrchr(other, '/')) == 0 &&
           stat_parent(path, &parent) && stat_parent(other, &other_parent) &&
           parent.st_dev == other_parent.st_dev && parent.st_ino == other_parent.st_ino;
}

/**
 * Does a row of the view stand on the entry a path names, under another spelling?
 *
 * The partition asked by string — no row stands at the path, or it would not be
 * an orphan; the scan's leaf probe asked the view by the walk's spelling — and
 * this asks of the entry: is there a row of the view whose file is this file
 * (workspace_find_entries), whose key is a spelling of this very entry
 * (same_entry)? `st` is the caller's own lstat of `path`, which both readers of
 * the entries hold, so an ask costs a binary search and, for a hard link, two
 * stats of parents. It allocates nothing and cannot fail: a failure here would
 * have to read as "no row", which on the orphan arm means prunable.
 *
 * Whether one stands, never which: any row that pairs, in an order the sort does
 * not fix — a scan root is a selection with a winner (workspace_find_root); this
 * is not. An active item carries its row and an orphan none (the partition bears
 * an orphan with no row, and nothing gives it one), which is how this tells the
 * view's entries from the record's — and why the orphan asking, which the index
 * holds on its own entry, is never its own answer.
 *
 * Reader: the orphan analysis's guard, ahead of every arm that would remove the
 * copy — a stale key of an active path is released, never pruned, whatever its
 * order, its owner or Git's answer, and whoever's row; the row the record's binding
 * names standing on the same entry was the special case of this the compare here
 * used to make.
 */
static bool workspace_row_stands(
    const workspace_t *ws, const char *path, const struct stat *st
) {
    size_t count = 0;
    const workspace_item_t *const *entries = workspace_find_entries(ws, st, &count);

    for (size_t i = 0; i < count; i++) {
        if (entries[i]->row && same_entry(path, entries[i]->filesystem_path, st)) {
            return true;
        }
    }

    return false;
}

/**
 * Does any item stand on the entry a path names, under another spelling?
 *
 * workspace_row_stands' question asked of every item, a row's or a record's: a
 * path the view claims or the record remembers is no discovery, and this is that
 * rule read by identity — a row or an orphan record at another spelling of the
 * child's entry keeps the child undiscovered, exactly as the same row or record
 * at the child's own spelling does. Without it one screen promised a commit and
 * a deletion of one file. Whether one stands, never which: any item that pairs,
 * in an order the sort does not fix.
 *
 * Reader: the untracked scan's leaf probe.
 */
static bool workspace_item_stands(
    const workspace_t *ws, const char *path, const struct stat *st
) {
    size_t count = 0;
    const workspace_item_t *const *entries = workspace_find_entries(ws, st, &count);

    for (size_t i = 0; i < count; i++) {
        if (same_entry(path, entries[i]->filesystem_path, st)) return true;
    }

    return false;
}

/**
 * Does the look find the claim's own kind standing at its key?
 *
 * The three ways a key fails to name an entry its claim may vouch by, in one
 * expression — and each of them drops rather than keeps:
 *   - nothing stands there: [undeployed], or a chain whose component is no
 *     directory. An absent row is not the entry a present orphan stands on;
 *   - nothing was read: a look that failed (EACCES, ELOOP, EIO) or one never
 *     taken, beneath a squatter, where a look would have reached the squatter's
 *     target and vouched for something that is not this path's. Both are UNKNOWN
 *     and neither may vouch, which is why this need not tell them apart;
 *   - another kind of node holds the place — a directory claim with a symlink
 *     or a file in it, a file claim with a directory: a squatted claim's own
 *     look is the squatter's, so the entry it names is exactly the one every
 *     verdict refuses. It is why a proper-ancestor probe cannot stand alone:
 *     that one answers for ancestors, so a claim whose own path is squatted is
 *     one rung past its reach.
 *
 * Read by workspace_index_entries' two passes, over each item's own kind — a
 * row's or a record's. The scan's roots ask a narrower question of their own
 * items directly: over the directory items the kind is a constant, and what they
 * want is a directory to enumerate. Over path_kind_t, which is coarser than the
 * node a type stands as (core/workspace.h workspace_type_occupant), and on purpose:
 * a link at a file key names the entry it stands on. The finer kind is read where
 * the question is another — the orphan analysis's retyped arm, whether what dotta
 * last saw there is gone (workspace_analyze_orphans), workspace_obstructs, whether
 * dotta's own node stands above a row, and core/deploy.c occupant_conflicts,
 * because deploy must replace a link with a file and back — each a different
 * question that happens to look alike.
 *
 * @param occupant What the look found (workspace_item_t)
 * @param kind The kind the claim names — the item's own, a row's or a record's
 */
static bool workspace_claim_stands(fs_occupant_t occupant, path_kind_t kind) {
    if (occupant == FS_OCCUPANT_NONE || occupant == FS_OCCUPANT_UNKNOWN) {
        return false;
    }

    return (occupant == FS_OCCUPANT_DIRECTORY) == (kind == PATH_KIND_DIRECTORY);
}

/**
 * Where every row and every orphan record stands, by identity
 *
 * An entry is a name in a directory; a key is one spelling of it, and the two
 * facts the load holds about a path — a row of the view, a record — are keyed
 * by spelling. This is the one place the load reads the entry itself: each item
 * whose look found its claim's kind standing, sorted by the (dev, ino) that look
 * found, so a reader's ask is a binary search (workspace_find_entries). Built
 * once per load for the two verbs that act on an entry through a string, and
 * met by identity and never by string: both readers asked the strings first,
 * and this answers only where they could not.
 *
 * Two passes over two disjoint arrays — the active items, each standing at its
 * row's key, and the orphans, each exactly a record no row stands at — so an
 * entry is a row's or a record's and never both: an active item carries its row,
 * an orphan none, which is how workspace_row_stands tells them apart. Whether a
 * key may vouch at all is workspace_claim_stands, one rule read over both; every
 * false answer drops rather than keeps — a release where a prune was right or
 * an offer deferred a run, never an active file pruned or offered twice — which
 * is the direction a third reading would have to be argued in.
 *
 * No look is taken here: each item's is the one the join took, a row's or a
 * record's (workspace_load), so the entry indexed is the item analyzed on it
 * and the two cannot disagree. That is also what makes the load's rule — no look
 * beneath a squatter (workspace.h workspace_displaced_t) — exact here for both
 * authorities: an item beneath a squatter that reaches it was never looked at,
 * reads UNKNOWN, and vouches for nothing. Legal because the join is not a caller's
 * to decline (workspace_load) — were it optional, an index built from it would
 * answer differently by which analyses a caller asked for, and the leaf probe's
 * record guard is exactly where that would be felt (workspace_options_t).
 *
 * One allocation sized by the two arrays, and a sort.
 *
 * Readers: workspace_row_stands (the orphan analysis's guard),
 * workspace_item_stands (the untracked scan's leaf probe).
 *
 * @param ws Workspace (must not be NULL)
 */
static void workspace_index_entries(workspace_t *ws) {
    size_t active_count = ws->dir_count + ws->file_count;

    ws->entries = arena_calloc(
        ws->arena, active_count + ws->orphan_count, sizeof(*ws->entries)
    );

    for (size_t i = 0; i < active_count; i++) {
        const workspace_item_t *item = ws->active[i];

        if (workspace_claim_stands(item->occupant, item->item_kind)) {
            ws->entries[ws->entry_count++] = item;
        }
    }

    for (size_t i = 0; i < ws->orphan_count; i++) {
        const workspace_item_t *item = ws->orphans[i];

        if (workspace_claim_stands(item->occupant, item->item_kind)) {
            ws->entries[ws->entry_count++] = item;
        }
    }

    qsort(ws->entries, ws->entry_count, sizeof(*ws->entries), entry_order);
}

/**
 * Measure a copy dotta answers for — or say whose refusal kept it from being
 * measured
 *
 * A file: disk against what dotta last confirmed there (workspace_compare_orphan);
 * one whose record confirmed nothing has nothing to be measured against, and is
 * left unmeasured. A directory: nothing to measure — what is left in it is read
 * once the ladder is done, where it decides the release (workspace_analyze_orphans)
 * — only whether it can be: one dotta cannot stat or cannot read is unverified,
 * as an unstattable file is, until the user can say what is in it.
 *
 * Each arm answers one question and only that one — whose refusal, if any — in
 * the item's fault, the whole of what a copy dotta could not measure carries,
 * whoever refused. The compare's error is classed at the call, the producer still
 * handing it back for the caller to decide what a failure to look means
 * (workspace_compare_orphan). An item handed in carries no fault but its look's
 * (workspace_look): the one arm of the orphan analysis that writes another, a
 * departure UNVERIFIED, leaves the copy unmeasured and never prunable.
 *
 * A sealed file is read where its stat moved and its length did not, or where
 * no stat was ever recorded — no learning reaches an orphan, so the read recurs
 * at every load — so a load that may ask for the key asks here, whatever its
 * scope: apply's, and every load at dotta's node above a row, as every load reads
 * a sealed view squatter's base (stated); over a pipe it reads a line of its
 * input as the passphrase (crypto/keymgr.h).
 *
 * Readers: the orphan analysis's arms that keep the copy dotta's — position beneath
 * a blob, and the owned tail, a file its history leaves dotta's to prune, held
 * or deleted, and a directory, which no history is asked of
 * (workspace_analyze_orphans) — and the join's look at dotta's node above a row,
 * whose class every path beneath it reads (workspace_look_orphan). A fact, not
 * a verdict: cleanup's still skips a prunable copy for a divergence or a reason
 * of its own, and an overridden copy's and a node's is the consent their landing
 * asks (core/deploy.h deploy_clearance) — a directory's status's alone, its landing
 * reading what it holds afresh.
 *
 * @param ws Workspace (provides the run's content reader)
 * @param item The orphan's item, beneath no squatter and not absent: an occupant
 *             of its record's kind, or one whose look failed, its fault the look's
 *             (must not be NULL)
 */
static void workspace_measure(workspace_t *ws, workspace_item_t *item) {
    /* Present but unstattable, either kind: nothing to measure the copy with,
     * and the look said whose refusal it was */
    if (item->occupant == FS_OCCUPANT_UNKNOWN) return;

    if (item->item_kind == PATH_KIND_DIRECTORY) {
        /* A directory: read for the release's readdir, search for the walk's
         * look at an entry named like OS metadata (fs_directory_emptiness). Any
         * failure leaves it unmeasured, and the errno, faccessat's, says whose. */
        if (fs_eaccess(item->filesystem_path, R_OK | X_OK) < 0) {
            item->fault = workspace_code_fault(error_errno_code(errno));
        }
    } else if (workspace_base(item->record)) {
        /* A file, against the blob its record confirmed. One whose record confirmed
         * none — a copy dotta only observed, under a claim still held — has nothing
         * to be measured against, and stays unmeasured. */
        item->fault = workspace_error_fault(workspace_compare_orphan(ws, item));
    }
}

/**
 * A record's look in the join, and the class of dotta's node where it is one
 *
 * The look (workspace_look), and where it noted dotta's own node above a row
 * (workspace_obstructs), the class every path beneath it reads, off the copy's
 * measure (workspace_measure): STALE where the copy is untouched (core/workspace.h
 * workspace_untouched), CONFLICT where it is not — the directory analysis's
 * refinement of a view row's squatter (workspace_analyze_directory), for the
 * squatter a record proves dotta's. Measured here, on every load and before any
 * look beneath, because every look beneath reads the class; the rest of the
 * record's verdict is the orphan analysis's, where a load asks for one.
 *
 * @param ws Workspace (must not be NULL)
 * @param item An orphan's item (must not be NULL)
 */
static void workspace_look_orphan(workspace_t *ws, workspace_item_t *item) {
    workspace_squatted_t *squatted = workspace_look(ws, item);

    /* A record's memory has no class to refine */
    if (!squatted || squatted->claim == WORKSPACE_DISPLACED_RECORD) return;

    workspace_measure(ws, item);
    if (workspace_untouched(item)) squatted->claim = WORKSPACE_DISPLACED_STALE;
}

/**
 * Is a directory orphan's entry transient? — the release's readdir looks past
 * it (sys/filesystem.h fs_directory_emptiness)
 *
 * An orphan the ladder left a scope exit's (ORPHANED) is transient: some run of
 * dotta's removes it, or skips it until one can, so it keeps nothing in the
 * directory for good. Anything else keeps the directory: an orphan the load
 * released, a directory among them, decided before its parent
 * (workspace_analyze_orphans); a node no record names, the user's — a row's is
 * answered before the readdir. No displaced orphan is met: its squatter stands
 * between it and every directory the readdir reads. Nor is a landing's: dotta's
 * node above a row, or a copy beneath a standing blob, has its row beneath the
 * directory, which the view releases before any readdir. Met by the spelling
 * the walk joined, the record's own key: an orphan recorded under another spelling
 * of its path is a stranger here, which keeps the directory — a release, never
 * a prune (stated).
 *
 * Asked while the orphan analysis is still deciding, so every orphan is searched
 * (workspace_find_item), the analyzed bound not yet set.
 *
 * @param entry The entry's full path (must not be NULL)
 * @param ctx The workspace
 * @return Whether the directory may be empty without it
 */
static bool workspace_transient(const char *entry, void *ctx) {
    const workspace_t *ws = ctx;
    const workspace_item_t *orphan = workspace_find_item(ws->orphans, ws->orphan_count, entry);

    return orphan && orphan->state == WORKSPACE_STATE_ORPHANED;
}

/**
 * The asked items' order (qsort's): by the profile each is from
 *
 * An owned file orphan's record's, a noted file's row's: the two asks' runs,
 * one a profile (workspace_ask_departures, workspace_ask_bases). Within a run
 * the order is the sort's and nothing reads it: each history orders what it is
 * asked itself.
 */
static int workspace_profile_order(const void *a, const void *b) {
    const workspace_item_t *ia = *(const workspace_item_t *const *) a;
    const workspace_item_t *ib = *(const workspace_item_t *const *) b;

    return strcmp(ia->profile, ib->profile);
}

/**
 * Put each content the join noted over no base to its row's own branch — the
 * bytes' second witness — and keep its answer either way
 *
 * The file items whose analysis found disk's bytes none of the row's where no
 * base stands, and noted the bytes' answer owed (workspace_analyze_file): each
 * as the entry it would be at its row's name (infra/content.h content_capture_oid),
 * asked of its row's profile's history at its branch's head, the view's — the
 * head the row's revision was found in (core/manifest.h manifest_head,
 * sys/history.h history_held) — one ask a profile. A blob the history held is a
 * base both sides held — Git at a commit the head reaches, disk now — and the
 * frame reads it as it reads the record's: STALE in CONTENT's place, its claims
 * riding as the join wrote them, the base the item's content. Bytes no commit
 * held, the history read whole, are the item's content kept unconfirmed at that
 * head. A copy the capture refuses and a history read short keep nothing: the
 * note is dropped, and the record keeps what it held.
 *
 * Between the join and the list: every verdict the join wrote is in, and nothing
 * reads one before the list derives the diverged items — the index reads looks,
 * the orphan analysis the view, the index and the orphans' own looks.
 *
 * @param ws Workspace (must not be NULL), its join walked
 */
static void workspace_ask_bases(workspace_t *ws) {
    /* The notes over no base — a content owed where the verdict is CONTENT, which
     * the row's own content noted on CMP_EQUAL is not — by profile, in a frame
     * of the ask's own, taken at the first, so a load with none allocates
     * nothing */
    arena_t *frame = NULL;
    workspace_item_t **noted = NULL;
    size_t noted_count = 0;
    for (size_t f = 0; f < ws->file_count; f++) {
        workspace_item_t *item = ws->active[ws->dir_count + f];
        if (!(item->confirmation & DIVERGENCE_CONTENT) ||
            !(item->divergence & DIVERGENCE_CONTENT)) {
            continue;
        }

        if (!frame) {
            frame = arena_create(0);
            noted = arena_calloc(frame, ws->file_count, sizeof(*noted));
        }
        noted[noted_count++] = item;
    }
    if (!frame) return;

    qsort(noted, noted_count, sizeof(*noted), workspace_profile_order);

    /* Each as the entry it would be at its row's name, sealed as the row's is
     * (content_capture_oid), its triple distilled from the look the capture read
     * its bytes at, which it hands back, and never after the walks: whether that
     * look's mtime second had closed is asked of the clock at the read whose
     * bytes are kept (core/state.h state_stat_from_read). So a copy rewritten
     * between the compare's read and this one is answered as this read found
     * it: one rewritten to the row's bytes reads STALE for this load, its base
     * the row's blob under this read's own look, and clean at the next. The claim
     * stays the join's look's, which an observation reads (workspace_flush): a
     * node renamed over in between keeps the old node's claim beside the new
     * one's content until the next load reads the claim off its own look (stated).
     * A copy the capture refuses — a sealed row's past the cipher's bound, or
     * one gone, replaced or shrunk since the compare read it — has no answer to
     * keep: its note goes, the error dropped, one a path at most (base/error.h
     * "Lifetime"). The captured are compacted in place, each beside its entry,
     * by profile still. */
    history_entry_t *entries = arena_calloc(frame, noted_count, sizeof(*entries));
    state_stat_t *stats = arena_calloc(frame, noted_count, sizeof(*stats));
    size_t entry_count = 0;
    for (size_t i = 0; i < noted_count; i++) {
        workspace_item_t *item = noted[i];
        const manifest_row_t *row = item->row;
        const state_record_t *record = item->record;

        history_entry_t *entry = &entries[entry_count];
        *entry = (history_entry_t){
            .path = row->storage_path,
            .mode = gitops_type_filemode(row->type),
        };
        struct stat st;
        error_t err = content_capture_oid(
            ws->content_cache, item->filesystem_path, entry->mode, entry->path,
            row->profile, row->encrypted, &entry->blob_oid, &st
        );
        if (err) {
            item->confirmation &= ~DIVERGENCE_CONTENT;
            continue;
        }
        stats[entry_count] = state_stat_from_read(&st);

        /* Where the record is of this very entry — the row's binding, these bytes
         * — the history up to its head held none of it, so only what the branch
         * added past it is asked. Any other entry is asked whole: the same bytes
         * capture to another id across a flip of the name's encoding, which an
         * older commit may hold, and another binding's head is another branch's. */
        if (record && manifest_is_claim(row, record->profile, record->storage_path) &&
            git_oid_equal(&record->disk_oid, &entry->blob_oid)) {
            entry->since = record->head;
        }
        noted[entry_count++] = item;
    }

    /* One ask a profile, at its branch's head, the view's — a view over the enabled
     * set holds one for every row's profile — and each holding completes its
     * note or drops it */
    history_holding_t *holdings = arena_calloc(frame, entry_count, sizeof(*holdings));
    for (size_t start = 0; start < entry_count;) {
        const char *profile = noted[start]->profile;
        size_t end = start + 1;
        while (end < entry_count && strcmp(noted[end]->profile, profile) == 0) end++;

        const git_oid *head = manifest_head(ws->manifest, profile);
        history_held(ws->repo, head, entries + start, end - start, holdings + start);

        for (size_t k = start; k < end; k++) {
            workspace_item_t *item = noted[k];
            switch (holdings[k]) {
                case HISTORY_HOLDING_UNREAD:
                    /* A history read short may hold anything, so it keeps nothing */
                    item->confirmation &= ~DIVERGENCE_CONTENT;
                    break;

                case HISTORY_HOLDING_HELD:
                    /* A held blob is the base, STALE in CONTENT's place */
                    item->divergence = (item->divergence & ~DIVERGENCE_CONTENT) | DIVERGENCE_STALE;
                    item->base_oid = entries[k].blob_oid;
                    item->stat = stats[k];
                    break;

                case HISTORY_HOLDING_NONE:
                    /* None, the history read to this head: the entry is kept
                     * and the head beside it. Stated: a blob the store lacked
                     * while a tree named it is held by no history (history_held's
                     * store half), so a store that regains it keeps that none
                     * until disk or the binding moves, a moved head being asked
                     * past this one — the store's half is the head's only where
                     * the store keeps Git's connectivity. */
                    item->disk_oid = entries[k].blob_oid;
                    item->head = *head;
                    item->stat = stats[k];
                    break;
            }
        }

        start = end;
    }

    arena_free(frame);
}

/**
 * Ask each owned file orphan's profile what its history says of the name
 *
 * The files among the owned orphans, by their record's profile, and one ask a
 * profile at the head this load stands on: an enabled profile's, its branch's
 * head the view kept (core/manifest.h manifest_head), none where the view found
 * its branch gone; a disabled one's, its branch's head read by name now
 * (sys/gitops.h gitops_branch_commit), none where the branch is proven gone —
 * every disabled profile's at once (gitops_branches_exist). No head answers every
 * name GONE, and a head every name of the run by one walk of the history behind
 * it (core/profiles.h profile_departures), each name asked past the head its
 * record's history was read to: a branch that moved costs what it added, and a
 * merge the whole of a line that goes round that head (sys/history.h
 * history_path_t). Each answer is the workspace's arena's, borrowed by its item
 * (workspace_item_t's departure); a directory is asked nothing. A disabled
 * profile's head that will not read answers no name of its profile — each keeps
 * no departure, for the second loop to read as UNVERIFIED — and its error is
 * dropped, one a profile, as a presence that will not answer answers none of
 * theirs, one a load: the bound of what a load keeps (base/error.h "Lifetime").
 * The next load reads afresh.
 *
 * @param ws Workspace (must not be NULL)
 * @param owned The owned orphans the first loop passed, either kind
 * @param count How many
 */
static void workspace_ask_departures(
    workspace_t *ws, workspace_item_t *const *owned, size_t count
) {
    /* The files, by profile, in a frame of the ask's own: one run a profile */
    arena_t *frame = arena_create(0);
    workspace_item_t **files = arena_calloc(frame, count, sizeof(*files));
    size_t file_count = 0;
    for (size_t i = 0; i < count; i++) {
        if (owned[i]->item_kind == PATH_KIND_FILE) files[file_count++] = owned[i];
    }
    qsort(files, file_count, sizeof(*files), workspace_profile_order);

    /* Each file's name, asked past its record's head: a copy dotta owns keeps
     * one only where the name was DELETED there (core/state.h state_record_t).
     * Stated, as the bytes' answer is (workspace_ask_bases): a store that loses
     * an object behind that head still reads the deletion the whole store gave.
     * The names are the frame's, their answers the workspace's */
    history_path_t *names = arena_calloc(frame, file_count, sizeof(*names));
    profile_departure_t *departures = arena_calloc(ws->arena, file_count, sizeof(*departures));
    for (size_t i = 0; i < file_count; i++) {
        names[i] = (history_path_t){
            .path = files[i]->storage_path, .since = files[i]->record->head,
        };
    }

    /* The disabled profiles, one a run, every one's branch asked at once whether
     * it stands (sys/gitops.h gitops_branches_exist): however many are gone,
     * the store's packed refs are read once */
    const char **disabled = arena_calloc(frame, file_count, sizeof(*disabled));
    size_t disabled_count = 0;
    for (size_t start = 0; start < file_count;) {
        const char *profile = files[start]->profile;
        size_t end = start + 1;
        while (end < file_count && strcmp(files[end]->profile, profile) == 0) end++;

        if (!state_enabled(ws->state, profile)) disabled[disabled_count++] = profile;
        start = end;
    }
    bool *stands = arena_calloc(frame, disabled_count, sizeof(*stands));
    const error_t asked = gitops_branches_exist(ws->repo, disabled, disabled_count, stands);

    for (size_t start = 0, d = 0; start < file_count;) {
        const char *profile = files[start]->profile;
        size_t end = start + 1;
        while (end < file_count && strcmp(files[end]->profile, profile) == 0) end++;

        /* The head this load stands on. An enabled profile's is its branch's
         * head the view kept, the one its rows' revision was found in, so what
         * its rows lack and what its history says of it are one read of the ref
         * — and its none, the branch the view found gone, answers every name
         * GONE with nothing read. A disabled profile has no head in the view,
         * and its branch's is read now where it stands, in the order the disabled
         * were asked. Which of the two a profile is, the rows the view was built
         * from say (workspace_load: the view current). */
        const git_oid *head = NULL;
        git_commit *commit = NULL;
        error_t err = NULL;
        if (state_enabled(ws->state, profile)) {
            head = manifest_head(ws->manifest, profile);
        } else {
            err = asked;
            if (!err && stands[d]) err = gitops_branch_commit(ws->repo, profile, &commit);
            if (commit) head = git_commit_id(commit);
            d++;
        }
        if (!err) {
            /* Each answer borrowed by its item, and beside a deletion the head,
             * for the flush to keep (workspace_flush): the one answer that read
             * a line to its end and leaves the record as it is. A name the head
             * holds has no line to read, and every other answer lets the copy
             * go, or was read short */
            profile_departures(ws->repo, head, names + start, end - start, departures + start);
            for (size_t k = start; k < end; k++) {
                files[k]->departure = &departures[k];
                if (departures[k].kind == PROFILE_DEPARTURE_DELETED) files[k]->head = *head;
            }
        }
        git_commit_free(commit);

        start = end;
    }

    arena_free(frame);
}

/**
 * Analyze the orphans — the records whose path the view lacks
 *
 * Each was set aside by workspace_partition because no active row names its path:
 * the partition itself is the orphan predicate, and nothing about why a record
 * is here is stored anywhere. Both kinds walk one ladder, the record's kind saying
 * which questions apply, in two loops around the one question a history answers:
 * the first takes each orphan through the rungs that ask nothing of Git, to the
 * ownership gate, and keeps each owned one it passes; between the two, each owned
 * file's profile is asked once, at the head this load stands on — the view's,
 * for an enabled profile — what its history says of every such name
 * (workspace_ask_departures); the second decides each owned orphan, a file by
 * its departure. Then the directories the ladder left a scope exit's walk a pass
 * of their own, which reads the ladder's verdicts on what lies in them.
 *
 * Per orphan, in order — the ancestry, presence, the occupant's kind, the entry,
 * position, above a row and beneath a blob, the ownership gate, then a file's
 * departure, and the relocation read:
 *   - the ancestry: a squatter above the copy — a directory row of the view, a
 *     directory record the looker found squatted, or a link over a record beneath
 *     it — means no look was taken at all, and the record is released with nothing
 *     measured (workspace_squatter_above, and the file analysis for the rule);
 *   - presence, off the look the join took (workspace_look) — either kind, a
 *     dangling link is present: an absent orphan is a reclaim whatever its history
 *     says, which keeps the planners' "absent ⇒ DIVERGENCE_NONE" rule;
 *   - the occupant's kind: a node of another kind than the one the record describes
 *     — a link, a directory or a device where dotta's file was, a file, a directory
 *     or a device where its link was, anything but a directory where its directory
 *     was — is a path dotta's copy has left: what dotta last saw there is gone,
 *     and the node in its place is one dotta has no record of (core/workspace.h
 *     workspace_type_occupant: a record of another kind describes another node),
 *     never dotta's to remove, --force included. Released, tagged [type]. Decided
 *     ahead of the entry, position and the gate, because no entry stands for a
 *     copy that is no longer there, nor is one in a landing's way, and no history
 *     needs asking. An occupant that could not be stat'd is not taken for another
 *     node — it may be dotta's own, unreachable;
 *   - the entry: a row of the view standing on the record's very entry under
 *     another spelling of its path — whoever's — makes the record a stale key
 *     of an active path, RELEASED, so the one copy is never pruned as the old
 *     one (workspace_row_stands). A target bound through a symlink, a HOME spelled
 *     two ways, a name the volume folds; apply adopts the row under its spelling
 *     and retires the key. Asked ahead of every arm that would remove the copy,
 *     a landing's among them: its reason is a fact about the entry, which outranks
 *     every reason about the record or its history. Written whole, nothing
 *     measured, over a node the join measured before the index it reads was built;
 *   - position: dotta's own node above a row (workspace_obstructs) — the record's
 *     own file or link standing where the view's rows beneath it need a directory
 *     — is OBSTRUCTING: the landing's, replaced by the first row beneath that
 *     lands (core/deploy.h), whatever the gate or its history would say: an
 *     observed node as an owned one (any record of dotta's: the bytes are Git's
 *     where it confirmed them, --force's where it did not), a node its history
 *     keeps, in the way all the same. The join measured it and noted it a squatter
 *     of every path beneath it (workspace_look_orphan). Behind the entry, whose
 *     stale key names no node of its own; ahead of the scope exit's reasons,
 *     which position outranks;
 *   - position beneath a blob: a copy beneath a standing blob (core/manifest.h
 *     manifest_blob_above) — a file or link row, whose landing needs everything
 *     beneath its path gone — is OVERRIDDEN, the row kept on the item
 *     (workspace_item_t's blob_above): that landing's, cleared with it
 *     (core/deploy.h deploy_clearance), whatever its profile claims, the gate
 *     or its history would say, and measured as every copy a landing may remove
 *     is. A claim its profile holds that stands nowhere stands beneath a blob
 *     by the view's own rule (core/manifest.h), so it asks no arm of its own.
 *     Never beside the node's arm: a node has rows beneath it, and no row stands
 *     beneath a standing blob. The place, not the look: a copy whose look failed
 *     is overridden all the same, and its landing never removes it;
 *   - the ownership gate: a record dotta never owned — observed, or confirmed
 *     but never deployed — names a path the user put there before it was active.
 *     Released: the copy is left alone, the record retires, and no history is
 *     asked about it;
 *   - the departure of an owned file (core/profiles.h profile_departure_t), what
 *     its profile's history says of the name at the head this load stands on —
 *     an enabled profile's branch's head the view kept, a disabled one's branch
 *     now (workspace_ask_departures): HELD, the profile holds it still — disabled,
 *     the claim moved with its root, or the view reading it at a commit that
 *     lacks the name — and DELETED, every commit that took it named update or
 *     revert, a deletion its profile committed, are dotta's to prune, divergence
 *     permitting; REMOVED, NEVER_HELD and GONE — a commit that took it named
 *     another action or none, no commit of the history took it, the branch is
 *     gone — leave the deployed copy alone (RELEASED). UNVERIFIED — a history
 *     that would not read, the head's own among it — keeps the orphan skipped
 *     until it reads, since a release would retire the record and a prune would
 *     remove the copy and neither is a guess to make — until --force, which lifts
 *     every skip a file carries (core/cleanup.h cleanup_verdict), and so may
 *     remove a copy its history would have released. Skipped and not measured:
 *     no reader shows a bit beside a fault, so a compare would only give the
 *     item a second reason for the one fate it already has. The departure raises
 *     nothing, so a history that would not read is this orphan's skip and never
 *     the load's — the rule the file analysis takes for its own looks. An owned
 *     directory is not asked: it holds no bytes, and what is left in it decides
 *     (below);
 *   - the relocation read, of an owned directory and of an owned file its history
 *     leaves dotta's to prune (HELD, DELETED): one whose claim the view reads
 *     its profile holding elsewhere, of its own kind and standing there or not,
 *     carries the class of the namespace the claim lands in
 *     (workspace_relocation_t), read where the row is found and the row not kept,
 *     and that class picks the fate (cleanup_verdict). Elsewhere is another string,
 *     and where the row stands another entry: a row standing on the record's
 *     very entry was the entry's arm above.
 *
 * Then, deepest first, each directory the ladder left a scope exit's — present,
 * looked at, readable — by what is left in it. One holding what no apply removes
 * — an active path beneath it, on disk yet or not, an orphan the load released,
 * a node no record names — is RELEASED, whatever the run reaches or --force says;
 * one holding nothing but orphans the ladder left a scope exit's, and OS metadata,
 * stays ORPHANED, prunable where a run removes them all, which is cleanup's to
 * say (core/cleanup.h cleanup_preflight); one readable at the measure and not
 * at the readdir carries the fault UNVERIFIED, skipped as one the measure could
 * not read.
 *
 * Divergence for a file the analysis measures — a prunable copy or an overridden
 * one, and a node, which the join measured before it — is disk against what dotta
 * last confirmed there, the record (workspace_compare_orphan); one whose record
 * confirmed nothing is left unmeasured. A directory's verdict is what is left
 * in it, so there is nothing to measure, only whether it can be read: a directory
 * dotta cannot stat, read or search — the path, or a component above it — carries
 * a fault, as an unstattable file does, and is skipped until the user can say
 * what is in it. That is one fs_eaccess per present directory orphan (read and
 * search: the readdir lstat's an entry named like OS metadata to see that it is
 * a file), the measure's (workspace_measure); the readdir is the second pass's,
 * and what is left once a run has acted is cleanup's.
 *
 * This enables status to predict apply behavior (cleanup_verdict reads the same
 * item, and cleanup_skip_reason maps the same fault and bits to the skip):
 * - DIVERGENCE_NONE -> Clean orphan, apply will prune
 * - DIVERGENCE_CONTENT -> Modified, apply will skip
 * - DIVERGENCE_MODE/OWNERSHIP -> The claim changed, apply will skip
 * - a fault -> Cannot verify, apply will skip
 * - WORKSPACE_STATE_RELEASED -> a file's history keeps its copies, dotta never
 *   deployed it, a row of the view stands on this very entry under another spelling
 *   of its path, (with DIVERGENCE_TYPE) another kind of path stands there, or
 *   it is a directory holding what no apply removes; apply releases
 * - WORKSPACE_STATE_OVERRIDDEN -> a blob the view stands is above it; apply clears
 *   it with that blob's landing, unasked where untouched, else under --force,
 *   never where its look failed (core/deploy.h deploy_clearance)
 * - WORKSPACE_STATE_OBSTRUCTING -> the rows beneath need its place; apply replaces
 *   it with a directory for them, unasked where untouched, else under --force
 *   (core/deploy.h deploy_clearance)
 *
 * Presence comes first, so an absent record never reaches a RELEASED arm: whatever
 * its history would have said, it reads [orphaned] [absent] and apply reclaims
 * it. The occupant travels with the item for cleanup's verdict phase, which reads
 * the same look.
 *
 * Each arm writes the orphan's verdict onto its item, the second pass a directory's
 * over the ladder's, and the partition's — ORPHANED, nothing wrong — stands where
 * neither has anything to write. Nothing is listed here: the diverged items list
 * the orphans once both passes are done (workspace_list), up to the bound written
 * last (analyzed_count).
 */
static void workspace_analyze_orphans(workspace_t *ws) {
    if (ws->orphan_count == 0) {
        return;
    }

    /* The owned orphans the first loop passes, for the second: the pass's own,
     * in a frame it frees */
    arena_t *frame = arena_create(0);
    workspace_item_t **owned = arena_calloc(frame, ws->orphan_count, sizeof(*owned));
    size_t owned_count = 0;

    /* The first loop asks no history, and neither loop can fail: a history that
     * would not read is the orphan's skip, and the measure's failures are its
     * fault, dropped at the call that raised it; none is carried out of the
     * pass. */
    for (size_t i = 0; i < ws->orphan_count; i++) {
        workspace_item_t *item = ws->orphans[i];
        const state_record_t *record = item->record;

        /* Beneath a squatter of either authority — a record's memory reaches
         * the orphans, which this is (the reach rule, workspace_displaced_t) —
         * no look was taken (workspace_look), and the item says so: ORPHANED
         * with nothing measured; cleanup's displaced arm releases the copy and
         * apply's settle retires the record. */
        if (item->squatter_above) continue;

        /* The join's look at this record, on its item (workspace_look): never
         * UNKNOWN for "not looked at" here — that record returned above — so
         * UNKNOWN below is a look that failed, its fault the look's. One rule
         * for every orphan, whatever its kind: FS_OCCUPANT_NONE is the orphan
         * already removed by hand (or a component above it no longer a directory)
         * — a reclaim; FS_OCCUPANT_UNKNOWN (EACCES, EIO, ELOOP, …) is assumed
         * present but leaves no usable stat, so nothing of it can be measured,
         * and the look said whose refusal that was, the item's fault
         * (workspace_look):
         * - Status shows [orphaned] beside the fault's word (user visibility)
         * - Apply skips removal (can't verify what we can't stat)
         *
         * Absent: ORPHANED with no divergence — a reclaim whatever its history
         * says. */
        if (item->occupant == FS_OCCUPANT_NONE) continue;

        /* Another node where dotta's copy was (see the doc above): the look found
         * a kind other than the one the record describes, in the look's own words
         * — the record keeps its node as an occupant. An occupant that could
         * not be stat'd is not taken for another node, which is the first term:
         * it may be dotta's own, unreachable. Absence is no kind either, which
         * is why the absence arm above decides first. The record's own node,
         * not the ancestry's: whether a squatter stands above the copy was asked
         * before the look (workspace_squatter_above), and no record that reached
         * here is beneath one; a directory record another node stands in the
         * place of here is the squatter workspace_look noted when it took this
         * very look.
         *
         * What dotta last saw there is gone, and what stands there is a node
         * dotta has no record of, never dotta's to remove, --force included.
         * Released, [type]: the record retires, the path stays. */
        if (item->occupant != FS_OCCUPANT_UNKNOWN && item->occupant != record->kind) {
            item->state = WORKSPACE_STATE_RELEASED;
            item->divergence = DIVERGENCE_TYPE;
            continue;
        }

        /* The guard, ahead of every arm that would remove the copy, a landing's
         * among them: a row of the view stands on this very entry under another
         * spelling of its path — this profile's own claim after its root was
         * re-spelled, another profile's through a link no binding names, a name
         * the volume folds. The record is a stale key of an active path, not a
         * copy left behind — released, and the path stays for the row standing
         * on it; what becomes of that row is apply's adoption, which reads its
         * own gates (cmds/apply.c). Its reason is a fact about the entry, never
         * about the record or its history, so it outranks both: a landing would
         * replace the very node the row stands on; the gate would release on a
         * reason of its own; and the history's answer would only choose between
         * a prune and a skip the entry has already ruled out.
         *
         * By the entry and never by a name compare: a volume that folds case or
         * normalization stands one entry at two strings, and cleanup was measured
         * deleting an active file through that fold. An occupant that could not
         * be stat'd is not asked and falls through: the item's stat is meaningful
         * for a present occupant alone (workspace_item_t), so the two conjuncts
         * keep this order. */
        if (item->occupant != FS_OCCUPANT_UNKNOWN &&
            workspace_row_stands(ws, item->filesystem_path, &item->st)) {
            /* Released whole: a release reads no measure, and the join measured
             * dotta's node here before the index this asks was built
             * (workspace_look_orphan). That node's note stands: the rows beneath
             * its key, displaced by it, skip ANCESTOR with the tracked closer
             * for the one run that retires the record (stated) */
            item->state = WORKSPACE_STATE_RELEASED;
            item->divergence = DIVERGENCE_NONE;
            item->fault = WORKSPACE_FAULT_NONE;
            continue;
        }

        /* Position, ahead of every reason a scope exit gives: dotta's own node
         * above a row (workspace_obstructs). The view's rows beneath need a
         * directory there, so its place is their landing's — replaced by the
         * first of them that lands (core/deploy.h) — whatever the gate or its
         * history would say: an observed node as an owned one, a node its history
         * keeps, in the way all the same. The join measured it and noted it a
         * squatter of every path beneath it (workspace_look_orphan). */
        if (workspace_obstructs(ws, item)) {
            item->state = WORKSPACE_STATE_OBSTRUCTING;
            continue;
        }

        /* Position again, the other place a landing needs: beneath a standing
         * blob (core/manifest.h manifest_blob_above) — a file or link row, whose
         * landing needs everything beneath its path gone. The copy is overridden:
         * that landing's, cleared with it — unasked where it is dotta's copy as
         * dotta confirmed it, under --force where it is not, never where it could
         * not be looked at (core/deploy.h deploy_clearance) — whatever its profile
         * claims, the gate or its history would say: a claim the blob leaves no
         * room, a claim gone, an observed copy as an owned one, a copy its history
         * keeps, in the way all the same. A claim its profile holds that stands
         * nowhere stands beneath a blob by the view's own rule (core/manifest.h),
         * so it asks no arm of its own. Measured, as every copy a landing may
         * remove is (workspace_measure): its line says what changed or could
         * not be read, and the landing's consent reads the same bits. The blob
         * is kept on the item, the answer its state was decided by
         * (workspace_item_t's blob_above): none where none stands. */
        item->blob_above = manifest_blob_above(ws->manifest, item->filesystem_path);
        if (item->blob_above) {
            item->state = WORKSPACE_STATE_OVERRIDDEN;
            workspace_measure(ws, item);
            continue;
        }

        /* The ownership gate: dotta never put this here. Released — the copy is
         * left alone and the record retires — and a look that failed here leaves
         * no fault on it: a release is born of answers (workspace_fault_t). */
        if (record->deployed_at == 0) {
            item->state = WORKSPACE_STATE_RELEASED;
            item->fault = WORKSPACE_FAULT_NONE;
            continue;
        }

        /* Owned: dotta's own copy, which a file keeps for its profile's history
         * to decide, asked of every such name at once between the two loops. A
         * directory holds no bytes, so no history is asked of it: what is left
         * in it decides — released by the pass after both loops where it holds
         * what no apply removes, else cleanup's prune once a run empties it —
         * and the second loop reads where its claim stands now. */
        owned[owned_count++] = item;
    }

    workspace_ask_departures(ws, owned, owned_count);

    /* The second loop: each owned orphan, a file by its departure, then where
     * its claim stands now and what its copy holds */
    for (size_t i = 0; i < owned_count; i++) {
        workspace_item_t *item = owned[i];

        /* A file, by what its profile's history says of its name — none where a
         * disabled profile's head would not read, which no history answered:
         * UNVERIFIED. Held in its type: the conditional's own is int, and only
         * a switch over an enum is held to every value */
        if (item->item_kind == PATH_KIND_FILE) {
            const profile_departure_kind_t departure = item->departure
                ? item->departure->kind : PROFILE_DEPARTURE_UNVERIFIED;

            switch (departure) {
                case PROFILE_DEPARTURE_HELD:
                /* Its profile holds the name still — disabled, the claim moved
                 * with its root, or a view reading the profile at a commit that
                 * lacks the name */
                case PROFILE_DEPARTURE_DELETED:
                    /* A deletion its profile committed, update's or revert's.
                     * Either is dotta's to prune, divergence permitting, and
                     * where its claim stands now is read below — a deleted name's
                     * as a held one's, since the view may read the profile at a
                     * commit that holds it */
                    break;

                case PROFILE_DEPARTURE_REMOVED:
                /* A commit that took it named another action, or none */
                case PROFILE_DEPARTURE_NEVER_HELD:
                /* No commit of the history took it */
                case PROFILE_DEPARTURE_GONE:
                    /* The branch is gone. Left on disk, record retires — so there
                     * is nothing a content comparison would decide — and a look
                     * that failed here leaves no fault on it, as at the gate. */
                    item->state = WORKSPACE_STATE_RELEASED;
                    item->fault = WORKSPACE_FAULT_NONE;
                    continue;

                case PROFILE_DEPARTURE_UNVERIFIED:
                    /* A history that would not read, and neither a release nor
                     * a prune is a guess to make: it stays, and cleanup skips
                     * it (CLEANUP_SKIP_UNVERIFIED) until --force. Not measured,
                     * unlike a copy dotta prunes: no reader shows a bit beside
                     * a fault, so a compare would only give the item a second
                     * reason for the fate it already has. Its class is UNVERIFIED
                     * whatever went wrong: a history is Git's alone, never a
                     * key or a permission — over the look's own where the look
                     * failed too, since no key or privilege settles what Git
                     * could not answer. */
                    item->fault = WORKSPACE_FAULT_UNVERIFIED;
                    continue;
            }
        }

        /* The relocation read: a relocated orphan is one whose claim the view
         * reads its profile holding at another path. The record's own (profile,
         * storage path) pair is asked of that profile's own rows
         * (manifest_lookup_storage), standing or not, and a row found there
         * projects to another string: a claim its profile held at the record's
         * path would stand there, the record no orphan, or stand nowhere beneath
         * a blob, the arm above, and one name places at one path. Where the row
         * stands it projects to another entry too — a root re-spelled under another
         * name of one directory is the guard's above, not a relocation; one
         * standing nowhere was never looked at, and there a re-spelled root reads
         * as a move, which can only add the class's skip. So the claim moved
         * with its root: a re-targeted custom/ binding, a different $HOME. Whether
         * it stands at its new path is that path's precedence, and says nothing
         * of the copy left here. The class picks the fate at cleanup_verdict,
         * and root/ never gets here — its projection is fixed, so a root/ claim's
         * old and new locations are one string and the record was never orphaned.
         * And strictly its own kind: a row of the other kind under the name is
         * the name retyped, another claim, never this one moved — which the row's
         * own type rules out, for a file as for a directory: a file's history
         * speaks of its head, and the view may read the profile at another commit.
         * Asked of every owned directory and of every owned file its history
         * leaves dotta's to prune, held or deleted: one probe of the profile's
         * own rows by name, and a disabled profile has none in the view.
         *
         * The class is read here, where the row is found, and the row is not
         * kept: an orphan item carries none, which is how the entries tell a
         * view's item from a record's (workspace_row_stands), and nothing reads
         * the new location. Which of the two kinds of relocation it is, is the
         * mounting rule of the namespace the claim is named in — the label alone,
         * and no place: a root's binder answers which profile bound that one
         * root, where the question here is whether the namespace is anyone's to
         * re-target (infra/mount.h mount_root_t). The record's name and the row's
         * are one string (manifest_lookup_storage matches it exactly), and a
         * name the view holds was validated where the profile was read, so the
         * projection below asserts nothing not already established. */
        const manifest_row_t *row = manifest_lookup_storage(
            ws->manifest, item->profile, item->storage_path
        );
        if (row && path_type_kind(row->type) == item->item_kind) {
            item->relocation = workspace_label_relocation(label_of(item->storage_path));
        }
        workspace_measure(ws, item);
    }

    arena_free(frame);

    /* What is left in a directory decides its release, and turns on nothing the
     * run decides: a directory holding what no apply removes is released whatever
     * the run reaches or --force says, so the load reads it, of every directory
     * the ladder left a scope exit's — present, looked at, readable — and prune
     * against skip stays cleanup's (core/cleanup.h cleanup_preflight). Deepest
     * first: every path beneath a directory sorts after it in the orphans' order
     * (core/state.h state_records), so walked in reverse each child is decided
     * before the readdir of the directory above it meets its entry. */
    for (size_t i = ws->orphan_count; i-- > 0;) {
        workspace_item_t *item = ws->orphans[i];
        const char *path = item->filesystem_path;

        if (item->item_kind != PATH_KIND_DIRECTORY || item->state != WORKSPACE_STATE_ORPHANED ||
            item->occupant != FS_OCCUPANT_DIRECTORY || item->fault != WORKSPACE_FAULT_NONE) {
            continue;
        }

        /* An active path beneath it holds it for its row, whose landing would
         * create it anyway — asked of the view, which answers for the rows
         * deployment has yet to put there as for those it has, where the disk
         * cannot; else one readdir, stopped at the first entry it cannot look
         * past (workspace_transient). Held in its type: the conditional's own
         * is int, and only a switch over an enum is held to every value */
        const fs_emptiness_t emptiness = workspace_active_beneath(ws, path)
            ? FS_DIR_OCCUPIED : fs_directory_emptiness(path, workspace_transient, ws);

        switch (emptiness) {
            case FS_DIR_OCCUPIED:
                /* Released whole: a released item carries no relocation
                 * (workspace_relocation_t) */
                item->state = WORKSPACE_STATE_RELEASED;
                item->relocation = WORKSPACE_RELOCATION_NONE;
                break;

            case FS_DIR_UNREADABLE:
                /* Readable at the measure and not now — the world moved: nothing
                 * can be said of what is left in it, so it is skipped as one
                 * the measure could not read, never released */
                item->fault = WORKSPACE_FAULT_UNVERIFIED;
                break;

            case FS_DIR_EMPTY:
                /* Nothing but the orphans the ladder left a scope exit's, and
                 * OS metadata: prunable where a run removes them all, cleanup's
                 * to say */
                break;
        }
    }

    /* Every orphan analyzed, by two walks that cannot fail: the diverged items
     * list them from here (workspace_list). */
    ws->analyzed_count = ws->orphan_count;
}

/**
 * The scan root standing at a directory, or NULL
 *
 * A scan root is a tracked directory's item, kept whole: the directory to
 * enumerate, by the spelling its row gave it, which every child joins onto; the
 * owner, whose names, rules and attribution the walk runs under (scan_t); and
 * the look the join took there, whose identity is the key. A registration copies
 * nothing — the item holds its row and its look, and a walk reads what it needs
 * off it — and is no row: the array is the driver's selection among them.
 *
 * Keyed by the directory's identity — the (dev, ino) the join's look found at
 * the spelling it registers — because a traversal must not enumerate one directory
 * twice, and which directory a frame stands in is a fact about the filesystem,
 * not about naming: two tracked rows spelled through different links stand at
 * one directory (a link a binding is declared through, one no binding names, a
 * firmlink, a bind mount), and a walk reaches a directory by whatever spelling
 * its frame joined. Two keys at one directory are two paths to the view and one
 * walk to the scan. One root per directory, so the array is both the boundaries
 * — a walk stops at any of them it meets, by whichever string — and the walks:
 * the driver enumerates each once, in a walk of its own.
 *
 * The entries index (workspace_index_entries) reads the same look off the same
 * items, for the two verbs that act on an entry through a string, and the two
 * are not one structure: a root is a selection with a winner and a mutable
 * registration, an entry a look with a run of equals.
 *
 * Asked by the driver as it registers each tracked directory — is one already
 * standing here? — and by the walk of every directory child — is this another
 * root's? — each against one lstat the caller already took. The answer is the
 * slot, which the registration overwrites. Linear: every tracked directory is a
 * root and is met once as some root's child, so the compares are the square of
 * their count — three hundred is nothing, ten thousand is some twenty milliseconds.
 * A map keyed by the formatted pair is the upgrade if a machine ever shows it.
 *
 * @param roots The registered roots (must not be NULL where count > 0)
 * @param count How many
 * @param st    The directory's lstat; its identity is the key (must not be NULL)
 */
static const workspace_item_t **workspace_find_root(
    const workspace_item_t **roots, size_t count, const struct stat *st
) {
    for (size_t i = 0; i < count; i++) {
        if (roots[i]->st.st_dev == st->st_dev && roots[i]->st.st_ino == st->st_ino) {
            return &roots[i];
        }
    }

    return NULL;
}

/**
 * What one walk of a tracked directory runs under
 *
 * `profile` is the owner of the scan root the walk began at: its own contribution
 * names what the walk finds (core/manifest.h manifest_name, `pending` NULL —
 * the scan admits nothing, and an offer is a file, never an authority another
 * offer composes under), its ignore layers decide what is offered, and every
 * offer is attributed to it. A walk that meets a directory another scan root
 * stands at — by identity, whatever spelling the frame joined — has reached that
 * root and does not enter it: the driver reaches every root directly, in a walk
 * of its own. Nothing here is written by a frame; the struct is one value the
 * recursion passes down, the roots are read through it and never written, and
 * the strings a frame makes live in the walk's scratch, handed down beside it
 * (workspace_scan).
 */
typedef struct {
    workspace_t *ws;                   /* The view, the record, the arena offers live in */
    const workspace_item_t **roots;    /* Every scan root — the boundaries — and how many */
    size_t root_count;
    const char *profile;               /* The owner of the root this walk began at */
    const gitignore_ruleset_t *rules;  /* That profile's layered ruleset */
    source_filter_t *source;           /* The source layer, the builder's; NULL: turned off */
} scan_t;

/**
 * Scan one tracked directory for untracked files, and everything beneath it
 *
 * `directory` is a key — a tracked row's own — and every join beneath it is one
 * too (infra/mount.h: a child joined onto a key is a key), which is what makes
 * the namer's input exact and a leaf's probe hit the key the view holds.
 *
 * The walk descends only into directories the view does not track. A directory
 * child that is a scan root — by identity, whatever spelling this frame joined
 * — is the driver's to enumerate, and the walk stops at it before asking its
 * name or any rule: an owner's exclusion is the owner's, and a walk from outside
 * inherits none of it. Two walks can meet only where their roots are physically
 * nested or coincident, because a walk never follows a link and a joined child
 * is inside the directory that was listed, whatever the spelling. The one entry
 * that is a directory elsewhere is a bind mount inside a tracked directory: it
 * reaches a directory outside every root's subtree, which two walks may then
 * enumerate — the limit a visited set would close, left stated.
 *
 * One question opens both kinds, and it is the view's word at the child's own
 * key: a claim that names its own path settles the child whatever stands there,
 * for no look at all — manifest_is_derived names the one row that names no path,
 * and the walk passes through it as through any unclaimed directory. What the
 * two kinds ask after the look is not the same question: a directory asks the
 * identity — is this another root's? — because a root is reached by whatever
 * spelling a frame joined and the key above answered one of them; a leaf asks
 * whether the record speaks for its path, and then whether a row or a record
 * stands on its very entry. Neither needs the other's: no offer is ever made
 * *at* a directory, so a directory asks no record, and a leaf is reached by a
 * frame that was cleared before it was entered, so a leaf climbs nothing. A
 * directory the record remembers is entered like any other — the view says what
 * belongs at a path whatever stands there, where a record says what dotta put
 * there, which only a look confirms: a record bounds what is offered, never where
 * the walk goes.
 *
 * Nothing beneath a blob the view holds is offered: the view requires a file or
 * a link at the blob's path, so a directory standing in its place is the file
 * analysis's to say, with the remedies beside it, and nothing found in it is a
 * discovery. No climb says so. A walk begins at a scan root, a tracked row, and
 * no row stands beneath a standing blob (core/manifest.h), so no blob stands at
 * or over a root; a frame adds exactly one rung to that — the child's own key,
 * which is the question above — and no frame is entered whose directory a blob
 * stands at. So the rule is the view's own, kept by this walk's induction, and
 * `directory` carries it as a precondition.
 *
 * The order is the order. The view's word first, because a claim that names its
 * own path settles the child whatever stands there and costs no look; the lstat
 * next, because the kind and the identity decide every arm that is left; the
 * occupant skip before the identity and the record, because nothing can hold
 * what it names; the guards before the name, because an ascent is paid only where
 * a name is used and in a tracked directory most leaves are active; the name
 * before the ignore layers, the name being the first layer's subject; the layers
 * before the descent, because an excluded directory is not entered.
 *
 * A best-effort look, and neither a snapshot nor an admission: what the commit
 * can hold at an offered name is the question a profile's draft asks at update's
 * capture (core/profiles.h profile_capture_file). The view's word closes the
 * one class the view can decide for itself and closes no other — a name the
 * profile's tree or its claim sheet cannot hold is still the capture's to refuse.
 *
 * One arrangement the blob rule does not reach, and need not: where a later
 * profile's explicit DIRECTORY claim wins a path an earlier one holds a blob
 * at, the index answers with the directory row, tracked, so the question above
 * settles the child by the view's own word, and the directory is the winner's
 * to enumerate, under the winner's name, in a walk of its own. A derived row
 * stands at a path an explicit claim names in one arrangement alone: a blob that
 * lost its place to the claims beneath it, the place the directory they need
 * (core/manifest.c manifest_layer). Where that blob is the walk's owner's own,
 * the walk does not enter the place. Where the blob's name is the one the owner
 * would give the place fresh, names beneath would compose beneath it, and the
 * stage would refuse them, taking the owner's whole update down; where another
 * name spells the place, they would compose under that name and be admitted,
 * and are not offered — a limit `dotta add <profile> <file>` answers, the name
 * it takes composing past the blob.
 *
 * What kept the frame from looking beneath its directory is its answer, for whoever
 * entered it to say — the driver at a root, the frame above at a child
 * (workspace_add_unscanned): a listing that would not open or read, or a look
 * its directory refuses every entry alike. A directory that left between the
 * look that found it and this listing is an absence, and no answer. Everything
 * else the walk could not do it says itself, at the path, and the siblings go
 * on: a look that failed at a path no claim names — at a rung, the join's look
 * met it at the same key and its item says so — a rule it could not judge, and
 * a directory whose descent came back with an answer. Each is never offered,
 * since what could not be judged may be what Git excludes.
 *
 * @param scan      What the walk runs under (must not be NULL)
 * @param scratch   The walk's: every frame's listing and every entry's strings
 *                  (must not be NULL)
 * @param directory The path this frame enumerates: a key the view holds no blob
 *                  at or over (must not be NULL)
 * @return Whose remedy what kept the frame from looking beneath its directory
 *         is; WORKSPACE_FAULT_NONE where it looked
 */
static workspace_fault_t workspace_scan(
    const scan_t *scan, arena_t *scratch, const char *directory
) {
    CHECK_NULL(scan);
    CHECK_NULL(directory);

    workspace_t *ws = scan->ws;

    /* The frame's listing, in the walk's scratch (sys/filesystem.h fs_listing_t):
     * the whole of it, and the stream closed with it — one open at a time down
     * the recursion rather than one per frame. The frames hold entry names where
     * they would hold directory streams — a deep walk holds no descriptor per
     * level, and pays for the names instead. A directory that left between the
     * look that found it and this listing is an absence (fs_listing_init's
     * NOT_FOUND); one that will not open or read is what kept this frame from
     * looking beneath it, classed and its error dropped — the class is all its
     * item keeps (workspace_error_fault). */
    fs_listing_t listing;
    error_t err = fs_listing_init(&listing, scratch, directory);
    if (err) {
        return error_code(err) == ERR_NOT_FOUND ? WORKSPACE_FAULT_NONE
                                                : workspace_error_fault(err);
    }

    /* Each child is a key joined onto a key (infra/mount.h), and its strings —
     * the path, the namer's copy and its answer — go at the next entry, the frames
     * of its subtree with them: a frame beneath this one lists above them, so
     * `child` stands as that frame's `directory` for the whole subtree. What
     * outlives the entry is an item's, copied where the item is made
     * (workspace_add_untracked, workspace_add_unscanned). */
    for (const char *child; (child = fs_listing_next(&listing)) != NULL;) {
        /* The view's word at the child's own key, before any look. A claim that
         * names its own path settles the child whatever stands there: a blob
         * bounds the walk (the induction above), and a tracked directory is the
         * driver's to enumerate, in a walk of its own, or the [type] the directory
         * analysis already said. Either way the load holds one verdict for the
         * path and says it on its own screen, where the remedies are — the join
         * is every load's (core/workspace.h workspace_options_t), so a path this
         * walk leaves unsaid is one the load has said already. An ancestor claim
         * is the one row that names neither itself nor what lies beneath it
         * (core/manifest.h manifest_is_derived): the walk passes through it as
         * through any unclaimed directory, and a look is paid there, and for
         * what no claim names at all. */
        const manifest_row_t *claim = manifest_lookup(ws->manifest, child);
        if (claim && !manifest_is_derived(claim)) continue;

        /* The owner's own blob at the child: past the question above a derived
         * row stands there, or none — and none would put a standing blob above
         * the child, which no walk runs beneath — so the blob lost its place to
         * the claims beneath it, a place the walk does not enter (the arrangement
         * above) */
        const manifest_row_t *held = manifest_lookup_claim(ws->manifest, scan->profile, child);
        if (held && held->type != PATH_TYPE_DIRECTORY) continue;

        /* One lstat names what stands there — its kind, and for a directory its
         * identity: a symlink is never a directory here. Absence is a skip —
         * the listing and this look are two moments. What no profile can hold —
         * a device, a socket, a FIFO — is not a new file; offered, the capture
         * refuses it by its noun and takes the whole profile's update with it
         * (cmds/add.c reads it the same way). */
        struct stat st;
        path_kind_t kind = PATH_KIND_FILE;
        const fs_occupant_t occupant = fs_lstat_occupant(child, &st);
        switch (occupant) {
            case FS_OCCUPANT_NONE:
            case FS_OCCUPANT_OTHER:
                continue;

            case FS_OCCUPANT_UNKNOWN: {
                /* A look that failed, classed off lstat's errno — its own until
                 * anything else runs (fs_lstat_occupant), so read before the
                 * name is made. The directory's search bit, or the path above
                 * it, refuses every entry alike: this frame could not look beneath
                 * its directory, and its parent says so, once. */
                const workspace_fault_t fault = workspace_code_fault(error_errno_code(errno));
                if (errno == EACCES || errno == ELOOP) return fault;

                /* Any other is this entry's own — a name past PATH_MAX, an I/O
                 * error — and the siblings go on. At a rung the join's look met
                 * it at this very key, and the rung's item says so; anywhere
                 * else no item says it but this one, which cannot tell whether
                 * a directory stood there to look beneath. */
                if (!claim) {
                    workspace_add_unscanned(
                        ws, child,
                        manifest_name(scratch, ws->manifest, scan->profile, child, NULL),
                        scan->profile, occupant, NULL, fault
                    );
                }
                continue;
            }

            case FS_OCCUPANT_DIRECTORY:
                kind = PATH_KIND_DIRECTORY;
                break;

            case FS_OCCUPANT_REGULAR:
            case FS_OCCUPANT_SYMLINK:
                break;
        }

        if (kind == PATH_KIND_DIRECTORY) {
            /* Another scan root's directory — by identity, whatever this frame
             * joined — is that root's to enumerate, in a walk of its own and
             * under its owner's names and rules. Asked of the identity, the one
             * thing the key above could not answer: a root is reached by whatever
             * spelling a frame joins, and the view holds a row at one of them.
             * Asked before the name and before any rule: an owner's exclusion
             * is the owner's, and a walk from outside inherits none of it. */
            if (workspace_find_root(scan->roots, scan->root_count, &st)) {
                continue;
            }
        } else if (claim || workspace_find_item(ws->orphans, ws->orphan_count, child) ||
            workspace_item_stands(ws, child, &st)) {
            /* Whether anything already speaks for the leaf — by its spelling
             * and then by its entry, in descending order of standing. The view
             * holds it: after the question above only a rung can stand here, an
             * ancestor claim with a file in its place — the [type] the directory
             * analysis said as a derived row — and offering it would tell a second,
             * contradicting story about one path. The record holds it: dotta
             * managed the path and has not let go — an orphan for cleanup to
             * prune or release — never a discovery, and a discovery again only
             * once the record is retired; no row stands at the child here, so a
             * record at its spelling is an orphan's. And either of the two under
             * another spelling of the same entry: a row or a record standing on
             * the very file this frame joined its way to — a link no binding
             * names, a root two profiles spell two ways, a name the volume folds
             * — is active or remembered however it is spelled, and offering it
             * would commit one file twice or promise a commit of a copy cleanup
             * is about to prune. All three are the load's own facts, built before
             * the scan runs (workspace_partition, workspace_index_entries), so
             * status and update read one answer whatever else each ran. The
             * identity probe is paid only for a child neither string claimed —
             * the offers. */
            continue;
        }

        /* What this profile calls the child — the claim kept there, else the
         * composition beneath the nearest directory claim above it, else the
         * label of the root it lies under, the word alone where the child is
         * one of this profile's own roots. */
        const char *name = manifest_name(scratch, ws->manifest, scan->profile, child, NULL);

        /* Check if ignored — the ladder's one question (core/ignore.h
         * ignore_verdict): the rules on the mount-relative name, which is "" at
         * a root of this profile — no rule reaches an empty subject
         * (base/gitignore.c), so a root's entries are matched and a root is not
         * — and, where they exclude nothing, the source tree's rules on the path,
         * the lowest layer, so a `!` rule above it re-opens its rung. That one
         * reads where the path physically stands and not the name, so a root
         * standing inside a repository whose rules name it is not entered, which
         * is the answer the directory would get under any other name. */
        ignore_verdict_t verdict;
        err = ignore_verdict(scan->rules, scan->source, name, child, kind, &verdict);

        /* What Git's rules could not judge may be what git excludes, so it is
         * withheld — a file not offered, a directory not entered — and said,
         * once, at the path, whatever stands there: the join asks no rule, so
         * the question is the walk's alone. The failure is classed and dropped,
         * the source layer's answer to every entry its cause reaches
         * (sys/source.h), and the siblings go on. */
        if (err) {
            workspace_add_unscanned(
                ws, child, name, scan->profile, occupant, &st, workspace_error_fault(err)
            );
            continue;
        }
        if (verdict.origin != IGNORE_ORIGIN_NONE) continue;

        /* Settled: a file is offered, and a directory descended. What kept the
         * descent from looking beneath the directory is said at it, whatever
         * stands there — a rung, a directory the record remembers: its listing
         * is the walk's question alone. */
        if (kind == PATH_KIND_FILE) {
            workspace_add_untracked(ws, child, name, scan->profile, occupant, &st);
            continue;
        }
        const workspace_fault_t fault = workspace_scan(scan, scratch, child);
        if (fault != WORKSPACE_FAULT_NONE) {
            workspace_add_unscanned(ws, child, name, scan->profile, occupant, &st, fault);
        }
    }

    return WORKSPACE_FAULT_NONE;
}

/**
 * Analyze tracked directories for untracked files
 *
 * Every regular file and symlink beneath a tracked directory that no enabled
 * profile claims and dotta has no record of, offered to the profile whose tracked
 * directory it lies in — the nearest, by the directory's own identity; the
 * later-enabled where two stand at one — under the name that profile's own claims
 * give it (core/manifest.h manifest_name), minus what that profile's ignore layers
 * and the source tree exclude — and nothing at all beneath a path the view holds
 * a blob at: no tracked row stands beneath one, so no root does, and a walk enters
 * no child one stands at (workspace_scan). A look that lists what it can read
 * and says where it could not — a directory it could not list, a path it could
 * not look at, what Git's ignore rules could not judge, withheld — each an
 * unscanned item at the path (workspace_add_unscanned): not a snapshot, and not
 * an admission — what the commit can hold at that name is the question a profile's
 * draft asks at update's capture (core/profiles.h profile_capture_file).
 *
 * The driver enumerates the view's tracked directories, one scan each, and the
 * walk descends only into directories the view does not track
 * (workspace_find_root).
 */
static error_t workspace_analyze_untracked(
    workspace_t *ws,
    const config_t *config
) {
    CHECK_NULL(ws);

    /* Sized by the directory rows, which bounds the appends: a row is tested
     * once per profile and matches its own alone, so it is a candidate in exactly
     * one pass and the directory items count every candidate there is. A row
     * that coincides with one already registered overwrites it rather than
     * appending.
     *
     * The scan roots: every tracked directory that is a directory on disk, one
     * per directory. An ancestor claim is not one — the profile passes through
     * the directory on the way to something beneath it, and what it does track
     * inside has its own tracked row, registered here on its own. A row beneath
     * a squatted ancestor is not one either, whatever a look at its key would
     * find: the key resolves through the squatter, so the directory found is
     * one the claim has no standing at — apply refuses beneath a squatter by
     * the same probe — and registering it would make that directory a boundary
     * no honest walk may enter. Both are read off the directory item's look
     * (workspace_look): a row beneath a squatted ancestor was never looked at
     * and reads UNKNOWN; a row whose own key a link or a file holds reads that
     * occupant, the link itself and never what it reaches — a claim of a directory
     * that is a link now is the [type] the directory analysis said, and enumerating
     * the link's target would offer that directory's files as this row's. The
     * kind test is the walk's own question, not the index's — is there a directory
     * here to enumerate, where workspace_claim_stands asks whether a claim's
     * kind stands — and over the directory items the kind is a constant. Registered
     * in the view's order, lowest profile first, so a later profile's row standing
     * at a directory an earlier one already stands at takes it, owner and spelling
     * together — the index's own rule for a contested path (core/manifest.c
     * manifest_layer), applied where the keys differ — and within one profile
     * the later row in path order. The consequence: where two tracked rows stand
     * at one directory under two spellings, the later-enabled profile's walk is
     * the one that runs, and the other's namespace never sees an offer beneath
     * it. */
    const workspace_item_t **roots = arena_calloc(ws->arena, ws->dir_count, sizeof(*roots));
    size_t root_count = 0;

    const string_array_t *profiles = manifest_profiles(ws->manifest);

    for (size_t p = 0; p < profiles->count; p++) {
        for (size_t i = 0; i < ws->dir_count; i++) {
            const workspace_item_t *item = ws->active[i];

            if (!item->row->tracked || strcmp(item->profile, profiles->entries[p]) != 0) continue;
            if (item->occupant != FS_OCCUPANT_DIRECTORY) continue;

            const workspace_item_t **root = workspace_find_root(roots, root_count, &item->st);
            if (!root) root = &roots[root_count++];
            *root = item;
        }
    }
    if (root_count == 0) return NULL;

    /* Layered-rules builder — one per scan. The baseline is read and compiled
     * here, once; each profile's ruleset is composed on first use and cached,
     * so the roots below amortise the cost across the whole status (the previous
     * shape rebuilt an entire context per profile, re-loading the baseline each
     * time). Its source layer is one filter for every root, so every directory
     * and every rule file it reads is read once across them all. No CLI layer:
     * the scan reads no -e, and update's excludes filter the items it nominates,
     * afterwards (scope_is_excluded). */
    ignore_rules_t *ignore_rules = NULL;
    error_t err = ignore_rules_create(ws->repo, config, NULL, ws->arena, &ignore_rules);
    if (err) return err;

    for (size_t r = 0; r < root_count; r++) {
        const workspace_item_t *root = roots[r];

        /* The owner's ruleset (memoised in the builder). Fatal on failure: scanning
         * a profile without its ignore rules risks reporting genuinely ignored
         * files as untracked, which the user could then `dotta add` by accident.
         * A corrupt .dottaignore must surface so the user can fix it. */
        const gitignore_ruleset_t *rules = NULL;
        err = ignore_ruleset(ignore_rules, root->profile, &rules);
        if (err) return err;

        /* What this root's walk runs under: the rows it meets are named by the
         * owner's contribution and excluded by its layers, and the roots are
         * where it stops. */
        const scan_t scan = {
            .ws         = ws,
            .roots      = roots,
            .root_count = root_count,
            .profile    = root->profile,
            .rules      = rules,
            .source     = ignore_source(ignore_rules),
        };

        /* The walk's one scratch, freed whatever the walk met: every frame's
         * listing and every entry's strings, none of which outlives it. What
         * kept the walk from looking beneath the root is said at the root, as a
         * frame says it of a child: the scan's own question, beside whatever
         * the root's item says of the directory itself — its mode, its owner —
         * which the listing does not answer (workspace_add_unscanned). */
        arena_t *scratch = arena_create(0);
        const workspace_fault_t fault = workspace_scan(&scan, scratch, root->filesystem_path);
        arena_free(scratch);
        if (fault != WORKSPACE_FAULT_NONE) {
            workspace_add_unscanned(
                ws, root->filesystem_path, root->storage_path, root->profile,
                root->occupant, &root->st, fault
            );
        }
    }

    return NULL;
}

/**
 * Analyze divergence for a single active directory row
 *
 * Detects, for a directory row:
 * - DELETED state: Directory removed from filesystem
 * - A fault: Directory could not be stat'd (inaccessible)
 * - DIVERGENCE_TYPE, DIVERGENCE_STALE: Something other than a directory stands
 *   at the path — the user's (TYPE), or dotta's own node, the record's kind
 *   standing, which Git moved past: untouched (STALE), or edited since or never
 *   confirmed (both) — the frame across kinds, the record its base
 *
 * and for a tracked row alone — the profile's word about a directory it tracks,
 * where an ancestor claim has none to give (the split is at the line itself):
 * - DIVERGENCE_MODE: the mode is not the claim's
 * - DIVERGENCE_OWNERSHIP: the owner or group is not the claim's
 * - DIVERGENCE_CLAIM_MOVED: beside either, where Git's side holds it otherwise
 *   than the record of this node, or no record of this node reconciled it
 *   (workspace_analyze_claim)
 * - A pending reassignment on a clean row, which no bit carries: the route reads
 *   it off the item's sources and look, and the diverged items list the item
 *   for it (workspace_list), as they list a file row's
 *
 * ARCHITECTURE: Reads the view's directory rows, not metadata (Git) directly. A
 * row carries filesystem_path already resolved with target, enabling correct
 * divergence detection for custom/ prefix directories.
 *
 * The directory analysis of the join's walk (workspace_load), which reaches it
 * before every path beneath it — every input is by construction a directory row
 * of the view. No scope checks: the class is the only thing this analysis asks
 * of a row beyond its path. Each fate is decided in the arm that meets it and
 * returned from there, the file analysis's shape.
 *
 * @param ws Workspace (must not be NULL)
 * @param item The directory row's item, its record paired at the partition (must
 *             not be NULL). Its look is taken here, and the phases after the
 *             join read it
 */
static void workspace_analyze_directory(workspace_t *ws, workspace_item_t *item) {
    /* Directory rows carry:
     * - filesystem_path: Already resolved with target (mount table)
     * - storage_path: Portable path
     * - profile: Source profile
     * - mode, owner, group: Expected metadata
     *
     * All strings are arena-allocated — no explicit free needed. */
    const manifest_row_t *row = item->row;

    /* The record dotta keeps of this path, if any — paired at the partition, as
     * the file analysis's is. */
    const state_record_t *record = item->record;

    /* The load's one look at this row, into its item and kept for the phases
     * after (workspace_look) — or none, beneath a squatter: the file analysis's
     * rule, stated there. The walk is in path order (workspace_load), so the
     * squatter above this one was noted by its own look before this row's turn;
     * a squatter beneath a squatter is therefore never noted, and the outer one
     * carries the whole answer. Both classes: an ancestor claim beneath a squatter
     * is as unlooked-at as a tracked one. Read as fs_lstat_occupant names it:
     * - NONE: Directory truly deleted, or a component above it is not a directory
     *   — nothing can be at the path either
     * - UNKNOWN: Inaccessible — state undeterminable, not absent, the look's
     *   fault saying whose remedy it is
     * - Anything but DIRECTORY: Type changed (file, symlink - including broken
     *   ones) — a squatter, which the look notes and hands back
     * - DIRECTORY: Actual directory, check metadata */
    workspace_squatted_t *squatted = workspace_look(ws, item);

    if (item->squatter_above) return;

    if (item->occupant == FS_OCCUPANT_NONE) {
        /* Absent path: classify_absent decides, and this is where its claim gate
         * earns its keep. An observed tracked directory was deleted by the user
         * (update propagates the removal); a never-observed one was never there,
         * nor was one observed only as another kind of node (a file where the
         * claim is now a directory) or only as another profile's (that record
         * is the row's history, which apply's landing acknowledges where dotta
         * owns it); and an ancestor claim asserts nothing to have been deleted
         * whatever its record says — apply's job is to create it, never to commit
         * a phantom deletion. No divergence: the path is absent. The item is
         * listed either way, its state not DEPLOYED (workspace_list), and deploy's
         * ancestors pass reads absence off its occupant, not its state. */
        item->state = classify_absent(row, record);
        return;
    }

    /* A look that failed, its fault the look's (workspace_look): inaccessible,
     * not absent — the uncertainty kept rather than the row dropped, which left
     * status reporting a clean workspace for a path it had just failed to read.
     * Same three-way policy as the file rows. */
    if (item->occupant == FS_OCCUPANT_UNKNOWN) return;

    /* Another kind where the row claims a directory (dir -> file, dir -> symlink:
     * the occupant is the link itself, never its target) — the squatter, noted
     * by the look that found it, the row's class the claim, and handed back here
     * (workspace_look): absence and an unstattable path are ruled out above, so
     * something real stands here and no look beneath this path is taken at all.
     * DEPLOYED, as the partition made it: the path exists, just another kind.
     *
     * Whose node it is, then who moved it. The record's own kind standing is
     * dotta's node, whoever owns the record: dotta saw or put that node there
     * (classify_absent), and any record makes a node dotta's to replace where a
     * row needs its place, as dotta's node above a row is (workspace_obstructs).
     * No record, or one of another kind — a node gone, another in its place —
     * is the user's squatter, as another node where dotta's stood is at an orphan's
     * place (workspace_analyze_orphans). Of dotta's node the frame across kinds
     * asks who moved it, the file analysis's three-way under a directory row:
     * Git moved past it by construction, a directory claiming no content, and
     * the second question, put to the base's own kind and binding
     * (workspace_compare_base), says whether disk left it — a node whose bytes
     * dotta never confirmed being off it by default. The user's node takes no
     * STALE beside its TYPE, where a file row's frame reads Git's move past a
     * record of another kind: no verb captures a squatter at a directory row,
     * so the bit would only promote a rung for --force to replace a node dotta
     * keeps no record of (core/deploy.c deploy_plan_build). Asked of both classes,
     * above the line where the profile's word about a tracked directory begins:
     * a squatter is a fact about the path, and a rung dotta's own node squats
     * is the plan's to converge. The note takes the verdict's class before any
     * look beneath is taken — the walk takes a parent before every path beneath
     * it (workspace_load) — so every path beneath reads the squatter's verb. */
    if (item->occupant != FS_OCCUPANT_DIRECTORY) {
        compare_result_t at_base;

        if (!record || record->kind != item->occupant) {
            /* The user's squatter, the look's class kept */
            item->divergence = DIVERGENCE_TYPE;
        } else if (workspace_base(record) && !workspace_compare_base(ws, item, &at_base) &&
            at_base == CMP_EQUAL) {
            /* Dotta's own copy, untouched — Git's move alone, apply's to replace
             * unasked (core/deploy.h deploy_content_conflicts) */
            item->divergence = DIVERGENCE_STALE;
            squatted->claim = WORKSPACE_DISPLACED_STALE;
        } else {
            /* Dotta's own node off its base — the base's kind with other bytes,
             * bytes dotta never confirmed, a read that failed, the conservative
             * answer the file analysis gives: both sides moved, the route's
             * CONFLICT, --force's to replace */
            item->divergence = DIVERGENCE_TYPE | DIVERGENCE_STALE;
            squatted->claim = WORKSPACE_DISPLACED_CONFLICT;
        }
        return;
    }

    /* The directory stands, the row's own kind — the arms above having ruled on
     * absence, a failed look and every other kind — so where dotta holds no record
     * of a directory the path is owed its observation, of either class, which
     * the flush makes off this look where this host can name its owner and group
     * (workspace_flush), as it does a file's: where there is none, and in the
     * place of one of another kind, whose node the look found gone — this analysis
     * reads a record only where another kind stands, so no verdict here is that
     * record's.
     *
     * And where dotta holds one it never owned, bound to another row, that record
     * is owed the row's binding (core/workspace.h workspace_unlearned): the look
     * found the directory's whole content, its kind, standing under this row —
     * the content a file's record learns the binding with — and a directory's
     * zero ids and unset stat ride. Of either class, as the observation is: the
     * binding names the row a load last learned the node's content under, never
     * the profile's word about tracking it. Below every arm above, so where no
     * directory stands nothing moves. */
    if (workspace_unlearned(row, record)) {
        item->confirmation |= DIVERGENCE_CONTENT;
    }

    /* An ancestor claim is a creation template, not a convergence target, and
     * this is the line the profile's word about the path begins at. Every question
     * above is asked of both classes: an unreadable path is a fact about the
     * path, a squatter is noted of either class by the look — a squatter above
     * an active path voids every look beneath it whether or not the profile tracks
     * the squatted path itself (workspace_look, core/deploy's ancestry rung) —
     * and absence is what deploy's ancestors pass reads off the item. Absence
     * is the one whose ANSWER differs by class, and it is not split here:
     * classify_absent carries that gate, so the two analyses cannot read an absent
     * path two ways.
     *
     * The ancestry is the one question asked ahead of all of them, because an
     * answer taken beneath a squatter is no answer about this path.
     *
     * Everything below is the profile's word about a directory it tracks, and a
     * derived claim has none to give. Its mode and ownership are a snapshot of
     * the machine the chain was captured on: they say what to create the path
     * as, never what to make of the one this machine already has — asserting
     * them here would let a ~/.ssh captured at a careless 0755 loosen a correct
     * 0700 elsewhere, a regression caused by the fix. The reassignment is the
     * rule's own: a claim nobody made carries no intent to acknowledge, so
     * workspace_reassigned answers false for a derived claim wherever it is asked
     * — the route's reading for the diverged items included (workspace_list) —
     * and the record keeps the profile dotta actually deployed under, which is
     * what a record is for. */
    if (!row->tracked) return;

    /* The claim, by the one rule the file analysis asks too
     * (workspace_analyze_claim): the look stands at the row's kind, since absence
     * and every other kind were ruled on above. */
    workspace_analyze_claim(item);
}

/**
 * An item per active path and per orphan record, each record paired onto its item
 *
 * The join at the centre of every load. The expected side — every enabled profile
 * at a revision of its branch, both kinds, one row per path — is ws->manifest,
 * the command's view: each of its rows is made an item before anything is looked
 * at, and the items are sorted by kind (workspace_kind_order). The record is
 * then read once and walked once: a record an active item stands at is that item's,
 * and a record none stands at is an orphan, an item of its own.
 *
 * The partition is the single source of truth for "is this row in scope?": a
 * path is active iff the view has a row for it, and a record is an orphan iff
 * no active item stands at its path — one walk of the record's read beside the
 * items decides both. Nothing to clean up on error: every array it makes is the
 * arena's.
 *
 * Every array is allocated whatever its count: the arena answers a zero-byte
 * request with a place of its own (base/arena.h), so no array is ever NULL —
 * qsort's and bsearch's base must be valid even for zero elements (C11 7.22.5),
 * and the file items', active + dir_count, is then a pointer on an empty view
 * too. None is read at count zero.
 *
 * Lifetime: every pointer (the items, their arrays, the record, the squatted
 * list) lives in ws->arena, beside the view's rows and index.
 *
 * Performance: O(M log M + M + A) — one sort, and one walk of the records beside
 * the items; no Git, no probes.
 */
static error_t workspace_partition(workspace_t *ws) {
    manifest_rows_t view = manifest_rows(ws->manifest);

    /* The active items, one block, their count the view's and known before the
     * loop. Each is made with nothing looked at — UNKNOWN, a look nobody took —
     * and DEPLOYED with nothing wrong: the verdict an analysis that has nothing
     * to say leaves standing, so none writes it. */
    workspace_item_t *items = arena_calloc(ws->arena, view.count, sizeof(*items));
    ws->active = arena_calloc(ws->arena, view.count, sizeof(*ws->active));

    for (size_t i = 0; i < view.count; i++) {
        const manifest_row_t *row = view.entries[i];

        items[i] = (workspace_item_t){
            .row = row,
            .filesystem_path = row->filesystem_path,
            .storage_path = row->storage_path,
            .profile = row->profile,
            .item_kind = path_type_kind(row->type),
            .occupant = FS_OCCUPANT_UNKNOWN,
            .state = WORKSPACE_STATE_DEPLOYED,
        };
        ws->active[i] = &items[i];

        if (items[i].item_kind == PATH_KIND_DIRECTORY) {
            ws->dir_count++;
        } else {
            ws->file_count++;
        }
    }

    /* The view's row order is unspecified: the items by kind, each in path order */
    qsort(ws->active, view.count, sizeof(*ws->active), workspace_kind_order);

    /* The record, read once and held by the items alone. The read comes back in
     * strcmp order (core/state.h state_records), the order each half of the items
     * keeps, so the two are walked together: a record an active item stands at
     * is that item's; the rest are the orphans, in the snapshot's strcmp order,
     * which their search and the join's walk rest on. An orphan is a single,
     * its count known only once the records are paired — a block sized to the
     * record would pay an item for every paired one — and the array holding them
     * is sized to the bound: any record may be an orphan. */
    state_record_t *records = NULL;
    size_t record_count = 0;
    error_t err = state_records(ws->state, ws->arena, &records, &record_count);
    if (err) return err;

    ws->orphans = arena_calloc(ws->arena, record_count, sizeof(*ws->orphans));

    workspace_item_t *const *dirs = ws->active;
    workspace_item_t *const *files = ws->active + ws->dir_count;

    for (size_t r = 0, d = 0, f = 0; r < record_count; r++) {
        state_record_t *record = &records[r];
        const char *path = record->filesystem_path;

        /* Each half's head past every item the record sorts after: the records
         * come strictly increasing, so no head goes back */
        while (d < ws->dir_count && strcmp(dirs[d]->filesystem_path, path) < 0) d++;
        while (f < ws->file_count && strcmp(files[f]->filesystem_path, path) < 0) f++;

        /* A head standing at the record's path holds it — one at most, the view
         * holding one row per path, whichever kind either is */
        if (d < ws->dir_count && strcmp(dirs[d]->filesystem_path, path) == 0) {
            dirs[d]->record = record;
            continue;
        }
        if (f < ws->file_count && strcmp(files[f]->filesystem_path, path) == 0) {
            files[f]->record = record;
            continue;
        }

        workspace_item_t *orphan = arena_alloc(ws->arena, sizeof(*orphan));
        *orphan = (workspace_item_t){
            .record = record,
            .filesystem_path = record->filesystem_path,
            .storage_path = record->storage_path,
            .profile = record->profile,
            .item_kind = record->kind == FS_OCCUPANT_DIRECTORY ? PATH_KIND_DIRECTORY
                                                               : PATH_KIND_FILE,
            .occupant = FS_OCCUPANT_UNKNOWN,
            .state = WORKSPACE_STATE_ORPHANED,
        };
        ws->orphans[ws->orphan_count++] = orphan;
    }

    /* Room for every squatter the looks can note. A squatter is a directory claim,
     * a view row's or a record's, dotta's own file or link above a row, or a
     * link at any path the load looks at with an orphan beneath it — a file row's
     * among them, and two such links, one beneath the other, can stand over one
     * orphan — and each item is looked at once (workspace_look), so the items
     * bound the notes. */
    ws->squatted = arena_calloc(
        ws->arena, view.count + ws->orphan_count, sizeof(*ws->squatted)
    );

    return NULL;
}

/**
 * The diverged items: every active item with something to say, in the active
 * items' order, then every orphan the load analyzed
 *
 * Something to say: every active item workspace_clean does not call clean — a
 * state but DEPLOYED, or a squatter above it, a bit, or a pending reassignment.
 * One rule, read here over the verdicts the analyses wrote, and none of them
 * lists anything, so no two can list by two rules; an active item none had anything
 * to write on keeps what the partition made it — DEPLOYED, nothing wrong — and
 * is not among them. An orphan is never DEPLOYED, so every analyzed one has
 * something to say: a reclaim, a release, a prune, a skip, a copy the landing
 * above it clears, or a node the landing beneath it replaces.
 *
 * The reassignment is the one term no analysis writes: a clean row whose owned
 * record names another profile is REASSIGNED by the route, read over the item's
 * sources and its own look (workspace_reassigned) — where that look found the
 * row's kind standing, a record of another kind is a node that is gone and no
 * reassignment — and listed for it, so the readers that show one see both kinds:
 * cmds/status.c status_print_workspace's Profile reassignments section and
 * cmds/diff.c diff_workspace's filter.
 *
 * Derived once, after every analysis and before any write, so it is a load product:
 * an ownership event that later makes an item's route CLEAN leaves it here (apply
 * reads its reassignment facts before its writes for that reason). The scan appends
 * its items after it (workspace_add_untracked, workspace_add_unscanned), so the
 * order is the active items', then the orphans', then the scan's — the order
 * every screen prints.
 *
 * @param ws Workspace (must not be NULL)
 */
static void workspace_list(workspace_t *ws) {
    for (size_t i = 0; i < ws->dir_count + ws->file_count; i++) {
        workspace_item_t *item = ws->active[i];

        if (workspace_clean(item)) continue;

        workspace_note_diverged(ws, item);
    }

    /* The analyzed prefix, which is every orphan or none: a load that declined
     * the orphan analysis lists none, whatever it looked at (analyzed_count) */
    for (size_t i = 0; i < ws->analyzed_count; i++) {
        workspace_note_diverged(ws, ws->orphans[i]);
    }
}

/**
 * The record a learning writes: `onto` with the item's content and the row's
 * claim, on each axis named
 *
 * The content (DIVERGENCE_CONTENT) is what the load found disk to be, as the
 * item holds it, written whole — a base, the blob with the stat the load distilled
 * where its comparison stood, or bytes no base proves, disk's entry and the head
 * its history was read to with the stat of the read that found them
 * (workspace_item_t's base_oid, disk_oid, head and stat) — under the row's binding,
 * the one it was confirmed under, which the record takes with it. It is the one
 * learning that writes a binding, the binding naming the row a load last learned
 * the content under: what an encrypted blob opens under, and what an absence
 * and an edit ask of the record (classify_absent, core/workspace.h
 * workspace_item_route); a record whose binding names who deployed what — one
 * dotta owns, bound to another row, which an acknowledgement owes the row — is
 * never noted the content (workspace_analyze_file). The mode (DIVERGENCE_MODE)
 * and the owner and group (DIVERGENCE_OWNERSHIP) are the row's claim, written
 * under the binding the record holds: a base a confirmation left under another
 * binding opens under that one alone. Every other column is the one it is written
 * onto — the node and the stamp of the record handed in, and its binding wherever
 * the content is not learned. So a learning of the claim alone writes the content
 * back as the record holds it — over no base, the entry and the head an earlier
 * load kept, where this one's ask kept none (an unread history, a refused capture)
 * — which a load believes only where disk returns to its triple, as it would
 * the record unwritten. The node needs no word of the row's: every learning is
 * written onto a record of the row's kind, since a record of another kind gives
 * way to the row's first observation before anything is learned onto it, or,
 * where the observation cannot be spelled or does not take its place, has nothing
 * learned onto it (workspace_flush), so the content is confirmed as the node
 * that record already names. A learning of the content keeps one of the two: a
 * base, a blob Git holds and never zero — the row's, or one the row's own branch
 * held at its name — or bytes no base proves with their head, every note over
 * no base being completed by the bases' ask before the flush reads it, or dropped
 * (workspace_ask_bases). Save a directory's, whose whole content is its kind:
 * its learning writes the binding alone, beside no id and an unset stat
 * (workspace_analyze_directory).
 *
 * Three callers, which would otherwise drift apart: workspace_flush, over what
 * the analyses noted; workspace_learn, over the claims apply's fix set; and
 * workspace_anchor, over the claims an ownership event's write landed, onto the
 * node that write left.
 */
static state_record_t workspace_learning(
    state_record_t onto, const workspace_item_t *item, divergence_type_t axes
) {
    const manifest_row_t *row = item->row;

    if (axes & DIVERGENCE_CONTENT) {
        onto.storage_path = row->storage_path;
        onto.profile = row->profile;
        onto.base_oid = item->base_oid;
        onto.disk_oid = item->disk_oid;
        onto.head = item->head;
        onto.stat = item->stat;
    }
    if (axes & DIVERGENCE_MODE) {
        onto.mode = row->mode;
    }
    if (axes & DIVERGENCE_OWNERSHIP) {
        onto.owner = row->owner;
        onto.group = row->group;
    }

    return onto;
}

/**
 * The flush: write what the load owes the record, the load's last step
 *
 * The rule is the header's (workspace_load). Here: two walks building the record
 * each owed item's write makes — the active items, where every debt of the view's
 * paths stands, then the analyzed orphans, whose one debt is the head their history
 * was read to; then the writes, in whichever transaction is the writes'; then
 * the publication, once the store holds them. Across paths the order is free,
 * every statement keyed by its own path and reading no other.
 *
 * @param ws The load's workspace, every verdict in (must not be NULL); written
 *           through the state handle the load borrowed
 * @return The failure of a write into the caller's transaction, the caller's to
 *         end; NULL otherwise, a flush that writes for itself keeping its own
 */
static error_t workspace_flush(workspace_t *ws) {
    CHECK_NULL(ws);

    const size_t active_count = ws->dir_count + ws->file_count;

    /* Whose transaction the writes are for: the caller's — a run of apply, whose
     * dispatch transaction was taken before the load read anything — or one this
     * flush takes, status's, diff's, update's and a preview's, whose failures
     * are then the flush's own, from the first (below) */
    const bool scoped = !state_locked(ws->state);
    error_t err = NULL;

    /* 1. What the load owes: each owed item beside the record its write makes —
     *    a learning — built before any statement: the writes take the lock only
     *    once something is owed (below). Grown from the first owed item, so a
     *    load that owes nothing allocates nothing, and addressed only once whole:
     *    a growth abandons the array it outgrew (base/arena.h arena_grow). */
    struct { workspace_item_t *item; state_record_t record; } *learnings = NULL;
    size_t learning_count = 0;
    size_t learning_capacity = 0;

    /* The (label, owner, group) a first observation's capture found no name for,
     * each asked once a flush (the observation, below) — a handful at most, scanned
     * in order, in the arena beside the learnings */
    struct { label_t label; uid_t uid; gid_t gid; } *unresolved = NULL;
    size_t unresolved_count = 0;
    size_t unresolved_capacity = 0;

    for (size_t i = 0; i < active_count; i++) {
        workspace_item_t *item = ws->active[i];
        const state_record_t *record = item->record;

        /* What the learning is written onto — a value, not a verdict: the row's
         * first observation, the record the load read, or nothing, where the
         * load owes the record nothing */
        const fs_occupant_t kind = workspace_type_occupant(item->row->type);

        state_record_t onto;
        if (item->occupant == kind && (!record || (record->kind != kind &&
            (kind == FS_OCCUPANT_DIRECTORY || (item->confirmation & DIVERGENCE_CONTENT))))) {
            /* The row's first observation: the look found the row's own node,
             * and dotta holds no record of it — file and directory rows alike,
             * either class of directory, the record answering whether dotta has
             * seen the path for an ancestor claim too (classify_absent). It closes
             * the "user created the path after scope entry" gap: the next absence
             * reads DELETED where the observation confirmed the row's content —
             * a directory by its kind, a file where the load learned the row's
             * bytes — and update propagates the user's removal; UNDEPLOYED where
             * it confirmed none (classify_absent). A node of another kind is no
             * observation — the record would name the row's kind, a node dotta
             * never saw here, whose absence a directory row reads by its kind
             * alone: the user removing what they put in its place would read as
             * the claim's deletion — and neither is no look: withheld beneath a
             * squatter, failed, or retracted by a read that met absence.
             *
             * Written over a record of another kind too, whose node the look
             * found gone — a link the user replaced with the row's file, a file
             * where the row's directory now stands — wherever no verdict reads
             * that record: under a directory row always, the directory analysis
             * reading nothing of it where the directory stands (it reads a record
             * only where another kind does, the frame across kinds); under a
             * file row where the load learned the row's content, which leaves
             * the record nothing to decide. Never owned: that record's stamp
             * vouches for a node dotta never wrote here, and apply adopts a file
             * as it adopts one with no record. A record of another kind the load
             * measured a difference from, or could not read past, stays, whatever
             * it confirmed: its kind is the base both sides of a conflict moved
             * from (core/workspace.h workspace_stale), or the next readable load's
             * (workspace_analyze_file).
             *
             * Its claim is the one the look found, in a capture's words: the
             * mode off the look — a link's none, its column bound NULL — and
             * the owner and group named wherever absence would misstate them
             * (core/metadata.h metadata_capture_ownership). The row's in its
             * place would say disk stood on a claim it may stand off, which no
             * later load could read as anything but the user's; each axis disk
             * does stand on is learned in the row's words below, so the first
             * record spells the claim as every later load reads it
             * (workspace_analyze_claim). */
            const label_t label = label_of(item->storage_path);

            /* A node whose owner or group this host has no name for is not
             * observed: its claim cannot be spelled, and nothing spelled in its
             * place is what stands, so each load reads the node whole (stated),
             * and a gone node's record at its path stays. Asked once a flush
             * per (label, owner, group): every node of such an owner answers
             * alike, and a lookup that misses is the slow one. The key is what
             * the capture's rule reads, all of it — the label decides the invoker's
             * own node, a root login's outside home/ among them — so the memo
             * answers what the rule would. */
            size_t u = 0;
            for (; u < unresolved_count; u++) {
                if (unresolved[u].label == label && unresolved[u].uid == item->st.st_uid &&
                    unresolved[u].gid == item->st.st_gid) {
                    break;
                }
            }
            if (u < unresolved_count) continue;

            const char *owner;
            const char *group;
            if (metadata_capture_ownership(
                item->storage_path, &item->st, ws->arena, &owner, &group
                ) != METADATA_OWNERSHIP_RESOLVED) {
                unresolved = arena_grow(
                    ws->arena, unresolved, &unresolved_capacity, unresolved_count + 1,
                    sizeof(*unresolved)
                );
                unresolved[unresolved_count].label = label;
                unresolved[unresolved_count].uid = item->st.st_uid;
                unresolved[unresolved_count].gid = item->st.st_gid;
                unresolved_count++;
                continue;
            }

            onto = workspace_observation(
                item->row, kind == FS_OCCUPANT_SYMLINK ? 0 : item->st.st_mode & 0777,
                owner, group
            );
        } else if (record && record->kind == kind && item->confirmation != DIVERGENCE_NONE) {
            /* The record the load read, where the analyses noted an axis it lacks
             * (the item's confirmation) — of the row's kind alone: a gone node's
             * record, whose place the observation did not take, learns nothing
             * of a node it does not describe (core/state.h state_record_t) */
            onto = *record;
        } else {
            /* Nothing is owed: a record the load learned nothing new of — a gone
             * node's record the verdict reads among them — or no record and no
             * node of the row's to observe. A content confirmation rides the
             * observation, noted only where the row's kind stands (the ladder's
             * first rung, and the stat's); the claim's axes noted over a gone
             * node's record whose place the observation does not take — a file
             * row whose bytes the load did not learn — are dropped here: nothing
             * is learned onto a node the look found gone. */
            continue;
        }

        learnings = arena_grow(
            ws->arena, learnings, &learning_capacity, learning_count + 1, sizeof(*learnings)
        );
        learnings[learning_count].item = item;
        learnings[learning_count].record = workspace_learning(onto, item, item->confirmation);
        learning_count++;
    }

    /* The heads: an analyzed orphan whose history this load read, finding nothing
     * that changes its record, owes it the head it was read to, where the record
     * holds another — onto the record the load read, nothing else moved
     * (workspace_load) */
    for (size_t i = 0; i < ws->analyzed_count; i++) {
        workspace_item_t *item = ws->orphans[i];
        if (git_oid_is_zero(&item->head) || git_oid_equal(&item->head, &item->record->head)) {
            continue;
        }

        learnings = arena_grow(
            ws->arena, learnings, &learning_capacity, learning_count + 1, sizeof(*learnings)
        );
        learnings[learning_count].item = item;
        learnings[learning_count].record = *item->record;
        learnings[learning_count].record.head = item->head;
        learning_count++;
    }

    /* A load that owes nothing, the common one, takes no lock and writes nothing */
    if (learning_count == 0) return NULL;

    /* 2. The writes, each the record whole (state_write): into the caller's
     *    transaction, or one taken only where the store still stands as the
     *    handle's admission left it (state_resume). The view and the record read
     *    the load decided from are then the store the writes land on, so each
     *    is blind, and a commit since — a record moved after it was read — refuses
     *    the flush rather than meet a write decided without it. Taken here, once
     *    something is owed, so a load that owes nothing never waits on another
     *    writer's lock; a load over a store never written owes nothing — its
     *    view is built from no rows — so this lock never brings one into being. */
    if (scoped) {
        err = state_resume(ws->state);
        if (err) goto rollback;
    }
    for (size_t i = 0; i < learning_count; i++) {
        err = state_write(ws->state, &learnings[i].record);
        if (err) goto rollback;
    }
    if (scoped) {
        err = state_commit(ws->state);
        if (err) goto rollback;
    }

    /* 3. Published, now that the store holds them — the flush's commit, or the
     *    caller's transaction, whose failure ends the run: each owed item holds
     *    the record its write made, and owes nothing more */
    for (size_t i = 0; i < learning_count; i++) {
        learnings[i].item->record = &learnings[i].record;
        learnings[i].item->confirmation = DIVERGENCE_NONE;
    }

    return NULL;

rollback:
    /* The failure goes with the transaction, and nothing is published either
     * way: the items hold what the load read and owe what they owed. One the
     * caller holds is the caller's to end, and the failure is its run's. One
     * the flush took is the flush's to end — a failed COMMIT's too, which leaves
     * it open, so the next scoped writer does not inherit it; nothing, where it
     * failed before the lock — and its failure is the flush's to keep: what the
     * load owed, the next load owes again. */
    if (!scoped) return err;
    state_rollback(ws->state);
    return NULL;
}

/**
 * Load workspace from repository
 */
error_t workspace_load(
    git_repository *repo,
    state_t *state,
    const config_t *config,
    content_cache_t *content_cache,
    const manifest_t *manifest,
    const workspace_options_t *opts,
    arena_t *arena,
    workspace_t **out
) {
    CHECK_NULL(repo);
    CHECK_NULL(state);
    CHECK_NULL(content_cache);
    CHECK_NULL(manifest);
    CHECK_NULL(opts);
    CHECK_NULL(arena);
    CHECK_NULL(out);

    /* Zeroed: every count starts at none — analyzed_count stays so on a load
     * that declines the orphan analysis. The workspace is the arena's, as
     * everything it holds is, so nothing frees one. */
    workspace_t *ws = arena_calloc(arena, 1, sizeof(*ws));

    /* Borrow caller-owned resources. Lifetime guarantees: repo is ctx->run.repo
     * (command-scoped); state comes from ctx->run.state (command-scoped);
     * content_cache comes from ctx->run.content_cache (command-scoped, wraps
     * ctx->run.keymgr); manifest is the run's view over the enabled set
     * (ctx->run.manifest, at the line's revisions, command-scoped); arena is
     * ctx->arena (command-scoped). All five must outlive the workspace. The view
     * is the persistent enabled set's, never a CLI filter's: `dotta status -p
     * global` loads the whole workspace and filters at display time. */
    ws->repo = repo;
    ws->state = state;
    ws->content_cache = content_cache;
    ws->manifest = manifest;
    ws->arena = arena;

    /* An item per active path and per orphan record, each record paired onto
     * its item. Consumers read the active items, whole or by kind, every one
     * with its record on it (workspace_active, workspace_directories,
     * workspace_files), and the item at a path (workspace_find). The view was
     * computed from Git at dispatch, so it is current by construction — nothing
     * upstream repairs anything. */
    error_t err = workspace_partition(ws);
    if (err) return err;

    /* The join: one walk over every row and every record in path order — a parent
     * before every path beneath it, whichever kind and whichever source — each
     * looked at once, into its item (workspace_look): a row by the analysis its
     * kind asks, a record for the phases after, the entries index reading its
     * identity and the orphan analysis its stat, or the fault where the look
     * failed — and, where the record is dotta's own node above a row, its class,
     * which every look beneath reads (workspace_look_orphan). Path order, because
     * a squatter is noted by the look that finds it and asked by every look beneath
     * it (workspace_squatter_above), and strcmp puts a prefix before every path
     * it opens: all those asks need, each scanning the notes and none reading
     * their order. Each half of the active items is in that order
     * (workspace_kind_order), and so are the orphans, the snapshot's (core/state.h
     * state_records), so the walk merges three heads, no two at one path: the
     * view holds one row per path, and a record is an orphan exactly where no
     * row stands (workspace_partition). Every load takes every look, a record's
     * as a row's: the look is the join's, and an analysis a caller declines saves
     * its own work, never a look — why the join is no caller's to decline is
     * workspace_load's own contract. The walk cannot fail: an analysis writes
     * its verdict, and the confirmation the record is owed, onto the item, and
     * a look that fails is a verdict too. */
    for (size_t d = 0, f = 0, o = 0;;) {
        workspace_item_t *dir = d < ws->dir_count ? ws->active[d] : NULL;
        workspace_item_t *file = f < ws->file_count ? ws->active[ws->dir_count + f] : NULL;
        workspace_item_t *orphan = o < ws->orphan_count ? ws->orphans[o] : NULL;

        if (dir && workspace_path_precedes(dir, file) && workspace_path_precedes(dir, orphan)) {
            workspace_analyze_directory(ws, dir);
            d++;
        } else if (file && workspace_path_precedes(file, orphan)) {
            workspace_analyze_file(ws, file, config);
            f++;
        } else if (orphan) {
            workspace_look_orphan(ws, orphan);
            o++;
        } else {
            break;
        }
    }

    /* The bytes' second witness: each content the join noted over no base, put
     * to its row's own branch at the view's head before anything reads a verdict
     * (workspace_ask_bases) */
    workspace_ask_bases(ws);

    /* Where every row and every record stands by identity, for the two verbs
     * that act on an entry through a string. After the join's walk, which took
     * every look the index reads; before the orphan analysis, whose guard reads
     * it; and only where a reader may ask, which is this gate said once for both
     * — the orphan analysis returns at its first line with no orphan, and the
     * scan asks per offer. Every ask below is therefore made on a load this built
     * the index in (workspace_find_entries). The index takes no look of its own,
     * so what the gate buys is the array and its sort — 2081 entries built and
     * ordered for a reader that would return at its first line. */
    if ((opts->analyze_orphans && ws->orphan_count > 0) || opts->analyze_untracked) {
        workspace_index_entries(ws);
    }

    /* Optional: the orphans analyzed (records of either kind the view lacks) —
     * on the looks taken above, against the index built from them */
    if (opts->analyze_orphans) {
        workspace_analyze_orphans(ws);
    }

    /* The diverged items, derived once every verdict is in: after the orphan
     * analysis, whose bound says which orphans they hold, and before the scan,
     * whose discoveries follow them */
    workspace_list(ws);

    /* Optional: new files beneath the tracked directories */
    if (opts->analyze_untracked) {
        err = workspace_analyze_untracked(ws, config);
        if (err) return err;
    }

    /* What the load owes the record, written last, once every verdict is in —
     * the observations and the learnings its items owe — into the caller's
     * transaction, or one the flush takes for itself (workspace_flush). A write
     * the caller's refused ends the load, which lends nothing; a failure of its
     * own the flush keeps, every item holding what the load read. */
    err = workspace_flush(ws);
    if (err) return err;

    *out = ws;
    return NULL;
}

/**
 * The diverged items
 */
workspace_items_t workspace_diverged(const workspace_t *ws) {
    if (!ws) return (workspace_items_t) { 0 };

    return (workspace_items_t){ .entries = ws->diverged, .count = ws->diverged_count };
}

/**
 * The active items, both kinds, in their order
 *
 * The cast adds const at both pointer levels (T ** → const T *const *) — legal
 * per the C standard's qualifier-conversion rule, no diagnostic required: the
 * workspace writes its items, and a reader only reads them. Each kind's slice
 * below casts the same way.
 */
workspace_items_t workspace_active(const workspace_t *ws) {
    if (!ws) return (workspace_items_t){ 0 };
    return (workspace_items_t){
        .entries = (const workspace_item_t *const *) ws->active,
        .count = ws->dir_count + ws->file_count,
    };
}

/**
 * The file items: the active items from the first file's, in their order
 */
workspace_items_t workspace_files(const workspace_t *ws) {
    if (!ws) return (workspace_items_t){ 0 };
    return (workspace_items_t){
        .entries = (const workspace_item_t *const *) (ws->active + ws->dir_count),
        .count = ws->file_count,
    };
}

/**
 * The directory items: the active items' prefix, in their order
 */
workspace_items_t workspace_directories(const workspace_t *ws) {
    if (!ws) return (workspace_items_t){ 0 };
    return (workspace_items_t){
        .entries = (const workspace_item_t *const *) ws->active,
        .count = ws->dir_count,
    };
}

/**
 * The orphans: the analyzed prefix, in the snapshot's order — every orphan or
 * none (analyzed_count)
 */
workspace_items_t workspace_orphans(const workspace_t *ws) {
    if (!ws) return (workspace_items_t){ 0 };
    return (workspace_items_t){
        .entries = (const workspace_item_t *const *) ws->orphans,
        .count = ws->analyzed_count,
    };
}

/**
 * One bucket: the slice the fill sets, and the items added to it so far
 */
typedef struct {
    workspace_items_t *slice;          /* The producer's; written once, by the fill */
    const workspace_item_t **items;    /* Arena; in the order added */
    size_t count;
    size_t capacity;
} bucket_t;

/**
 * The buckets of one classification
 */
struct workspace_buckets {
    arena_t *arena;       /* The answer's: the table and every bucket's items */
    bucket_t *entries;    /* One per slice added to, in the order first added to */
    size_t count;
    size_t capacity;
};

/**
 * Make the buckets of one classification
 */
workspace_buckets_t *workspace_buckets_create(arena_t *arena) {
    CHECK_NULL(arena);

    workspace_buckets_t *buckets = arena_calloc(arena, 1, sizeof(*buckets));
    buckets->arena = arena;

    return buckets;
}

/**
 * Add an item to a bucket
 */
void workspace_buckets_add(
    workspace_buckets_t *buckets, const workspace_item_t *item, workspace_items_t *slice
) {
    CHECK_NULL(buckets);
    CHECK_NULL(item);
    CHECK_NULL(slice);

    /* The slice's bucket, by a linear search of those added to — a dozen at most,
     * status's sections' — else a new one. A slice is added to empty: the fill
     * is what gives it items, and would overwrite any it held. */
    size_t b = 0;
    while (b < buckets->count && buckets->entries[b].slice != slice) b++;

    if (b == buckets->count) {
        CHECK_ARG(slice->count == 0, "an item was added to a slice that holds items");

        buckets->entries = arena_grow(
            buckets->arena, buckets->entries, &buckets->capacity, b + 1,
            sizeof(*buckets->entries)
        );
        buckets->entries[buckets->count++] = (bucket_t){ .slice = slice };
    }

    /* The item, after every one added to its bucket before: the bucket's own
     * array grows, and no slice points into it until the fill */
    bucket_t *bucket = &buckets->entries[b];

    bucket->items = arena_grow(
        buckets->arena, bucket->items, &bucket->capacity, bucket->count + 1,
        sizeof(*bucket->items)
    );
    bucket->items[bucket->count++] = item;
}

/**
 * Fill every bucket added to
 */
void workspace_buckets_fill(workspace_buckets_t *buckets) {
    CHECK_NULL(buckets);

    /* Each slice over its bucket's array as the last addition left it: no addition
     * comes after the fill, so the array a slice points into never moves */
    for (size_t b = 0; b < buckets->count; b++) {
        const bucket_t *bucket = &buckets->entries[b];

        *bucket->slice = (workspace_items_t){
            .entries = bucket->items,
            .count = bucket->count,
        };
    }
}

/**
 * The managed item at a path, or NULL
 */
const workspace_item_t *workspace_find(const workspace_t *ws, const char *filesystem_path) {
    if (!ws || !filesystem_path) return NULL;

    /* An active path's item, the clean ones too: each kind's half in its own
     * order, the directory items and then the file items */
    const workspace_item_t *dir = workspace_find_item(
        ws->active, ws->dir_count, filesystem_path
    );
    if (dir) return dir;

    const workspace_item_t *file = workspace_find_item(
        ws->active + ws->dir_count, ws->file_count, filesystem_path
    );
    if (file) return file;

    /* Else an orphan's, of the prefix the load analyzed — every orphan or none,
     * the bound the diverged items list by and the orphans' lender lends
     * (analyzed_count). No path is both: a record is an orphan exactly where no
     * active item stands (workspace_partition). */
    return workspace_find_item(ws->orphans, ws->analyzed_count, filesystem_path);
}

/**
 * Does an active path lie strictly beneath `path`?
 */
bool workspace_active_beneath(const workspace_t *ws, const char *path) {
    if (!ws || !path) return false;

    /* Each kind's half in its own order, as workspace_find asks one path: the
     * directory items, then the file items */
    return workspace_items_beneath(ws->active, ws->dir_count, path).count > 0 ||
           workspace_items_beneath(ws->active + ws->dir_count, ws->file_count, path).count > 0;
}

/**
 * The orphans strictly beneath `path` — the block of the analyzed orphans
 */
workspace_items_t workspace_orphans_beneath(const workspace_t *ws, const char *path) {
    if (!ws || !path) return (workspace_items_t){ 0 };

    /* Of the analyzed orphans alone, as the orphans' lender lends them
     * (analyzed_count): a load that declined the analysis lends none */
    return workspace_items_beneath(ws->orphans, ws->analyzed_count, path);
}

/**
 * The orphans an item's own squatter displaces — the block beneath its note
 */
workspace_items_t workspace_displaced_orphans(
    const workspace_t *ws,
    const workspace_item_t *item
) {
    if (!ws || !item) return (workspace_items_t){ 0 };

    /* The note the item's own look made: none on every item but a squatter's,
     * found by a scan of the notes that is empty on every healthy load, so the
     * block's bounds are paid at a noted item alone */
    const workspace_squatted_t *squatted = workspace_squatted(ws, item);
    if (!squatted) return (workspace_items_t){ 0 };

    /* The block keeps one note, so its first orphan answers for it: this one,
     * or a record's memory above a row, which reaches the orphans beneath the
     * row and never the row's look. By pointer — each note is an element of the
     * one list, its address its identity */
    workspace_items_t beneath = workspace_orphans_beneath(ws, item->filesystem_path);
    if (beneath.count == 0 || beneath.entries[0]->squatter_above != squatted) {
        return (workspace_items_t){ 0 };
    }

    return beneath;
}

/**
 * Mergeable: one version holds the item's edit and the claims Git moved beside it
 *
 * That version is the file as it stands, each claim Git moved set on it and every
 * other left with the edit. Asked by the route alone, of an edit a base of this
 * profile's proves (workspace_item_route), so the record is of the row's own
 * node and holds the claim both sides moved from.
 */
static bool workspace_mergeable(const workspace_item_t *item) {
    const manifest_row_t *row = item->row;
    const state_record_t *record = item->record;

    /* No run here sets the claim beside the edit: no descriptor opens a link,
     * and an owner this host cannot resolve is no id to set */
    if (item->occupant == FS_OCCUPANT_SYMLINK ||
        (workspace_compare_ownership(row->owner, row->group, &item->st) &
        DIVERGENCE_CLAIM_MOVED)) {
        return false;
    }

    /* The machine's own file, which dotta never put there: its claim and the
     * profile's were never agreed, so which stands beside an edit is the user's
     * to say — the profile's may open to everyone a private file a secret was
     * just typed into */
    if (record->deployed_at == 0) return false;

    /* An axis both sides moved, to two values. Asked of the axes that differ:
     * one both moved to the same value is an agreement, which the flush learns,
     * and the route answers alike before it and after. */
    return !(item->divergence & workspace_claims_moved(row, record) &
           workspace_claims_left(record, &item->st));
}

/**
 * Decide which verb's work a deployed item is
 *
 * The table and its rationale are in workspace.h — kept in one place, where a
 * caller reading the enum finds them.
 */
workspace_route_t workspace_item_route(const workspace_item_t *item) {
    divergence_type_t divergence = item->divergence;

    /* A squatter the view claims stands above the path, so nothing there was
     * looked at and no bit below can be this path's — deploy's ANCESTOR rung
     * and cleanup_verdict's displaced arm rank the same fact the same way. The
     * class is the squatter's own route, inherited. RECORD never stands on a
     * deployed item (the reach rule), so the four view classes are the whole
     * test and falling through is what a record's memory says of a view row.
     * Held in its type: the conditional's own is int, and only a switch over an
     * enum is held to every value */
    const workspace_displaced_t displaced = item->squatter_above
        ? item->squatter_above->claim : WORKSPACE_DISPLACED_NONE;

    switch (displaced) {
        case WORKSPACE_DISPLACED_TRACKED:  return WORKSPACE_ROUTE_DISPLACED_TRACKED;
        case WORKSPACE_DISPLACED_DERIVED:  return WORKSPACE_ROUTE_DISPLACED_DERIVED;
        case WORKSPACE_DISPLACED_STALE:    return WORKSPACE_ROUTE_DISPLACED_STALE;
        case WORKSPACE_DISPLACED_CONFLICT: return WORKSPACE_ROUTE_DISPLACED_CONFLICT;
        case WORKSPACE_DISPLACED_RECORD:
        case WORKSPACE_DISPLACED_NONE:     break;
    }

    /* A look that failed outranks every bit a look settled */
    if (item->fault != WORKSPACE_FAULT_NONE) return WORKSPACE_ROUTE_UNVERIFIABLE;

    /* An edit: what disk holds that no default gives up — other bytes (CONTENT),
     * or another kind (TYPE). Git's side moves three ways, each its own rung
     * below — the content, the path's profile, a claim — and the rung that finds
     * its move beside an edit finds both sides moved: a conflict, but for a claim
     * the edit leaves room for. */
    const divergence_type_t edit = divergence & (DIVERGENCE_CONTENT | DIVERGENCE_TYPE);

    /* The content's move first: the bytes a base confirmed or the kind every
     * record names, which Git moved past what dotta last saw (STALE). Alone —
     * the user's own claims riding included, since a claim is never an edit —
     * it is apply's to bring. */
    if (divergence & DIVERGENCE_STALE) {
        return edit ? WORKSPACE_ROUTE_CONFLICT : WORKSPACE_ROUTE_STALE;
    }

    /* A kind mismatch Git did not move is an edit only where a capture commits
     * the node standing (workspace_capturable) — file ↔ symlink on a file row —
     * and update's only over a base of this profile's (the two rungs below).
     * Every other occupant is no verb's default, and a directory row's splits
     * by the claim that holds the path: a tracked row is the plan's (--force
     * replaces the squatter), a derived rung is never planned (the named
     * re-derivation retires the claim). A deployed item is a view row's (the
     * join), so the row holds; a file row's tracked field is a don't-care, so
     * the kind gates the read. */
    if ((divergence & DIVERGENCE_TYPE) && !workspace_capturable(item)) {
        return manifest_is_derived(item->row) ? WORKSPACE_ROUTE_KIND_DERIVED
                                              : WORKSPACE_ROUTE_KIND;
    }

    /* The profile's move: the path is this one's now, and disk holds the copy
     * dotta put there for another (workspace_reassigned). No change of that copy
     * is this profile's until an apply has brought the path, whether or not the
     * two hold one text: where they do not, the content's move answered above.
     * So beside an edit — the bytes, or a kind a capture commits, every other
     * having answered above — both sides moved; a claim is apply's to converge;
     * and where nothing differs the record alone has yet to follow. The blob's
     * own bit is no change of that copy, and alone it waits for no apply. */
    if (divergence != DIVERGENCE_ENCRYPTION &&
        workspace_reassigned(item->row, item->record, item->occupant)) {
        if (edit) return WORKSPACE_ROUTE_CONFLICT;
        return divergence != DIVERGENCE_NONE ? WORKSPACE_ROUTE_STALE : WORKSPACE_ROUTE_REASSIGNED;
    }

    /* An edit over no base of this profile's. None for the bytes (workspace_base):
     * nothing dotta holds says whose move disk is, the user's or Git's. Or another
     * profile's, of a file dotta never put there: found as that one has it, and
     * by no load as this one does, so nothing says the edit is of this profile's
     * file. No default verb rests on either. Asked before the claim's move: a
     * claim of Git's riding beside such an edit does not make it both sides'. */
    if (edit && (!workspace_base(item->record) ||
        strcmp(item->record->profile, item->profile) != 0)) {
        return WORKSPACE_ROUTE_UNCONFIRMED;
    }

    /* A claim's move: past the record's, or naming an owner this host cannot
     * resolve (CLAIM_MOVED). Alone it is apply's, as the content's is, and beside
     * an edit too wherever one version holds both: set on the file that stands,
     * it needs none of the edit's bytes. */
    if (divergence & DIVERGENCE_CLAIM_MOVED) {
        if (!edit) return WORKSPACE_ROUTE_STALE;
        return workspace_mergeable(item) ? WORKSPACE_ROUTE_MERGE : WORKSPACE_ROUTE_CONFLICT;
    }

    return divergence != DIVERGENCE_NONE ? WORKSPACE_ROUTE_CAPTURE : WORKSPACE_ROUTE_CLEAN;
}

/**
 * A tag on the line, after the ones before it: kept as its arm wrote it, and
 * spelled as the line shows it — bracketed, a space before every one but the
 * first. Both rooms are the count's (WORKSPACE_ITEM_MAX_TAGS), so a tag past
 * either is the count's bug.
 */
static void workspace_line_add(workspace_line_t *line, const char *tag) {
    const size_t used = strlen(line->tag_string);
    const int written = snprintf(
        line->tag_string + used, sizeof(line->tag_string) - used, "%s[%s]",
        used > 0 ? " " : "", tag
    );

    CHECK_ARG(
        line->tag_count < WORKSPACE_ITEM_MAX_TAGS && written >= 0 &&
        (size_t) written < sizeof(line->tag_string) - used,
        "a line's tags fit the room WORKSPACE_ITEM_MAX_TAGS counts"
    );

    line->tags[line->tag_count++] = tag;
}

/**
 * Make an item's line, from the item alone
 */
workspace_line_t workspace_item_line(const workspace_item_t *item) {
    CHECK_NULL(item);

    /* Zeroed whole, so a field an arm leaves reads empty, never garbage */
    workspace_line_t line = { 0 };

    snprintf(
        line.path, sizeof(line.path), "%s%s", item->filesystem_path,
        path_kind_suffix(item->item_kind)
    );

    switch (item->state) {
        case WORKSPACE_STATE_UNDEPLOYED:
            workspace_line_add(&line, "undeployed");

            /* Git moved past what dotta last saw at the path — another kind of
             * node, or bytes it confirmed (workspace_stale) — so the absence
             * deletes nothing the view holds (classify_absent): derived from
             * the record, as [reassigned] is below, and apply-side work, the
             * arm's own colour */
            if (item->record && workspace_stale(item->row, item->record)) {
                workspace_line_add(&line, "stale");
            }

            /* An encryption-policy violation is the one divergence bit that still
             * means something with nothing on disk: the blob apply is about to
             * write is plaintext the policy says to encrypt, and this is the
             * last screen before it lands. The DELETED arm stays bare: a deletion
             * resolves the violation rather than carrying it out. */
            if (item->divergence & DIVERGENCE_ENCRYPTION) {
                workspace_line_add(&line, "unencrypted");
            }

            /* A pending reassignment rides an undeployed path: absence over another
             * profile's record is no deletion of the row's claim (classify_absent),
             * and the record still names the profile that deployed the copy —
             * apply's landing from the new owner is what acknowledges it, the
             * same pair the DEPLOYED arm prints. */
            if (workspace_reassigned(item->row, item->record, item->occupant)) {
                workspace_line_add(&line, "reassigned");
                line.other = item->record->profile;
                snprintf(
                    line.metadata, sizeof(line.metadata), "%s → %s", line.other, item->profile
                );
            } else {
                snprintf(line.metadata, sizeof(line.metadata), "from %s", item->profile);
            }

            /* The arm's colour, once its words are written: apply's work, cyan,
             * the colour of work that costs the user nothing — save where the
             * blob it lands is a violation, whose plaintext is a cost: magenta */
            line.color = (item->divergence & DIVERGENCE_ENCRYPTION)
                    ? OUTPUT_COLOR_MAGENTA
                    : OUTPUT_COLOR_CYAN;
            break;

        case WORKSPACE_STATE_DELETED:
            workspace_line_add(&line, "deleted");
            line.color = OUTPUT_COLOR_RED;

            /* No reassignment and no [stale] ride a deletion: its record is the
             * row's own profile's, and confirmed the content the view holds
             * (classify_absent) */
            snprintf(line.metadata, sizeof(line.metadata), "from %s", item->profile);
            break;

        case WORKSPACE_STATE_DEPLOYED: {
            const workspace_route_t route = workspace_item_route(item);

            if (route == WORKSPACE_ROUTE_CLEAN) {
                /* Nothing diverged, which only status's full listing renders
                 * (cmds/status.c status_print_manifest). What a row can agree
                 * with is its class's to say. A tracked row was compared and
                 * agreed: clean. An ancestor claim was compared with nothing —
                 * its mode and ownership say what to create the path as, never
                 * what to make of the one this machine has, so the directory
                 * analysis stops at the type question — and [clean], which promises
                 * that nothing diverged, would be a promise dotta never checked.
                 * A row beneath a squatter never reaches this arm at all: nothing
                 * there was looked at, so its route is the squatter's
                 * (workspace_displaced_t), and neither word could be honest of
                 * it. */
                if (manifest_is_derived(item->row)) {
                    workspace_line_add(&line, "ancestor");
                    line.color = OUTPUT_COLOR_DIM;
                } else {
                    workspace_line_add(&line, "clean");
                    line.color = OUTPUT_COLOR_GREEN;
                }

                snprintf(line.metadata, sizeof(line.metadata), "from %s", item->profile);
                break;
            }

            if (item->squatter_above) {
                /* Beneath a squatter (workspace_displaced_t): nothing here was
                 * looked at, so the item carries no path bit — and a tag read
                 * off a look nobody took would name work no verb takes. The path's
                 * one tag: the squatter's own row carries the path's severity,
                 * and the route lists this item under it. What no look decides
                 * or disproves still rides below: the blob's verdict, and the
                 * reassignment — which a look ends across kinds, and none was
                 * taken here. */
                workspace_line_add(&line, "displaced");
            } else {
                /* The primary tag, the content's axis: another kind, else other bytes */
                if (item->divergence & DIVERGENCE_TYPE) {
                    workspace_line_add(&line, "type");
                } else if (item->divergence & DIVERGENCE_CONTENT) {
                    workspace_line_add(&line, "modified");
                }

                if (item->divergence & (DIVERGENCE_STALE | DIVERGENCE_CLAIM_MOVED)) {
                    /* Git's side differs from what dotta last saw or left — the
                     * bytes, the kind or a claim, one tag for any: the axis tags
                     * beside it say what differs, not who moved each, since apply
                     * converges them alike, and the route says whose the row is
                     * (workspace_item_route). */
                    workspace_line_add(&line, "stale");
                }

                /* Secondary tags: the claim axes that differ — never beside [type],
                 * since a look at another kind than the row's returns before
                 * the claim is asked (workspace_analyze_file,
                 * workspace_analyze_directory) */
                if (item->divergence & DIVERGENCE_MODE) {
                    workspace_line_add(&line, "mode");
                }

                if (item->divergence & DIVERGENCE_OWNERSHIP) {
                    workspace_line_add(&line, "ownership");
                }
            }

            /* The blob's verdict, on either arm: Git's alone, so no look decides
             * it and it rides beside [displaced] too — the row is written fresh
             * once the squatter goes, so this may be the last screen before it
             * lands, as on an UNDEPLOYED row. */
            if (item->divergence & DIVERGENCE_ENCRYPTION) {
                workspace_line_add(&line, "unencrypted");
            }

            /* The failed look, worded by whose remedy it is (workspace_fault_t)
             * — the same word the orphaned arm below prints, so one path has
             * one name wherever it is listed. A displaced item took no look, so
             * it never carries one. Conservative handling downstream (update
             * refuses it, apply skips it at preflight, cleanup skips the
             * orphan). */
            if (item->fault != WORKSPACE_FAULT_NONE) {
                switch (item->fault) {
                    case WORKSPACE_FAULT_LOCKED:
                        workspace_line_add(&line, "locked");
                        break;
                    case WORKSPACE_FAULT_UNREADABLE:
                        workspace_line_add(&line, "unreadable");
                        break;
                    case WORKSPACE_FAULT_NONE:
                    case WORKSPACE_FAULT_UNVERIFIED:
                        workspace_line_add(&line, "unverified");
                        break;
                }
            }

            /* Profile reassignment tag (can coexist with divergence tags, and
             * with [displaced]: the record against the row, and across kinds
             * against the item's look — workspace_reassigned), added after the
             * divergence tags as secondary information */
            if (workspace_reassigned(item->row, item->record, item->occupant)) {
                workspace_line_add(&line, "reassigned");
                line.other = item->record->profile;

                snprintf(
                    line.metadata, sizeof(line.metadata), "%s → %s", line.other, item->profile
                );
            } else {
                snprintf(line.metadata, sizeof(line.metadata), "from %s", item->profile);
            }

            /* The line's one colour, ranked once its words are written: the first
             * rung that answers wins. Each reads what the words beside it were
             * written from — the kind's bit, the blob's, the fault, the route —
             * and none reads more than they say: a displaced item took no look,
             * so it carries no path bit (workspace_displaced_t), and a look that
             * failed leaves none (divergence_type_t) */
            if (item->divergence & DIVERGENCE_TYPE) {
                /* Another kind stands where the row's belongs: the most severe */
                line.color = OUTPUT_COLOR_RED;
            } else if ((item->divergence & DIVERGENCE_ENCRYPTION) ||
                item->fault != WORKSPACE_FAULT_NONE) {
                /* The blob's violation, whose plaintext the row's landing writes
                 * — a cost, which the cyan of apply's work below would hide, as
                 * the UNDEPLOYED arm's magenta says — or a look that failed,
                 * magenta on every arm that names one */
                line.color = OUTPUT_COLOR_MAGENTA;
            } else if (route == WORKSPACE_ROUTE_STALE || route == WORKSPACE_ROUTE_MERGE ||
                route == WORKSPACE_ROUTE_REASSIGNED) {
                /* Apply's work at no cost to the user: Git's move disk has not
                 * followed, the user's claims riding or not, or an edit staying
                 * beside it — none of the user's bytes is overwritten, the same
                 * cyan as [undeployed] — or a pending reassignment, which apply
                 * acknowledges in the record alone */
                line.color = OUTPUT_COLOR_CYAN;
            } else {
                /* The user's move, or a decision owed — an edit, the user's own
                 * claim, bytes no base proves — and [displaced], whose squatter's
                 * own row carries the path's severity */
                line.color = OUTPUT_COLOR_YELLOW;
            }
            break;
        }

        case WORKSPACE_STATE_ORPHANED:
        case WORKSPACE_STATE_OVERRIDDEN:
        case WORKSPACE_STATE_OBSTRUCTING: {
            /* The orphans a measure may reach (workspace_measure): the state's
             * word, then one ladder for the three. An overridden copy and a node
             * are present and looked at by construction — the copy's arm comes
             * after absence and the ancestry, and a node is a look that found
             * its record's own kind — so absence and [displaced] reach an orphan
             * alone. The skip each bit's arm names is an orphan's, cleanup's;
             * and the landing that clears a copy or replaces a node asks --force
             * for every bit but the claim's (core/deploy.h deploy_clearance). */
            workspace_line_add(
                &line, item->state == WORKSPACE_STATE_ORPHANED
                    ? "orphaned" : item->state == WORKSPACE_STATE_OVERRIDDEN
                    ? "overridden" : "obstructing"
            );

            /* The ladder: absence, the squatter, the failed look, then the bits
             * — each rung its tag and its colour */
            if (item->occupant == FS_OCCUPANT_NONE) {
                /* Gone from disk already: apply reclaims the row and removes
                 * nothing. Cyan, the receipt's colour for a reclaim — no action
                 * on the user's files is coming. Checked before the divergence
                 * arms because an absent orphan carries DIVERGENCE_NONE by
                 * construction, so they would only report it clean and promise
                 * a prune. */
                workspace_line_add(&line, "absent");
                line.color = OUTPUT_COLOR_CYAN;

            } else if (item->squatter_above) {
                /* A squatter stands above the path, so nothing there was looked
                 * at and no bit below was ever read (workspace_displaced_t).
                 * Checked here for the reason absence is checked above it: such
                 * an item carries DIVERGENCE_NONE by construction, so the arms
                 * below would report it clean and promise the prune apply does
                 * not make — cleanup_verdict releases it and the path stays.
                 * Ranked as that verdict ranks it, after absence and before the
                 * bits, and coloured as a release is. */
                workspace_line_add(&line, "displaced");
                line.color = OUTPUT_COLOR_MAGENTA;

            } else if (item->fault != WORKSPACE_FAULT_NONE) {
                /* The failed look, worded by whose remedy it is (workspace_fault_t)
                 * — the deployed arm's switch, so one item has one name in both.
                 * Conservative: an orphan's skip (CLEANUP_SKIP_UNVERIFIED, ranked
                 * first there as it is here — one item, one name), and a node's
                 * landing under --force alone. */
                switch (item->fault) {
                    case WORKSPACE_FAULT_LOCKED:
                        workspace_line_add(&line, "locked");
                        break;
                    case WORKSPACE_FAULT_UNREADABLE:
                        workspace_line_add(&line, "unreadable");
                        break;
                    case WORKSPACE_FAULT_NONE:
                    case WORKSPACE_FAULT_UNVERIFIED:
                        workspace_line_add(&line, "unverified");
                        break;
                }
                line.color = OUTPUT_COLOR_MAGENTA;

            } else if (item->divergence & DIVERGENCE_CONTENT) {
                /* The bytes moved since dotta confirmed them: an orphan's skip
                 * (cleanup_skip_reason: MODIFIED), and a node's landing under
                 * --force alone. */
                workspace_line_add(&line, "modified");
                line.color = OUTPUT_COLOR_RED;

            } else if (item->divergence & (DIVERGENCE_MODE | DIVERGENCE_OWNERSHIP)) {
                /* The claim alone — the mode, the ownership, or both — left the
                 * one the record holds; the content is dotta's: an orphan's skip
                 * (cleanup_skip_reason: CLAIM_CHANGED), where a node's landing
                 * goes unasked, a claim being no edit. */
                if (item->divergence & DIVERGENCE_MODE) {
                    workspace_line_add(&line, "mode");
                }
                if (item->divergence & DIVERGENCE_OWNERSHIP) {
                    workspace_line_add(&line, "ownership");
                }
                line.color = OUTPUT_COLOR_YELLOW;

            } else {
                /* No divergence: nothing moved from what dotta last confirmed —
                 * or, on a copy dotta only observed, nothing was confirmed to
                 * measure. RED, a removal coming: cleanup prunes a clean orphan,
                 * the landing beneath a node replaces it, and the landing above
                 * a copy clears it. */
                line.color = OUTPUT_COLOR_RED;
            }

            /* The relocation, ridden as a secondary tag beside the divergence
             * tags (the way [reassigned] rides on DEPLOYED): the claim the record
             * remembers is still its profile's, at another path. Whether there
             * is one at all is the class against NONE, here as at every screen
             * (workspace.h). The fate stays cleanup's, and turns on which class
             * it is (a re-targeted custom/ copy prunes, a moved home's is skipped
             * unless --force); this only names what the copy is. An overridden
             * copy and a node carry none: the relocation is read of an owned
             * directory and of an owned file its history leaves dotta's to prune
             * alone (workspace_analyze_orphans). */
            if (item->relocation != WORKSPACE_RELOCATION_NONE) {
                workspace_line_add(&line, "relocated");
            }

            /* Whose copy it is, and where its profile's history says the profile
             * deleted it, that act (workspace_item_t's departure). The history's
             * other answers here add nothing to the line: a name its profile
             * holds still is that profile's, and a history that would not read
             * is the line's [unverified]; an overridden copy and a node are decided
             * before any history is asked. */
            if (item->departure && item->departure->kind == PROFILE_DEPARTURE_DELETED) {
                line.reason = "deleted";
                snprintf(line.metadata, sizeof(line.metadata), "deleted from %s", item->profile);
            } else {
                snprintf(line.metadata, sizeof(line.metadata), "from %s", item->profile);
            }

            /* What stands over an overridden copy is the item's (workspace_item_t's
             * blob_above): its profile kept beside the copy's, and the phrase
             * its caller's, the blob's path no room of the line's (cmds/status.c
             * status_print_workspace) */
            if (item->blob_above) line.other = item->blob_above->profile;
            break;
        }

        case WORKSPACE_STATE_UNTRACKED:
            workspace_line_add(&line, "new");
            line.color = OUTPUT_COLOR_CYAN;
            snprintf(line.metadata, sizeof(line.metadata), "in %s", item->profile);
            break;

        case WORKSPACE_STATE_UNSCANNED:
            /* Where the scan could not look, worded by whose remedy the failed
             * look is (workspace_fault_t) — the word the deployed and orphaned
             * arms print, so one failure has one name wherever it is listed —
             * and "in", the scan's word, beside the join's "from" where both
             * stand at one path. Never LOCKED: the scan reads no content. */
            switch (item->fault) {
                case WORKSPACE_FAULT_LOCKED:
                    workspace_line_add(&line, "locked");
                    break;
                case WORKSPACE_FAULT_UNREADABLE:
                    workspace_line_add(&line, "unreadable");
                    break;
                case WORKSPACE_FAULT_NONE:
                case WORKSPACE_FAULT_UNVERIFIED:
                    workspace_line_add(&line, "unverified");
                    break;
            }
            line.color = OUTPUT_COLOR_MAGENTA;
            snprintf(line.metadata, sizeof(line.metadata), "in %s", item->profile);
            break;

        case WORKSPACE_STATE_RELEASED:
            /* Released from management — its profile's history keeps the copies
             * a file's claim left, dotta never deployed it, another kind of path
             * stands in its place, a row stands on its very entry under another
             * spelling of its path, or it is a directory holding what no apply
             * removes. The path is left on disk, the record retires. Always
             * present: the orphan analysis decides presence first, so an absent
             * record never reaches this state. */
            workspace_line_add(&line, "released");
            line.color = OUTPUT_COLOR_MAGENTA;

            if (item->divergence & DIVERGENCE_TYPE) {
                /* The third reason, named: the look found a node of another kind
                 * than the one the record describes, which is no node of dotta's
                 * (workspace_analyze_orphans). */
                workspace_line_add(&line, "type");
            }

            /* Whose it is, and what let it go wherever the item can say: a file's
             * history, whose answer here is one of the three that keep its copies
             * (workspace_item_t's departure); else the ownership gate, off the
             * record's own column — true wherever it holds, the arms that decide
             * ahead of it included, since it would have released the copy all
             * the same. The entry's release and a directory's, by what it holds,
             * leave the item nothing to tell them apart by: whose alone, and
             * the legend names both (cmds/status.c status_print_workspace). */
            if (item->departure) {
                switch (item->departure->kind) {
                    case PROFILE_DEPARTURE_REMOVED:
                        line.reason = "removed";
                        snprintf(
                            line.metadata, sizeof(line.metadata), "removed from %s",
                            item->profile
                        );
                        break;
                    case PROFILE_DEPARTURE_NEVER_HELD:
                        line.reason = "not-in-history";
                        snprintf(
                            line.metadata, sizeof(line.metadata), "not in %s's history",
                            item->profile
                        );
                        break;
                    case PROFILE_DEPARTURE_GONE:
                        line.reason = "no-branch";
                        snprintf(
                            line.metadata, sizeof(line.metadata), "%s has no branch",
                            item->profile
                        );
                        break;
                    case PROFILE_DEPARTURE_HELD:
                    case PROFILE_DEPARTURE_DELETED:
                    case PROFILE_DEPARTURE_UNVERIFIED:
                        /* The orphan analysis's second loop measures the first
                         * two and skips the third: none releases a copy */
                        CHECK_ARG(false, "a released file's history keeps its copies");
                }
            } else if (item->record->deployed_at == 0) {
                line.reason = "never-deployed";
                snprintf(
                    line.metadata, sizeof(line.metadata), "from %s, never deployed",
                    item->profile
                );
            } else {
                snprintf(line.metadata, sizeof(line.metadata), "from %s", item->profile);
            }
            break;
    }

    return line;
}

/**
 * Anchor an active path: its ownership event, written as a fresh record the item
 * holds once the statement lands
 *
 * The rule is the header's. Here: one allocation, the record built, the write,
 * and the item pointed at what it wrote.
 */
error_t workspace_anchor(
    workspace_t *ws, const workspace_item_t *item, state_stat_t stat,
    divergence_type_t axes, time_t now
) {
    CHECK_NULL(ws);
    CHECK_NULL(item);

    /* The record the event writes, built before the statement: the node its write
     * left — the row's, at the row's mode, no owner named — with the row's words
     * learned on each axis the event established, its content — the row's blob,
     * zero for a directory, under the stat the event stands on — and the event's
     * stamp */
    state_record_t *record = arena_alloc(ws->arena, sizeof(*record));
    *record = workspace_learning(
        workspace_observation(item->row, item->row->mode, NULL, NULL), item, axes
    );
    record->base_oid = item->row->blob_oid;
    record->stat = stat;
    record->deployed_at = now;

    error_t err = state_write(ws->state, record);
    if (err) return err;

    /* The item holds the record the statement wrote — cast here, where its pointer
     * moves, as the record it held before is never written (workspace_item_t) */
    ((workspace_item_t *) item)->record = record;
    return NULL;
}

/**
 * Learn the claims a fix set
 *
 * The rule is the header's. Here: nothing established is nothing written; else
 * one allocation, the record built from the item's, the write, and the item pointed
 * at what it wrote.
 */
error_t workspace_learn(
    workspace_t *ws, const workspace_item_t *item, divergence_type_t axes
) {
    CHECK_NULL(ws);
    CHECK_NULL(item);

    /* Nothing established: nothing written, and the item keeps its record. Else
     * the item holds one — the axes are claims its row moved past the record's
     * (workspace_claims_moved), NONE where there is none. */
    if (axes == DIVERGENCE_NONE) return NULL;

    /* The record the learning writes, built before the statement */
    state_record_t *record = arena_alloc(ws->arena, sizeof(*record));
    *record = workspace_learning(*item->record, item, axes);

    error_t err = state_write(ws->state, record);
    if (err) return err;

    /* The item holds the record the statement wrote — cast here, where its pointer
     * moves (workspace_item_t) */
    ((workspace_item_t *) item)->record = record;
    return NULL;
}
