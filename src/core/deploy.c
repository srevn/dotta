/**
 * deploy.c - File and directory deployment engine implementation
 */

#include "core/deploy.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "base/arena.h"
#include "base/array.h"
#include "base/error.h"
#include "base/heap.h"
#include "base/path.h"
#include "core/metadata.h"
#include "core/scope.h"
#include "core/workspace.h"
#include "infra/content.h"
#include "sys/filesystem.h"
#include "sys/gitops.h"
#include "sys/identity.h"

/* ══════════════════════════════════════════════════════════════════
 * Plan
 * ══════════════════════════════════════════════════════════════════ */

/**
 * Deploy's work predicate over a workspace verdict
 *
 * Two dimensions, in order: state (where does the path exist — Git, state database,
 * filesystem?) sets the baseline, divergence (what is wrong with it?) refines
 * it. A missing path is always work, and the only bit it can carry is the blob
 * bit, ENCRYPTION (core/workspace.h divergence_type_t) — no path bit survives
 * absence, so the two missing states answer from state alone.
 *
 * Kind-agnostic: directory analysis tags only MODE / OWNERSHIP / CLAIM_MOVED /
 * TYPE / STALE, or writes a fault, so the DEPLOYED arm's test already covers
 * every directory verdict — no kind-specific arm. A file row can carry ENCRYPTION
 * beside any of those; the arm masks it either way.
 *
 * The planner hands in the active items, so the six states an orphan or a scan
 * item takes never reach this: their arms name the owner that does handle them,
 * keep -Wswitch quiet, and die with the tail — answered false, the item would
 * fall to the clean bucket, which adoption reads.
 *
 * @param item An active item, the verdict on it (must not be NULL)
 * @return true when deploy must act on the path
 */
static bool deploy_needs_work(const workspace_item_t *item) {
    /* Decision tree: state (existence) determines baseline, then check divergence (quality) */
    switch (item->state) {
        case WORKSPACE_STATE_UNDEPLOYED:
            /* The view claims the path and nothing stands there, where dotta
             * confirmed none of what the view holds there — no record of its
             * profile that confirmed the row's content, a directory's by its
             * kind — or the claim is an ancestor's, which asserts none
             * (core/workspace.c classify_absent). Needs deploying.
             *
             * No path bit survives absence (properties of non-existent files
             * cannot be compared); the blob bit, ENCRYPTION, can ride on a missing
             * row — [undeployed] [unencrypted] — and changes nothing here: the
             * row is work by state alone. */
            return true;

        case WORKSPACE_STATE_DELETED:
            /* The view claims the path and nothing stands there, where a record
             * of its profile says dotta confirmed what the view still holds — a
             * directory by its kind, a file's bytes by a base, observed or put
             * there: the record's confirmation decides, never its ownership
             * (core/workspace.c classify_absent). Needs restoration. Absence
             * and the blob bit read as in the UNDEPLOYED arm: work by state
             * alone. */
            return true;

        case WORKSPACE_STATE_DEPLOYED:
            /* File exists on filesystem and is tracked in Git. Needs deployment
             * only if properties diverged (content, mode, ownership, etc.).
             *
             * DIVERGENCE_STALE and DIVERGENCE_CLAIM_MOVED are deploy reasons
             * like any other: Git's side differs from what dotta last saw or
             * left — the bytes or a claim — and disk did not follow.
             *
             * DIVERGENCE_ENCRYPTION is the one bit that is never deploy's work:
             * it says the blob is stored plaintext in Git where the auto-encrypt
             * policy claims the path — a fact about the profile's tree, not about
             * what stands at the path. No write deploy makes can change how a
             * blob is stored; update is the verb that resolves it — re-storing
             * it sealed, or committing the link that stands over it (cmds/update.c
             * update_partition) — and deploy_content_conflicts states the same
             * rule for overwrites. A deny-mask rather than an allow-list, so a
             * bit added later inherits the arm's default: any divergence of the
             * path is work.
             *
             * A row beneath a squatter is work whatever its bits, because it
             * has no path bit: nothing there was looked at (core/workspace.h
             * workspace_displaced_t). Planned, it is written fresh beneath a
             * squatter this run replaces, or refused by its ancestry — and either
             * fate is preflight's to name (check_ancestry). So is a row whose
             * look failed, its fault the only thing it carries: planned, preflight
             * skips it (DEPLOY_SKIP_UNREADABLE). Left out of the plan either
             * would fall to the clean bucket, which adoption reads, and adopting
             * a path nobody looked at would take ownership of a stranger's file. */
            return item->squatter_above || item->fault != WORKSPACE_FAULT_NONE ||
                   (item->divergence & ~DIVERGENCE_ENCRYPTION) != DIVERGENCE_NONE;

        case WORKSPACE_STATE_ORPHANED:
        /* A record whose path the view lacks. Never deployment — cleanup owns
         * orphan removal. */
        case WORKSPACE_STATE_UNTRACKED:
        /* A file in a tracked directory that Git does not hold: the user adds
         * it. Never among the active items, which are made from the view's rows,
         * not filesystem scans. */
        case WORKSPACE_STATE_UNSCANNED:
        /* A place the scan could not look: nobody's work, and never among the
         * active items either. */
        case WORKSPACE_STATE_OVERRIDDEN:
        /* A copy beneath a blob the view stands: that blob's landing's, which
         * the plan reads off the orphans (deploy_plan_build) and its clearance
         * removes — no active item, and no work of its own. */
        case WORKSPACE_STATE_OBSTRUCTING:
        /* Dotta's node above rows of the view: the landing's, which the plan
         * reads off the orphans (deploy_plan_build) and the way replaces — no
         * active item, and no work of its own. */
        case WORKSPACE_STATE_RELEASED:
            /* An orphan the load released from management, for one of the reasons
             * the orphan analysis names (core/workspace.c
             * workspace_analyze_orphans). Never needs deployment — cleanup reports
             * it and apply's record phase retires its record. */
            break;
    }

    /* An item the planner cannot hand in: one of the five above, or a value no
     * enumerator names. */
    CHECK_ARG(false, "deploy_needs_work was handed an item that is not active");
}

/**
 * Why the plan skips a row's work
 *
 * At most one reason per row, the first that applies in the enum's order: a row
 * -e names is reported as excluded whatever else would skip it, because -e names
 * a path where a landing's orphan the user's word spares and --skip-existing
 * are what the row meets; and a spared orphan outranks --skip-existing as a named
 * path does, the user's word on that orphan the more explicit intent. The last
 * two meet at a blob row over a copy alone: a row beneath dotta's node is never
 * existing, nothing having been looked at there. Encoding the answer rather than
 * the conditions keeps the precedence in one place and leaves "both at once"
 * unrepresentable.
 *
 * "Skip" is the word the buckets and the screen use ("Skipped N paths
 * (--exclude)"), and the word core/cleanup uses for the same shape
 * (cleanup_skip_reason_t). In this module "hold" means only a deploy_hold_t — a
 * directory carried at a working mode until the release lets it go
 * (deploy_release).
 */
typedef enum {
    SKIP_NONE,       /* nothing stands in the way of the row's work */
    SKIP_EXCLUDED,   /* an -e pattern matched the row's mount-relative path */
    SKIP_KEPT,       /* a landing's orphan in the row's way stays: a '!' or -e names it, or --keep-orphans */
    SKIP_EXISTING    /* --skip-existing and something occupies the path */
} skip_reason_t;

/**
 * Add one active item in scope to its partition's bucket, or to none
 *
 * Three inputs, three owners: whether there is work is the item's to say
 * (deploy_needs_work), why its work is skipped the plan's (-e, a landing's orphan
 * in its way the user's word spares, --skip-existing), and which partition it
 * goes to the loop's, one per kind. An item with no work is apply's to adopt or
 * acknowledge unless -e named it: --exclude means "leave this path alone entirely",
 * while --skip-existing only means "do not overwrite", and neither ownership
 * event overwrites anything. So SKIP_EXISTING on a clean item — every clean one
 * with something standing, under --skip-existing — is not a skip at all.
 *
 * The plan's one writer: the bucket an item goes to is named here and nowhere
 * else, and the plan's buckets are filled once the walk is done
 * (deploy_plan_build).
 *
 * @param buckets The plan's buckets (must not be NULL)
 * @param part Partition for the item's kind (must not be NULL)
 * @param item An active item in scope, borrowed (must not be NULL)
 * @param skip Why the item's work is skipped, if it is
 */
static void deploy_classify(
    workspace_buckets_t *buckets, deploy_partition_t *part, const workspace_item_t *item,
    skip_reason_t skip
) {
    if (!deploy_needs_work(item)) {
        /* Excluded: neither work nor apply's to own */
        if (skip != SKIP_EXCLUDED) workspace_buckets_add(buckets, item, &part->clean);
        return;
    }

    switch (skip) {
        case SKIP_NONE:
            workspace_buckets_add(buckets, item, &part->pending);
            return;
        case SKIP_EXCLUDED:
            workspace_buckets_add(buckets, item, &part->excluded);
            return;
        case SKIP_KEPT:
            workspace_buckets_add(buckets, item, &part->skipped_kept);
            return;
        case SKIP_EXISTING:
            workspace_buckets_add(buckets, item, &part->skipped_existing);
            return;
    }

    CHECK_ARG(false, "a skip reason no enumerator names");
}

/**
 * A landing's orphan in the plan's making — dotta's node above rows, or a copy
 * beneath a blob row: the item, the bucket the user's word spares it to, and
 * whether a row of the run needs its place
 */
typedef struct {
    const workspace_item_t *item;   /* The orphan's: OBSTRUCTING or OVERRIDDEN */
    workspace_items_t *spared;      /* The bucket the user's word spares it to; NULL: none does */
    bool reached;                   /* A row of the run in its way, -e naming the row not */
} deploy_node_t;

/**
 * Reach what of dotta's stands in a row's way, and answer whether the user's
 * word spares any of it
 *
 * A row's landing removes the landing's orphans in its way: dotta's node above
 * the row, or the copies beneath it where the row is a blob — never both, since
 * nothing beneath a node is looked at, so no copy lies beneath a row beneath
 * one. Each is marked reached, and a spared one withholds the row, the rest waiting
 * with it. Asked of a row -e does not name, and of no other: a row -e names reaches
 * nothing.
 *
 * Dotta's node is the squatter the row keeps above it where its class is a node's
 * (core/workspace.h workspace_item_t's squatter_above; workspace_displaced_t:
 * STALE, CONFLICT), as a row beneath a view row's squatter of dotta's own copy
 * keeps that one: the outermost squatter above the row, which a node always is,
 * one above it having withheld its look — found among the orphans by its path,
 * a scan past copies that never match it, the rows beneath a node standing beneath
 * no blob; beneath a view row's squatter it finds none. The copies are one block
 * of the list, which holds them in path order, by its lower bound (base/path.h
 * path_beneath_order), as core/workspace.c workspace_items_beneath bounds its
 * arrays: every orphan beneath a blob row is a copy, no node lying beneath a
 * blob, whose rows beneath would stand beneath it. A directory row reaches no
 * copy: the copies beneath its path lie beneath a blob row beneath it, that row's.
 *
 * @param nodes The landing's orphans in the making, in path order (NULL where
 *        count is 0)
 * @param count Their count
 * @param item An active item in scope that -e does not name (must not be NULL)
 * @return Whether the user's word spares one in the row's way
 */
static bool deploy_reach(
    deploy_node_t *nodes, size_t count, const workspace_item_t *item
) {
    if (item->squatter_above && (item->squatter_above->claim == WORKSPACE_DISPLACED_STALE ||
        item->squatter_above->claim == WORKSPACE_DISPLACED_CONFLICT)) {
        for (size_t i = 0; i < count; i++) {
            if (strcmp(
                nodes[i].item->filesystem_path, item->squatter_above->filesystem_path
                ) == 0) {
                nodes[i].reached = true;
                return nodes[i].spared != NULL;
            }
        }

        return false;
    }

    if (item->item_kind != PATH_KIND_FILE) return false;

    const char *path = item->filesystem_path;
    const size_t len = strlen(path);
    size_t lo = 0;
    size_t hi = count;

    /* Past every orphan the order puts before the block */
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;

        if (path_beneath_order(nodes[mid].item->filesystem_path, path, len) < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    /* The block: every copy beneath the row */
    bool spared = false;
    for (; lo < count && path_beneath_order(nodes[lo].item->filesystem_path, path, len) == 0;
        lo++) {
        nodes[lo].reached = true;
        spared = spared || nodes[lo].spared != NULL;
    }

    return spared;
}

/**
 * Build the deployment plan
 */
deploy_plan_t *deploy_plan_build(
    arena_t *arena, const workspace_t *ws, const scope_t *scope, bool skip_existing,
    bool keep_orphans
) {
    CHECK_NULL(arena);
    CHECK_NULL(ws);
    CHECK_NULL(scope);

    /* The plan and its fourteen buckets are the arena's, beside the items they
     * borrow, and nothing frees a plan. Each item is added to its bucket as the
     * walk decides it, and every bucket is filled once the walk is done. */
    deploy_plan_t *plan = arena_calloc(arena, 1, sizeof(*plan));
    workspace_buckets_t *buckets = workspace_buckets_create(arena);

    /* The landing's orphans, off the lender in path order, by the switch every
     * engine reads the orphans with, each spared where the user's word says — a
     * '!' of the line leaving it out, else -e naming it, else --keep-orphans —
     * before any row asks for it. None on a healthy load, so the list is grown,
     * never sized. */
    deploy_node_t *nodes = NULL;
    size_t node_count = 0;
    size_t node_capacity = 0;
    workspace_items_t negated = { 0 };   /* What a '!' spares: no plan's, since no screen names it */

    workspace_items_t orphans = workspace_orphans(ws);
    for (size_t i = 0; i < orphans.count; i++) {
        const workspace_item_t *item = orphans.entries[i];

        switch (item->state) {
            case WORKSPACE_STATE_OBSTRUCTING:
            /* Dotta's node above rows: replaced by the first act beneath it */
            case WORKSPACE_STATE_OVERRIDDEN:
                /* A copy beneath a blob row: cleared by that row's landing */
                break;

            case WORKSPACE_STATE_ORPHANED:
            case WORKSPACE_STATE_RELEASED:
                /* A scope exit's (core/cleanup.h) */
                continue;

            case WORKSPACE_STATE_DEPLOYED:
            case WORKSPACE_STATE_UNDEPLOYED:
            case WORKSPACE_STATE_DELETED:
            case WORKSPACE_STATE_UNTRACKED:
            case WORKSPACE_STATE_UNSCANNED:
                CHECK_ARG(false, "the orphans' lender lent an item that is no orphan");
        }

        workspace_items_t *spared = NULL;
        if (scope_negates(
            scope, item->profile, item->filesystem_path, item->storage_path
            )) {
            spared = &negated;
        } else if (scope_excludes(scope, item->storage_path, item->item_kind)) {
            spared = &plan->ceded.excluded;
        } else if (keep_orphans) {
            spared = &plan->ceded.kept;
        }

        nodes = arena_grow(arena, nodes, &node_capacity, node_count + 1, sizeof(*nodes));
        nodes[node_count++] = (deploy_node_t){ .item = item, .spared = spared };
    }

    /* Directories then files — the order the run acts in, each kind in path order,
     * which preflight merges into one (deploy_preflight). Convention alone: each
     * row's classification reads the workspace and the scope, never the buckets,
     * so neither loop depends on the other having run. */
    workspace_items_t dirs = workspace_directories(ws);
    for (size_t i = 0; i < dirs.count; i++) {
        const workspace_item_t *item = dirs.entries[i];

        /* An ancestor claim is not the run's to converge, so it is not the plan's
         * to hold. dotta creates such a path on the way to something beneath it
         * — deploy_preflight's ancestors pass, which knows both that the path
         * is absent and that a deployable row stands under it, the pair the plan
         * cannot see — and does nothing at all to one that already stands. Neither
         * bucket, therefore: not pending, since there is no convergence to perform;
         * not clean, since there is nothing to adopt or acknowledge (an apply
         * must not take ownership of a parent it found already there). Save a
         * claim dotta's own node squats, observed or owned, the view having moved
         * past it — Git, or the layer requiring the directory at a blob's place
         * the claims beneath it took (core/manifest.c manifest_layer) — STALE,
         * the workspace's proof (core/workspace.c workspace_analyze_directory),
         * alone where the copy is untouched and beside TYPE where it was edited
         * or never confirmed: that squatter is the view's pending move, the run's
         * to converge as a tracked row's squatter is — cleared at its own rung
         * in the directory pass, parents first, so nothing beneath it is written
         * through what stood there, and created in its place, the type rung
         * deciding whether unasked or under --force (deploy_preflight); the user's
         * own node there carries no STALE, and stays the named re-derivation's.
         * Its convergence is always a replace: STALE stands on a directory row
         * only where another kind does. Prior to scope, because scope decides
         * reach and this decides whether there is anything to reach for. */
        if (!item->row->tracked && !(item->divergence & DIVERGENCE_STALE)) continue;

        if (!scope_accepts_path(
            scope, item->profile, item->filesystem_path, item->storage_path
            )) {
            continue;                        /* out of scope: invisible */
        }

        /* The named path first; then, of a row -e does not name, whether a spared
         * node of dotta's stands in its way (deploy_reach). No SKIP_EXISTING
         * arm: --skip-existing does not reach tracked directories (see
         * deploy_partition_t) */
        skip_reason_t skip = SKIP_NONE;
        if (scope_excludes(scope, item->storage_path, PATH_KIND_DIRECTORY)) {
            skip = SKIP_EXCLUDED;
        } else if (deploy_reach(nodes, node_count, item)) {
            skip = SKIP_KEPT;
        }

        deploy_classify(buckets, &plan->directories, item, skip);
    }

    workspace_items_t files = workspace_files(ws);
    for (size_t i = 0; i < files.count; i++) {
        const workspace_item_t *item = files.entries[i];

        if (!scope_accepts_path(
            scope, item->profile, item->filesystem_path, item->storage_path
            )) {
            continue;
        }

        /* Occupancy is the workspace's own lstat, not a fresh probe: every row's
         * item carries its look, and lstat truth counts a broken symlink as
         * occupying the path — which is what the flag says, and what a stat that
         * follows links could not tell us. A row beneath a squatter is the one
         * exception: no lstat was taken there (core/workspace.h
         * workspace_displaced_t), so nothing is "existing" for the flag to keep
         * — the path is empty once the squatter this run replaces is gone, and
         * one it leaves standing is refused by the ancestry rung either way.
         * Both fates are preflight's (check_ancestry). -e still holds: a named
         * path is intent, not a look's finding. So does the user's word on an
         * orphan in the row's way, dotta's node above it or a copy beneath it
         * (deploy_reach). */
        skip_reason_t skip = SKIP_NONE;
        if (scope_excludes(scope, item->storage_path, PATH_KIND_FILE)) {
            skip = SKIP_EXCLUDED;
        } else if (deploy_reach(nodes, node_count, item)) {
            skip = SKIP_KEPT;
        } else if (skip_existing && !item->squatter_above && item->occupant != FS_OCCUPANT_NONE) {
            skip = SKIP_EXISTING;
        }

        deploy_classify(buckets, &plan->files, item, skip);
    }

    /* Each orphan's place, once every row has asked for it: one no row of the
     * run reaches, outside its own scope too, is invisible, as every out-of-scope
     * item is. The rest go where the user's word spares them; else, unreached,
     * to wait for a run that reaches them; else, reached, dotta's node to the
     * nodes the run's rows replace, and a copy to no bucket: its row's clearance
     * decides it at preflight, or the row's own skip keeps it standing */
    for (size_t i = 0; i < node_count; i++) {
        const deploy_node_t *node = &nodes[i];
        const workspace_item_t *item = node->item;

        if (!node->reached && !scope_accepts_path(
            scope, item->profile, item->filesystem_path, item->storage_path
            )) {
            continue;
        }

        if (node->spared) {
            workspace_buckets_add(buckets, item, node->spared);
        } else if (!node->reached) {
            workspace_buckets_add(buckets, item, &plan->ceded.unreached);
        } else if (item->state == WORKSPACE_STATE_OBSTRUCTING) {
            workspace_buckets_add(buckets, item, &plan->nodes);
        }
    }

    workspace_buckets_fill(buckets);
    return plan;
}

/* ══════════════════════════════════════════════════════════════════
 * Occupancy
 * ══════════════════════════════════════════════════════════════════ */

/**
 * Does what stands at the path disagree with what the row materializes?
 *
 * Something known to stand there that is not the node the row's type stands as
 * (core/workspace.h workspace_type_occupant) — the link itself, never its target:
 * deploy unlinks the link and never follows it, so the target's type and
 * permissions are none of its business.
 */
static bool occupant_conflicts(fs_occupant_t occ, path_type_t type) {
    return deploy_occupant_present(occ) && occ != workspace_type_occupant(type);
}

/**
 * One clearance's walk — everything beneath a blob row's path that its landing
 * removes, judged before anything is removed
 *
 * Every blocker the walk meets is the walk's to write (deploy_blocker_t). A stop
 * writes the row's skip in the making — its reason and the path it names
 * (stop_clearance) — and the row is skipped iff one did. The first copy only
 * --force removes is held beside it, the blocker it would be, for the consent
 * that follows the walk: a skip's blocker only where that consent refuses. The
 * removals grow as the walk vouches for them, each directory after everything
 * it holds, deepest first — the row's alone until its verdict takes them onto
 * the run's (deploy_preflight_t's clears); a skip takes none. Lives as long as
 * the row's decision; its list is the preflight's arena's.
 */
typedef struct {
    const workspace_t *ws;             /* The load's items, met cold by path (workspace_find) */
    arena_t *arena;                    /* The removals below, and a stop's path */
    deploy_skip_t *skip;               /* The row's skip in the making: a stop's reason and blocker */
    const workspace_item_t **clears;   /* Every copy vouched for so far, deepest first */
    size_t clear_count;
    size_t clear_capacity;
    deploy_blocker_t edit;             /* The first copy only --force removes; none where it met none */
} deploy_walk_t;

/**
 * Stop the clearance at a path: the skip's reason, and the path it names
 *
 * Every stop the walk makes — what no landing may remove, or a directory it may
 * not read or empty — writes the row's skip, the path copied out of the walk's
 * buffer. An UNREADABLE stop's fault is classed off the bits at the path
 * (fs_denied), the read every such stop failed for: an opendir refused, or a
 * look its parent's search bit refused, which resolves no further either — sudo's
 * where the bits refuse this identity, no remedy's otherwise, as workspace_fault_t
 * says of a failed look. The engine reads none of it; the screen names the stop
 * and its remedy.
 *
 * @return false, the vouch's answer that ends the walk
 */
static bool stop_clearance(
    deploy_walk_t *walk, deploy_skip_reason_t reason, const char *path
) {
    walk->skip->reason = reason;
    walk->skip->blocker = (deploy_blocker_t){
        .path = arena_strdup(walk->arena, path),
        .fault = reason == DEPLOY_SKIP_UNREADABLE
            ? (fs_denied(path, R_OK) ? WORKSPACE_FAULT_UNREADABLE : WORKSPACE_FAULT_UNVERIFIED)
            : WORKSPACE_FAULT_NONE,
    };

    return false;
}

/* The vouch and the walk each ask the other: an entry that is a directory copy
 * is walked as the occupant is, and the walk asks the vouch of every entry it
 * meets. The pair turns once per level, each holding its directory open, so a
 * tree deeper than the descriptor limit stops "cannot be read" with nothing removed
 * (stated). */
static bool check_clearance(deploy_walk_t *walk, const char *path);

/**
 * May the clearance look past this entry? — the walk's vouch
 *
 * The entry's item, met cold by its path, answers by the landing's table
 * (core/deploy.h deploy_clearance): what no landing removes, or one it could
 * not look at, stops the walk; the first copy only --force removes is held as
 * the walk's edit, and the walk goes on, so a stop anywhere outranks it. A
 * directory copy goes once everything in it does, walked as the occupant is;
 * each copy joins the removals after everything it holds, deepest first.
 *
 * Met by the spelling the walk joined (sys/filesystem.h fs_directory_emptiness),
 * the join's own key: an entry the load knows by another spelling alone is a
 * stranger here, a stop in the safe direction (stated). And no removal here takes
 * an active row's entry: an orphan a row stands on under another spelling is
 * the guard's release, never a landing's (core/workspace.c
 * workspace_analyze_orphans).
 */
static bool vouch_clearance(const char *entry, void *ctx) {
    deploy_walk_t *walk = ctx;
    const workspace_item_t *item = workspace_find(walk->ws, entry);

    switch (deploy_clearance(item)) {
        case DEPLOY_CLEARANCE_REFUSED:
            return stop_clearance(walk, DEPLOY_SKIP_OCCUPIED, entry);
        case DEPLOY_CLEARANCE_UNREADABLE:
            return stop_clearance(walk, DEPLOY_SKIP_UNREADABLE, entry);
        case DEPLOY_CLEARANCE_NEEDS_FORCE:
            if (!walk->edit.item) {
                walk->edit = (deploy_blocker_t){ .path = item->filesystem_path, .item = item };
            }
            break;
        case DEPLOY_CLEARANCE_OK:
            break;
    }

    if (item->occupant == FS_OCCUPANT_DIRECTORY && !check_clearance(walk, entry)) {
        return false;
    }

    walk->clears = arena_grow(
        walk->arena, walk->clears, &walk->clear_capacity, walk->clear_count + 1,
        sizeof(*walk->clears)
    );
    walk->clears[walk->clear_count++] = item;
    return true;
}

/**
 * Walk a directory a landing removes — the occupant at a blob row's path, or a
 * directory copy beneath it — and answer whether the walk may go on
 *
 * Removability before any removal (lib/git/unpack-trees.c
 * verify_clean_subdirectory, whose split this is): every entry vouched for first
 * (vouch_clearance), so what stops the walk anywhere leaves nothing removed.
 * Then the directory's own bits, asked only where it holds a removal of the walk's
 * — an empty directory's rmdir is its parent's question — so the unlinks and
 * rmdirs inside it will land: PERMISSION where they deny the run, no hold widening
 * a copy (stated); OS metadata alone in a directory whose bits deny the run is
 * not asked of, and meets its refusal at the removal (stated).
 *
 * @param walk The row's walk (must not be NULL)
 * @param path The directory (must not be NULL)
 * @return Whether the walk may go on; false where it stopped, the stop on the skip
 */
static bool check_clearance(deploy_walk_t *walk, const char *path) {
    const size_t before = walk->clear_count;

    switch (fs_directory_emptiness(path, vouch_clearance, walk)) {
        case FS_DIR_EMPTY:
            break;
        case FS_DIR_OCCUPIED:
            return false;   /* the vouch's stop, on the skip already */
        case FS_DIR_UNREADABLE:
            return stop_clearance(walk, DEPLOY_SKIP_UNREADABLE, path);
    }

    if (walk->clear_count > before && fs_denied(path, W_OK | X_OK)) {
        return stop_clearance(walk, DEPLOY_SKIP_PERMISSION, path);
    }

    return true;
}

/**
 * Remove one node in a planned path's way so the row's own type can land
 *
 * Every arm removes exactly one node: unlink for a file, a symlink or a device,
 * rmdir for a directory that holds nothing (fs_remove_empty_dir clears OS metadata
 * and refuses anything else). Deploy owns no recursive removal at all — a directory
 * goes once each copy in it has, one node at a time, deepest first (clear_copies)
 * — which is what lets the clearance's walk be a prediction rather than a guard:
 * a directory that fills up between the two stops the run instead of going with
 * it. Absence is success — a race that removes the node first has done this
 * function's work.
 */
static error_t clear_occupant(const char *path, fs_occupant_t occ) {
    return (occ == FS_OCCUPANT_DIRECTORY) ? fs_remove_empty_dir(path)
                                          : fs_remove_file(path);
}

/* ══════════════════════════════════════════════════════════════════
 * Ancestors
 * ══════════════════════════════════════════════════════════════════ */

/**
 * Byte length of the ancestor ending at the slash at index `slash`. The root is
 * the one ancestor that IS its slash: index 0 means "/", one byte.
 */
static size_t ancestor_len(size_t slash) {
    return slash ? slash : 1;
}

/**
 * What stands at the ancestor of `scratch` ending at the slash at index `slash`
 * — NUL-terminated in place for the probes, restored afterwards.
 *
 * Two probes, for two different questions. lstat says whether anything is there
 * at all: a dangling symlink is, and mkdir and rename trip over it exactly as
 * they would over a file. stat, for a symlink only, says whether the path leads
 * to a directory: a symlinked configuration directory is a directory for the
 * purpose of writing beneath it. *out_is_dir is that second answer; *out_st is
 * the lstat of a present ancestor. errno is lstat's on FS_OCCUPANT_UNKNOWN.
 *
 * The stat-through-the-link is exactly where a symlink squatting a CLAIMED
 * directory would read as a directory and wave the write through — which is why
 * the ancestry rung (check_ancestry) guards claimed ancestors, either class,
 * before the ladder reaches a probe; this probe's answer stands for the ones no
 * claim names, the user's own arrangement. Exactly so: an enabled claim at an
 * ancestor of a planned row leaves a directory row standing there, the rung's
 * to guard, or no row would stand beneath it (core/manifest.c manifest_layer).
 */
static fs_occupant_t probe_ancestor(
    char *scratch, size_t slash, bool *out_is_dir, struct stat *out_st
) {
    size_t len = ancestor_len(slash);
    char saved = scratch[len];
    scratch[len] = '\0';

    fs_occupant_t occ = fs_lstat_occupant(scratch, out_st);
    int saved_errno = errno;

    if (occ == FS_OCCUPANT_DIRECTORY) {
        *out_is_dir = true;
    } else if (occ == FS_OCCUPANT_SYMLINK) {
        struct stat target;
        *out_is_dir = (fs_stat(scratch, &target) == 0) && S_ISDIR(target.st_mode);
    } else {
        *out_is_dir = false;
    }

    scratch[len] = saved;
    errno = saved_errno;

    return occ;
}

/**
 * Nearest present ancestor of an absolute path (parent, grandparent, …)
 *
 * Present by lstat — see probe_ancestor. `scratch` is a writable copy of the
 * path, intact on return; *out_slash receives the index of the slash that ends
 * the ancestor (0 for "/"), *out_occ what stands there, *out_is_dir whether the
 * path leads to a directory through it, *out_st its lstat. False only when lstat
 * fails for a reason other than absence; errno is preserved for the caller to
 * judge.
 */
static bool nearest_ancestor(
    char *scratch, size_t *out_slash,
    fs_occupant_t *out_occ, bool *out_is_dir, struct stat *out_st
) {
    size_t i = strlen(scratch);
    for (;;) {
        do {
            CHECK_ARG(i > 0, "the planned path is absolute");
        } while (scratch[--i] != '/');

        fs_occupant_t occ = probe_ancestor(scratch, i, out_is_dir, out_st);
        if (occ == FS_OCCUPANT_UNKNOWN) {
            return false;
        }
        if (occ != FS_OCCUPANT_NONE) {
            *out_slash = i;
            *out_occ = occ;
            return true;
        }
        if (i == 0) {
            errno = ENOENT;                     /* "/" itself absent — cannot happen */
            return false;
        }
        /* ENOENT: keep climbing. ENOTDIR: a higher ancestor is a non-directory
         * — keep climbing until the probe lands on it. */
    }
}

/**
 * May the run hold this directory or regular file where it stands?
 *
 * A hold sets a standing directory's mode through the directory's own descriptor,
 * opened for reading (sys/filesystem.h fs_set_dir_mode), and a claim is set in
 * place through the same open, either kind's (fs_set_ownership). So the run may
 * hold a node only where it may change it — its owner, or a run that holds root
 * (identity_may_chmod) — and the node's bits grant it the read (fs_denied): one
 * the run owns and may not read is no more its to hold than another's. A run
 * that holds root passes both, save where the bits deny root as well.
 *
 * @param path The node's (must not be NULL)
 * @param st The look that found it there (must not be NULL): the climb's lstat
 *        at a landing, the load's at a planned row
 */
static bool holdable(const char *path, const struct stat *st) {
    return identity_may_chmod(identity(), st->st_uid) && !fs_denied(path, R_OK);
}

/**
 * The item of a present directory this run may hold, or NULL
 *
 * A directory the view names — any enabled profile, in scope or not, either class,
 * the same reach create_ancestor has — that the run may hold where it stands
 * (holdable). The run may carry it at a working mode while the paths beneath it
 * land, until the caller's release (deploy_release), so its current mode can
 * never refuse a path beneath it. The class does not enter: a claim's mode is
 * captured with the very children it would refuse, and that argument is the
 * ancestor claim's as much as the tracked one's — the alternative would make
 * the reach depend on whether the user typed the directory or a file inside it.
 * Nothing else is ours to touch: a directory no row names whose bits deny the
 * run is a permission error, and so is a claimed one the run may not hold —
 * another's, or one whose bits refuse it the read.
 *
 * Asked by the landing check and the landing's open (check_landing,
 * open_landing_directory): the prediction and the mechanism, one question.
 *
 * @param st lstat of the directory (must not be NULL)
 */
static const workspace_item_t *holdable_directory(
    const workspace_t *ws, const char *path, const struct stat *st
) {
    const workspace_item_t *item = workspace_find(ws, path);

    /* The view's claim, which an active item carries and an orphan's does not:
     * a directory only a record remembers is no claim to hold */
    if (item && item->row &&
        item->item_kind == PATH_KIND_DIRECTORY && holdable(path, st)) {
        return item;
    }
    return NULL;
}

/* ══════════════════════════════════════════════════════════════════
 * Preflight
 * ══════════════════════════════════════════════════════════════════ */

/**
 * Is `path` a directory row this run will deploy?
 *
 * A deployable row is one the directory pass acts on before any file is written:
 * it creates the path, replaces whatever squats it, or converges what is already
 * there — and whichever it does, once its verdict says it will, the directory
 * carries a working mode until the caller's release (deploy_release), or is opened
 * at the landing that needs one, being the run's to hold (open_landing_directory),
 * so nothing planned beneath it is refused on its account. Asked of the verdicts
 * rather than the plan: a skipped directory row does none of that, and vouches
 * for nothing beneath it.
 *
 * Asked by the ladder of an ancestor of the row in hand — the squatted directory
 * above it, the one its landing stands in — whose fate the walk, in path order,
 * has taken already; by the ancestors pass, of the walk's whole.
 */
static bool directory_is_deployable(
    const deploy_preflight_t *verdicts, const char *path
) {
    for (size_t i = 0; i < verdicts->directories.count; i++) {
        if (strcmp(verdicts->directories.entries[i].item->filesystem_path, path) == 0) {
            return true;
        }
    }

    return false;
}

/**
 * Is `path` dotta's node this run replaces?
 *
 * directory_is_deployable's twin for dotta's own node above rows of the run:
 * one preflight decided to replace (deploy_preflight_t's replaces), which the
 * first act beneath it replaces on its way (replace_node), so nothing planned
 * beneath it is refused on its account. Asked by the ancestry rung of the squatter
 * above the row in hand, which the walk, in path order, has decided already.
 */
static bool node_is_replaced(const deploy_preflight_t *verdicts, const char *path) {
    for (size_t i = 0; i < verdicts->replaces.count; i++) {
        if (strcmp(verdicts->replaces.entries[i]->filesystem_path, path) == 0) {
            return true;
        }
    }

    return false;
}

/**
 * The fate an ancestor imposes on a planned row
 *
 * What the ladder asks before any probe of its own, of the directories on the
 * row's way whose fate the run has already decided. A pending directory row the
 * walk skipped for its pair with nothing standing there leaves the row nothing
 * to land in: no directory will stand there, whatever converges above it. A
 * squatter above the path where the view requires a directory — a directory row's,
 * or dotta's node above the row — invalidates every probe beneath it — the landing
 * check's included: a symlink squatting a claimed directory points somewhere
 * real and writable, so the landing probe would wave the write through and the
 * run would deploy INTO the link's target, over whatever the user keeps there.
 * The walk notes the first beside its fates (deploy_preflight_t's skipped_absent);
 * the row's item keeps the second (core/workspace.h workspace_item_t's
 * squatter_above — the outermost, fate-blind, with the claim the load noted beside
 * it), and this splits the answer by what the run itself decided about that
 * ancestor, the premise the plan carried by scope now asked of the verdicts, so
 * it is exactly true. One arm per fate, in the order asked, each writing what
 * it decides:
 *
 *   absent        the walk skipped a directory row on the way for its pair, and
 *                 nothing stands there as the run will find it: no directory
 *                 will stand there, so the row cannot land. OWNERSHIP, that row
 *                 named — a sentence about the row's own way, never the named
 *                 row's claim, which its own line says
 *   deployable    the directory pass converges the ancestor before this row is
 *                 reached — created, fixed or replaced — or it is dotta's node,
 *                 which the way replaces before anything beneath it lands, so
 *                 from here down the path is empty at write time. *out_absent;
 *                 the row is asked nothing else
 *   skipped       the squatter stays: nothing beneath it can land, and no
 *                 probe of the path can be trusted about it. The row takes the
 *                 squatter's class, the squatter named — the fate is the
 *                 squatter's, so the class (--force or not) and the exit code
 *                 must be too — in the one sentence true of any squatter: TYPE
 *                 ("not looked at, beneath" it) where --force lifts both, ANCESTOR
 *                 ("is not a directory") where no flag does. Never the squatter's
 *                 own reason: a reason is a sentence about the row that carries
 *                 it (deploy_skip_reason_t), and the squatter's — a parent refusing
 *                 it, a pair its own claim names — is false of the row beneath.
 *                 The squatter's own skip, listed above the row, says why it
 *                 stays and names the remedy for both
 *   no fate       this run never reaches the ancestor (out of scope, -p'd
 *                 away, -e'd, or an ancestor claim the plan never holds): ANCESTOR
 *                 — the same fate a squatter no row names earns at check_landing,
 *                 an incapacity. The skip carries the squatter's class — the
 *                 load's own note of it, kept with the path on the row's item —
 *                 because the remedies part ways there: a wider scope plans a
 *                 tracked row's squatter, and dotta's own copy at a rung, the
 *                 view having moved past it (promoted, deploy_plan_build); the
 *                 named re-derivation retires an ancestor claim the user's own
 *                 squatter holds
 *
 * The class is written in the no-fate arm alone — a row beneath a skipped squatter
 * leaves the ancestry NONE, its remedy being that squatter's own line's
 * (core/deploy.h deploy_skip_t). Called before check_landing by the ladder, and
 * once more per ancestor candidate; the ladder decides in path order, so an
 * ancestor's own fate is always already taken when a row beneath it is reached
 * — and noted, where it was skipped for its pair with nothing standing there.
 * The skip and *out_absent are written only when an ancestor decides — the caller's
 * zero skip and false stand otherwise, and the row judges itself.
 *
 * @param verdicts The fates decided so far (must not be NULL)
 * @param item The planned row's item, the squatter above it kept (must not be NULL)
 * @param skip The row's skip in the making (must not be NULL): the reason — TYPE,
 *        ANCESTOR or OWNERSHIP — the named ancestor's prefix length, and where
 *        the run gave a squatter no fate its class
 * @param out_absent Whether the run empties the path before writing it (must
 *        not be NULL)
 */
static void check_ancestry(
    const deploy_preflight_t *verdicts, const workspace_item_t *item,
    deploy_skip_t *skip, bool *out_absent
) {
    /* Absent: a directory row on the way that this run skipped for its pair, so
     * no directory will stand there and nothing lands beneath it. Asked before
     * the squatter: a squatter that stays skips every row beneath it in its own
     * class, so a noted row stands beneath none but one the run replaces — whose
     * arm would plan this path absent, leaving the climb to meet the pair at
     * execute. The notes are in path order, a prefix before every path it opens,
     * so the first that holds is the outermost, the one skipped for its own pair */
    for (size_t i = 0; i < verdicts->skipped_absent.count; i++) {
        const workspace_item_t *dir = verdicts->skipped_absent.entries[i];
        const size_t len = strlen(dir->filesystem_path);

        if (path_beneath(item->filesystem_path, dir->filesystem_path, len)) {
            skip->reason = DEPLOY_SKIP_OWNERSHIP;
            skip->ancestor = len;
            return;
        }
    }

    if (!item->squatter_above) return;

    /* Deployable: the directory pass converges the ancestor first — or it is
     * dotta's node, which the way replaces before anything beneath it lands
     * (replace_node) */
    if (directory_is_deployable(verdicts, item->squatter_above->filesystem_path) ||
        node_is_replaced(verdicts, item->squatter_above->filesystem_path)) {
        *out_absent = true;
        return;
    }

    /* The two fates left both skip the row, and both name the squatter */
    skip->ancestor = item->squatter_above->len;

    /* Skipped: the squatter's class, never its sentence — consent stays TYPE,
     * and an incapacity reads what every squatter is, not a directory */
    for (size_t i = 0; i < verdicts->skipped.count; i++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[i];

        if (strcmp(s->item->filesystem_path, item->squatter_above->filesystem_path) == 0) {
            skip->reason = deploy_skip_needs_force(s->reason)
                ? DEPLOY_SKIP_TYPE : DEPLOY_SKIP_ANCESTOR;
            return;
        }
    }

    /* No fate: ANCESTOR, and the squatter's class as the load noted it — a row's
     * item keeps a view claim alone, TRACKED to CONFLICT. A wider scope plans
     * every squatter but one: the user's own at a rung (DERIVED), which no plan
     * holds and the named re-derivation answers for */
    skip->reason = DEPLOY_SKIP_ANCESTOR;
    skip->ancestry = item->squatter_above->claim;
}

/**
 * Can this planned path's write land?
 *
 * One question per row that is written, present or absent alike, and never about
 * the path itself: nothing deploy writes needs permission on the path. A file's
 * or a link's node is created beside it and renamed over it (sys/filesystem.h
 * fs_temp_t), what stands in its way is removed from its directory, and
 * deploy_directory mkdirs it — every one of those is an operation on the *parent*.
 * A read-only file, or a symlink pointing into a read-only store, is no obstacle
 * at all.
 *
 * So the question goes to the nearest present ancestor, and to it alone. Every
 * component between it and the planned path is absent, and ensure_parents creates
 * those with the owner triad on until the release (deploy_working_mode) — an
 * absent component can refuse nothing. What stands at the ancestor decides:
 *
 *   a deployable directory    the directory pass converges it first —
 *   row                       created, fixed or replaced — and carries it at a
 *                             working mode; fine, whatever squats it now (a
 *                             squatter there means --force, and the pass replaces
 *                             it before anything lands beneath). A *skipped*
 *                             directory row converges nothing and vouches for
 *                             nothing — it answers below like any stranger's path
 *   a directory the view      ours to hold, either class, where the run may
 *   names                     change it and read it (holdable_directory): if its
 *                             bits deny the run, ensure_parents holds it open
 *                             until the release (deploy_release); fine. Where
 *                             it may not, it answers as any other directory
 *   any other directory       its bits must not deny the run a new entry —
 *                             fs_denied, which unlike a mode test knows about
 *                             ownership, groups, ACLs and root, and asks for
 *                             the user the write will be made as — or the row
 *                             is skipped (PERMISSION); a symlink to a directory
 *                             is asked through the link. What refuses every
 *                             identity there — a read-only filesystem, an immutable
 *                             flag — denies the run nothing, and is the write's
 *                             to meet and report
 *   anything else             a non-directory no row names squats the
 *                             ancestry, and this run will not replace it (Coherent
 *                             Scope) — skipped (ANCESTOR), by hand. The rung
 *                             ran first, so nothing the load saw claims the
 *                             squatter, and the skip carries no class of it —
 *                             nothing enabled claims it at all, a claim of it
 *                             leaving a directory row there or no row beneath
 *                             it (core/manifest.c manifest_layer)
 *   unreachable               EACCES is a denial too (PERMISSION, with no
 *                             ancestor to name); any other errno is left for
 *                             the write to report
 *
 * The mechanism asks the very same questions of the very same ancestor
 * (ensure_parents), so this is a prediction of the run, not a model of it.
 *
 * The skip is written only on a refusal — the caller's zero skip stands when
 * the landing is clear. The named ancestor is a prefix of the planned path itself,
 * so it travels as a byte length (deploy_skip_t). A PERMISSION with an ancestor
 * reads "<ancestor> is not writable", or "is not searchable" where the row's
 * own look was refused beneath it — the refusal asks both bits at once, and the
 * look says which refused; without one, "ancestry cannot be reached" — the zero
 * length is itself the honest fact (the offender could not be named).
 *
 * @param ws Workspace, for the claimed-ancestor lookup (must not be NULL)
 * @param verdicts The fates decided so far, for the deployable-directory test
 *        (must not be NULL)
 * @param path Planned path (must not be NULL)
 * @param skip The row's skip in the making (must not be NULL): PERMISSION or
 *        ANCESTOR, and the refusing ancestor's prefix length (0 where none could
 *        be named)
 */
static void check_landing(
    const workspace_t *ws, const deploy_preflight_t *verdicts, const char *path,
    deploy_skip_t *skip
) {
    char *scratch = heap_strdup(path);

    size_t slash;
    fs_occupant_t occ;
    bool is_dir;
    struct stat st;

    if (!nearest_ancestor(scratch, &slash, &occ, &is_dir, &st)) {
        if (errno == EACCES) {
            skip->reason = DEPLOY_SKIP_PERMISSION; /* no ancestor to name */
        }
        goto cleanup;                             /* anything else: the write reports it */
    }

    scratch[ancestor_len(slash)] = '\0';  /* the ancestor, on its own */

    if (directory_is_deployable(verdicts, scratch)) {
        goto cleanup;
    }
    if (is_dir && !fs_denied(scratch, W_OK | X_OK)) {
        goto cleanup;
    }
    if (occ == FS_OCCUPANT_DIRECTORY && holdable_directory(ws, scratch, &st)) {
        goto cleanup;
    }

    skip->reason = is_dir ? DEPLOY_SKIP_PERMISSION : DEPLOY_SKIP_ANCESTOR;
    skip->ancestor = ancestor_len(slash);

cleanup:
    free(scratch);
}

/**
 * The ownership a row's landing applies
 *
 * The sheet's word, resolved on this host (core/metadata.h metadata_ownership):
 * the claim's names where it names them, the invoker's own owner where it names
 * none, no change where it names no group. Applied on every run, raised or not:
 * on the invoker's own creation the owner restates what the kernel gave, and on
 * a refused syscall's second try (sys/filesystem.h) it is the correction that
 * hands root's node back — the pair is the same either way, so the primitive is
 * never asked which. The group is left to the creation: dotta reproduces no
 * kernel's rule for a new node's group. Whether this run may set the pair is
 * the ownership rung's question, not this one's.
 *
 * Strict ownership mode (strict_ownership=true): a name this host cannot resolve
 * is a fatal error, met before the prompt and never mid-run. Otherwise it is a
 * warning, and no change at all — the claim named someone, and a pair made up
 * in its place would be another claim.
 *
 * @param verdict The row's verdict in the making, its pair opened at no change
 *        (must not be NULL): takes the pair, or loses the ownership from its
 *        claims where this host cannot resolve one
 * @param strict_ownership Fail deployment if ownership cannot be resolved
 * @param warnings Preflight warnings, for a name this host cannot resolve (must
 *        not be NULL)
 * @return The strict_ownership refusal, or NULL — a name this host cannot resolve
 *         is otherwise a warning and no change
 */
static error_t resolve_deployment_ownership(
    deploy_verdict_t *verdict, bool strict_ownership, string_array_t *warnings
) {
    CHECK_NULL(verdict);
    CHECK_NULL(warnings);

    const manifest_row_t *row = verdict->item->row;

    /* The word as this host's ids, the pair the landing applies whatever the
     * run holds — or a name this system does not know: which half, by the name
     * the claim gave it */
    const char *half = NULL;
    const char *name = NULL;
    switch (metadata_ownership(row->owner, row->group, &verdict->uid, &verdict->gid)) {
        case METADATA_OWNERSHIP_RESOLVED:
            return NULL;

        case METADATA_OWNERSHIP_NO_SUCH_USER:
            half = "User";
            name = row->owner;
            break;

        case METADATA_OWNERSHIP_NO_SUCH_GROUP:
            half = "Group";
            name = row->group;
            break;
    }

    /* Fatal under strict_ownership, a configuration or environment mismatch the
     * user asked to be stopped by: one fact, the row, the key and the name, as
     * the warning below says it */
    if (strict_ownership) {
        return error_create(
            ERR_NOT_FOUND, "Cannot deploy '%s' under strict_ownership: %s '%s' does not "
            "exist on this system", row->storage_path, half, name
        );
    }

    /* Otherwise a warning naming the half it could not find, and the deployment
     * continues */
    string_array_pushf(
        warnings, "Could not resolve ownership for %s: %s '%s' does not exist on "
        "this system", row->storage_path, half, name
    );

    /* No change, not a guess: a claim that cannot be honoured is not applied by
     * halves — not the half that resolved, and not the invoker for the half that
     * did not — so the pair stays as the verdict opened it, and the ownership
     * is none of the row's */
    verdict->claims &= ~DIVERGENCE_OWNERSHIP;
    return NULL;
}

/**
 * The ownership rung: the pair the landing applies, and whether this run may set it
 *
 * The last rung, asked of a row every other rung passed. The ownership is resolved
 * for deployable rows alone — a skipped row can neither warn nor fail
 * strict_ownership (deploy_preflight's invariant) — so this is what is left once
 * the path's rungs had nothing to say, and the one rung a row planned absent
 * takes at all. The pair is resolve_deployment_ownership's, decided ahead of
 * every act, so each sets it on the node in hand (fchown on the file or directory
 * fd, lchown on a link's temporary). Whether it is this run's to set is the
 * identity's (identity_may_chown): a run that holds root sets anything, one that
 * does not may neither give a file away nor set a group it does not hold — an
 * OWNERSHIP skip, an incapacity whose remedy is sudo. The pair a claimless row
 * resolves to — the invoker's own owner, no group — is always the run's to set,
 * and so is no change at all, an unknown owner under a warning.
 *
 * The mode is not decided here: the landing reads it off the row, verbatim —
 * total for every kind that carries one (the claim, or the floor manifest_build
 * resolved absence into); a symlink row is never asked (symlink(2) takes no mode).
 * The verdict carries exactly the facts not on the row.
 *
 * @param opts Deployment options (must not be NULL)
 * @param warnings Preflight warnings (must not be NULL)
 * @param verdict The row's verdict in the making, its content decided (must not
 *        be NULL): the ownership is written (resolve_deployment_ownership)
 * @param skip The row's skip in the making (must not be NULL): OWNERSHIP on a
 *        refusal
 * @return Error or NULL on success (a strict_ownership failure is one; a skip
 *         is not)
 */
static error_t check_ownership(
    const deploy_options_t *opts, string_array_t *warnings, deploy_verdict_t *verdict,
    deploy_skip_t *skip
) {
    /* Nothing of the row's to set: an edit keeps its own pair, or the node that
     * stands has the row's already, and a run that could not give either needs
     * no root to leave it there. Any other node is new, so the row's pair is
     * set whatever the kernel gives it. */
    if (!(verdict->claims & DIVERGENCE_OWNERSHIP) ||
        (verdict->content == DEPLOY_CONTENT_DISK &&
        !(verdict->item->divergence & DIVERGENCE_OWNERSHIP))) {
        return NULL;
    }

    error_t err = resolve_deployment_ownership(verdict, opts->strict_ownership, warnings);
    if (err) return err;

    if (!identity_may_chown(identity(), verdict->uid, verdict->gid)) {
        skip->reason = DEPLOY_SKIP_OWNERSHIP;
    }

    return NULL;
}

/**
 * What the landing leaves of an edit beside what Git moved
 *
 * Asked of an edit one version holds beside Git's change (core/workspace.h
 * workspace_item_t's merge, BOTH), and of a conflict the run names a side for
 * (CONFLICT), whose version then stands at each place both changed. The edit
 * stays, in the text the two make, or in the file as it stands where a claim
 * alone is Git's to bring, and nothing but the node that holds it will do: one
 * the run may not hold is FOREIGN. Save where theirs leaves nothing of the edit,
 * which lands the row alone, the verdict as it opened.
 *
 * @param opts Deployment options, a side named for a conflict (must not be NULL)
 * @param cache The run's content cache (must not be NULL)
 * @param verdict The row's verdict in the making (must not be NULL): the content,
 *        the side, and the claims the edit keeps taken from it
 * @param skip The row's skip in the making (must not be NULL): FOREIGN
 */
static void check_edit(
    const deploy_options_t *opts, content_cache_t *cache, deploy_verdict_t *verdict,
    deploy_skip_t *skip
) {
    const workspace_item_t *item = verdict->item;

    if (item->merge == CMP_MERGE_CONFLICT) verdict->side = opts->side;

    /* Theirs may leave nothing of the edit, its text the row's whole, and the
     * rest of the fate hangs on it: with no edit to stay with, a claim the user
     * moved goes back as any does, and the row lands by a rename, which needs
     * nothing of the node. A read that fails here answers nothing, and is the
     * act's to meet */
    if (verdict->side == MERGE_SIDE_THEIRS && (item->divergence & DIVERGENCE_STALE)) {
        content_merge_t merge;
        (void) workspace_merge(cache, item, verdict->side, &merge);
        content_merge_free(&merge);
        if (merge.result == CMP_MERGE_THEIRS) return;
    }

    if (!holdable(item->filesystem_path, &item->st)) {
        skip->reason = DEPLOY_SKIP_FOREIGN;
        return;
    }

    verdict->content = item->divergence & DIVERGENCE_STALE
        ? DEPLOY_CONTENT_MERGE : DEPLOY_CONTENT_DISK;

    /* A claim Git moved is set on either. Any other that differs is the user's,
     * and stays with the edit, none of the row's; and so does one both moved
     * apart, where ours is the side */
    verdict->claims &= ~item->divergence | workspace_claims_moved(item->row, item->record);
    if (verdict->side == MERGE_SIDE_OURS) verdict->claims &= ~workspace_claims_apart(item);
}

/**
 * Does a deployable row of either kind lie beneath `dir`?
 *
 * The question that makes a directory row outside the plan an ancestor the run
 * may create: ensure_parents climbs from each deployed path to its nearest present
 * ancestor and creates every component in between, so a directory row above no
 * deployable row is never reached. The reach is the verdicts', not the plan's:
 * a skipped row is never written, so an absent claimed ancestor whose only
 * descendants this run skips is never planned, never created, and can neither
 * warn nor fail strict_ownership (see deploy_preflight's invariant). The same
 * question keeps dotta's node among the replaced: no act's way meets one with
 * no deployable row beneath it (deploy_preflight, at the walk's end).
 *
 * @param verdicts Both verdict kinds decided (must not be NULL)
 * @param dir Directory path (must not be NULL)
 */
static bool above_deployable_row(
    const deploy_preflight_t *verdicts, const char *dir
) {
    const deploy_verdicts_t *kinds[] = { &verdicts->directories, &verdicts->files };
    size_t len = strlen(dir);

    for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
        for (size_t i = 0; i < kinds[k]->count; i++) {
            if (path_beneath(kinds[k]->entries[i].item->filesystem_path, dir, len)) {
                return true;
            }
        }
    }

    return false;
}

/**
 * Decide the fate of every planned row: a verdict, or a skip
 *
 * Workspace = analysis layer, preflight = decision layer, execute = execution
 * layer. Divergence verdicts and occupants are read off the item each pending
 * bucket holds; the filesystem-level questions are the landing, whether the run
 * may hold a node that stays (holdable), what theirs leaves of an edit
 * (check_edit), and, for a directory standing where a file belongs, the clearance's
 * walk beneath it (check_clearance).
 *
 * Every pending row gets exactly one fate — a verdict or a skip, the totality
 * equation — so the verdict arrays hold deployable rows alone and the executors
 * read them without a gate. A row planned beneath a squatter this run replaces
 * gets its verdict too — absent, nothing asked — so the executors read one shape
 * for every row; beneath a squatter this run skips, it takes that skip's class
 * instead, TYPE or ANCESTOR, beneath one the run never reaches it is skipped
 * ANCESTOR, and beneath a pending directory row skipped for its pair with nothing
 * standing there it is skipped OWNERSHIP, naming that row — the ancestry rung
 * (check_ancestry), asked before any probe of the row's own. Every node of the
 * plan gets one fate the same way, in the same walk: replaced or skipped, or
 * left as it stands where no row beneath it lands.
 */
error_t deploy_preflight(
    const workspace_t *ws, const deploy_plan_t *plan, const deploy_options_t *opts,
    content_cache_t *cache, arena_t *arena, deploy_preflight_t **out
) {
    CHECK_NULL(ws);
    CHECK_NULL(plan);
    CHECK_NULL(opts);
    CHECK_NULL(cache);
    CHECK_NULL(arena);
    CHECK_NULL(out);

    /* The verdicts and every array they are held in are the arena's, beside the
     * items they borrow: nothing frees them, and a failure below leaves a partial
     * preflight as the arena's bytes. */
    deploy_preflight_t *verdicts = arena_calloc(arena, 1, sizeof(*verdicts));
    ptr_array_init(&verdicts->skipped_absent, arena, 0);
    string_array_init(&verdicts->warnings, arena, 0);

    /* One slot per pending item — verdict or skip, so the skip array's bound is
     * both kinds together, and the plan's nodes beside them, a node the run keeps
     * being a skip — one per node for the ones replaced, and one per directory
     * item for the ancestors (an upper bound; the count says how many were
     * decided). */
    workspace_items_t files = plan->files.pending;
    workspace_items_t dirs = plan->directories.pending;
    workspace_items_t all_dirs = workspace_directories(ws);

    verdicts->directories.entries = arena_calloc(
        arena, dirs.count, sizeof(*verdicts->directories.entries)
    );
    verdicts->files.entries = arena_calloc(
        arena, files.count, sizeof(*verdicts->files.entries)
    );
    verdicts->ancestors.entries = arena_calloc(
        arena, all_dirs.count, sizeof(*verdicts->ancestors.entries)
    );
    verdicts->skipped.entries = arena_calloc(
        arena, files.count + dirs.count + plan->nodes.count, sizeof(*verdicts->skipped.entries)
    );
    const workspace_item_t **replaces = arena_calloc(
        arena, plan->nodes.count, sizeof(*replaces)
    );

    verdicts->replaces.entries = replaces;

    /* The nodes are an index the walk writes in place, the rows beneath each
     * reading its fate as the walk goes (check_ancestry). The copies are read
     * by no fate, and no plan bounds them — a walk meets what its readdir does,
     * a name twice where a directory changes under it — so each deployable row's
     * go into a bucket with its verdict, filled once the walk is done
     * (core/workspace.h workspace_buckets_t): none on a healthy load. */
    workspace_buckets_t *buckets = workspace_buckets_create(arena);

    /* Every planned row, in path order, either kind; then the ancestors. A fate
     * is a prediction of what the run will find at the row's path and on the
     * way to it, so it is decided after the fate of every one of the row's
     * ancestors, of either kind — which is all the rungs ask of the fates decided
     * so far: the absent directory skipped for its pair and the squatter above
     * the row, a directory row's or dotta's node (check_ancestry), and the
     * deployable directory its landing stands in (check_landing), are ancestors
     * of it. The plan's two pending slices are each in path order
     * (workspace_kind_order), so the walk merges them, and an ancestor, a prefix
     * of every path beneath it, comes first; the plan's nodes are in path order
     * too, and each is decided before the first row that sorts after it.
     * core/cleanup's preflight decides in the order its fates read each other
     * too — there children before parents, so a directory reads the fates of
     * everything it holds. The verdicts fill per kind, each in path order, the
     * order deploy_execute acts in within a kind; the skips and the warnings
     * come out in path order, so a skipped squatter precedes the rows beneath it.
     *
     * The ancestors come last though the run creates them first: which directory
     * rows it may create on the way is derived from the planned rows as a whole,
     * not decided row by row. */
    for (size_t d = 0, f = 0, n = 0; d < dirs.count || f < files.count;) {
        /* The row next in path order: a directory row while one is left and the
         * file rows are spent or it sorts first. The two slices never hold one
         * path: the view holds one row per path. */
        const workspace_item_t *item = d < dirs.count && (f == files.count ||
            strcmp(dirs.entries[d]->filesystem_path, files.entries[f]->filesystem_path) < 0)
            ? dirs.entries[d++] : files.entries[f++];

        const char *path = item->filesystem_path;

        /* Every node of the plan that sorts before this row, decided first: a
         * node is a prefix of every row beneath it, so it is decided before them,
         * and after every fate it reads — its parent's, a prefix of its own path.
         * Each has a pending row beneath it (deploy_plan_t), so none is left
         * when the rows are. */
        for (; n < plan->nodes.count &&
            strcmp(plan->nodes.entries[n]->filesystem_path, path) < 0; n++) {
            const workspace_item_t *node = plan->nodes.entries[n];

            /* Dotta's node above rows of the run. Its ancestry is settled by
             * construction: it was looked at, so no squatter stands above it,
             * and it stands, so its parent does. Its reach: the landing rule
             * asked of its own path — the unlink and the directory created in
             * its place both land through its parent (check_landing). Its consent,
             * after its reach: dotta's own copy untouched goes unasked, any other
             * only under --force (core/deploy.h deploy_clearance). Kept, its
             * skip comes before the rows beneath it, which take its class
             * (check_ancestry). Replaced, they are planned absent, and the first
             * of them to land replaces it on its way (replace_node). */
            deploy_skip_t skip = { .item = node };
            check_landing(ws, verdicts, node->filesystem_path, &skip);
            if (skip.reason == DEPLOY_SKIP_NONE && !opts->force &&
                deploy_clearance(node) == DEPLOY_CLEARANCE_NEEDS_FORCE) {
                skip.reason = DEPLOY_SKIP_TYPE;
            }

            if (skip.reason != DEPLOY_SKIP_NONE) {
                verdicts->skipped.entries[verdicts->skipped.count++] = skip;
            } else {
                replaces[verdicts->replaces.count++] = node;
            }
        }

        /* Its ancestry first, before any probe: a directory on the way that the
         * walk skipped for its pair, absent, leaves the row nothing to land in,
         * and a squatter above this path invalidates every look taken beneath
         * it, the landing check's included. The walk is in path order, so such
         * an ancestor's own fate is already taken. The row is decided into a
         * skip and a verdict, and takes one: each rung that refuses writes the
         * skip — the reason, and the ancestor it names with the claim there —
         * and the row is skipped iff one did. The clearance's walk writes into
         * the same skip where it stops, and the removals it vouches for go onto
         * the run's with the row's verdict (check_clearance). */
        deploy_skip_t skip = { .item = item };
        deploy_walk_t walk = { .ws = ws, .arena = arena, .skip = &skip };
        bool absent = false;

        check_ancestry(verdicts, item, &skip, &absent);

        /* The path's rungs, unless its ancestry answered. A row planned as absent
         * is asked none of them: the path is empty once the directory pass has
         * converged the ancestor — no type, no content, nothing in the way, and
         * the landing is that ancestor's. So the verdict opens as that row's:
         * nothing at the path, where its item says only that nothing was looked
         * at, and the row written whole, its claims with it. */
        deploy_verdict_t verdict = {
            .item     = item,
            .occupant = FS_OCCUPANT_NONE,
            .content  = DEPLOY_CONTENT_ROW,
            .claims   = DIVERGENCE_MODE | DIVERGENCE_OWNERSHIP,
            .uid      = (uid_t) -1,
            .gid      = (gid_t) -1,
        };

        if (skip.reason == DEPLOY_SKIP_NONE && !absent) {
            verdict.occupant = item->occupant;

            if (!opts->force && (item->merge == CMP_MERGE_BOTH ||
                (item->merge == CMP_MERGE_CONFLICT && opts->side != MERGE_SIDE_NONE))) {
                check_edit(opts, cache, &verdict, &skip);
            } else if (item->occupant == workspace_type_occupant(item->row->type) &&
                item->fault == WORKSPACE_FAULT_NONE &&
                !(item->divergence & (DIVERGENCE_CONTENT | DIVERGENCE_STALE))) {
                /* The row's content stands there already — its own kind, a look
                 * that answered, no bit of the content's axis — so its claim
                 * alone is set, on that node, where the run may hold it (holdable).
                 * One it may not is FOREIGN at a directory, which is nothing
                 * but the node; a file is written whole instead, a rename needing
                 * nothing of the node it replaces, and so is a link, which no
                 * descriptor opens. */
                if (item->occupant != FS_OCCUPANT_SYMLINK && holdable(path, &item->st)) {
                    verdict.content = DEPLOY_CONTENT_DISK;
                } else if (item->item_kind == PATH_KIND_DIRECTORY) {
                    skip.reason = DEPLOY_SKIP_FOREIGN;
                }
            }

            /* The rungs, first match wins — the enum's own order. Every write
             * lands a new entry through the parent — a temp file or a link renamed
             * over the path, a directory created or put where a squatter stood
             * — whether or not something is already at the path, so one question
             * covers them all, and it is never about the path itself (the landing);
             * a claim set in place lands none, and is not asked. The two below
             * are what the row's content would overwrite: a merge keeps the edit,
             * and is asked neither. A row the workspace could not settle is asked
             * the landing too, and skipped on its own account only when the landing
             * had nothing to say (the leftover, below). */
            if (skip.reason == DEPLOY_SKIP_NONE && verdict.content != DEPLOY_CONTENT_DISK) {
                check_landing(ws, verdicts, path, &skip);
            }

            if (skip.reason == DEPLOY_SKIP_NONE && verdict.content == DEPLOY_CONTENT_ROW) {
                if (occupant_conflicts(item->occupant, item->row->type)) {
                    /* Type: what stands at the path decides the remedy, and whose
                     * it is decides the consent. STALE on a kind the row does
                     * not have is the workspace's proof that Git retyped the
                     * path past the node dotta last saw there — the copy it
                     * confirmed, or the directory its record names — and TYPE
                     * that disk left that node — the user's edit of the kind —
                     * beside it or alone (the frame across kinds, either row
                     * kind: core/workspace.c workspace_analyze_content). So the
                     * consent is the content rung's own question: Git's move
                     * with no edit of the user's beside it loses nothing, and
                     * needs no --force, as a STALE row's bytes never do; an edit
                     * asks for --force, both sides moved or the user's alone
                     * (deploy_content_conflicts). The proof is the bit and never
                     * an absence of conflict: the analyses read every kind mismatch
                     * they can see off the look, before any read and whatever
                     * the key, so a mismatch without STALE carries TYPE and asks
                     * for --force.
                     *
                     * A directory in a blob row's way goes with everything beneath
                     * it or not at all: the clearance walks it first, stopping
                     * at what no landing may remove — a stop on the skip, which
                     * no flag lifts — and holding the first copy only --force
                     * removes (check_clearance), whose consent the landing waits
                     * on beside the occupant's own, the copy named: the skip's
                     * blocker, none where the walk met none. A directory row's
                     * squatter is a non-directory (the link itself, so a symlink
                     * to a directory counts), replaced one node at a time, and
                     * never a directory — that is the row converging in place —
                     * so it holds nothing to walk: its own consent is its one
                     * question, and "use --force" always the true remedy. */
                    if (item->occupant == FS_OCCUPANT_DIRECTORY) {
                        (void) check_clearance(&walk, path);
                    }

                    if (skip.reason == DEPLOY_SKIP_NONE && !opts->force &&
                        (walk.edit.item || !(item->divergence & DIVERGENCE_STALE) ||
                        deploy_content_conflicts(item))) {
                        skip.reason = DEPLOY_SKIP_TYPE;
                        skip.blocker = walk.edit;
                    }
                } else if (!opts->force && verdict.side == MERGE_SIDE_NONE &&
                    deploy_content_conflicts(item)) {
                    /* Content, asked only when the occupant is the row's own
                     * type: a path holding something else has no content to compare
                     * — the mask's TYPE arm cannot fire here, a conflicting
                     * occupant took the TYPE rung above; it is load-bearing at
                     * that rung's consent and at the preview's other read. A
                     * directory row never carries CONTENT: a directory claims
                     * no content at all. And only where no side settled it: the
                     * edit's bits stand on the item still where theirs left nothing
                     * of it (check_edit) */
                    skip.reason = DEPLOY_SKIP_CONTENT;
                }
            }

            /* A row the workspace could not settle is no verdict — the fault,
             * not its unstattable symptom. The fault has two producers: the path
             * could not be lstat'd (occupant UNKNOWN, which no rung above judges
             * — UNKNOWN is not present), or the look at a file row's content
             * failed with the row's own kind standing — a blob that could not
             * be loaded, decrypted or compared, an open the file refused — which
             * the content rung cannot catch either: a failed look accumulates
             * no content verdict. (A kind mismatch makes no content look to fail:
             * it is judged off the lstat before any read, and TYPE takes it above.)
             * A directory row's one producer is the unstattable path, but the
             * rung reads the fault, not the occupant. Nothing can say what the
             * run will find there, or that the write's own read will fare better,
             * and nothing is written on a guess. The ancestry that refused an
             * lstat is what refuses the write, and the landing has just named
             * it when it could (EACCES on the way up); the row is skipped on
             * its own account only when the landing had nothing to say — a failure
             * the run would otherwise have met mid-run, after siblings already
             * wrote. */
            if (skip.reason == DEPLOY_SKIP_NONE && item->fault != WORKSPACE_FAULT_NONE) {
                skip.reason = DEPLOY_SKIP_UNREADABLE;
            }
        }

        /* The row's rung, last: the ownership the landing applies, and whether
         * this run may set it (check_ownership). */
        if (skip.reason == DEPLOY_SKIP_NONE) {
            error_t err = check_ownership(opts, &verdicts->warnings, &verdict, &skip);
            if (err) return err;
        }

        if (skip.reason != DEPLOY_SKIP_NONE) {
            /* A directory row skipped for a pair, nothing standing there as the
             * run will find it, is noted: no row beneath it can land
             * (check_ancestry). Its absence is the walk's occupant, never the
             * item's look, which beneath a squatter the run replaces says only
             * that nothing was looked at */
            if (skip.reason == DEPLOY_SKIP_OWNERSHIP && item->item_kind == PATH_KIND_DIRECTORY &&
                verdict.occupant == FS_OCCUPANT_NONE) {
                ptr_array_push(&verdicts->skipped_absent, item);
            }
            verdicts->skipped.entries[verdicts->skipped.count++] = skip;
            continue;
        }

        /* The verdict, onto its kind's array; and the copies its clearance vouched
         * for, onto the run's — none where no walk ran — each found again beneath
         * the row's path by its act (clear_copies) */
        deploy_verdicts_t *kind = item->item_kind == PATH_KIND_DIRECTORY
            ? &verdicts->directories : &verdicts->files;

        kind->entries[kind->count++] = verdict;

        for (size_t i = 0; i < walk.clear_count; i++) {
            workspace_buckets_add(buckets, walk.clears[i], &verdicts->clears);
        }
    }

    /* The copies, whole: every deployable row's, in path order */
    workspace_buckets_fill(buckets);

    /* The nodes the walk replaces, each kept only where a deployable row lies
     * beneath it, by the ancestors pass's own question (above_deployable_row):
     * one every row beneath which was skipped on its own account is met by no
     * act's way, so it stands, its record with it, and no replace is promised.
     * Asked here, where the verdicts are whole, and ahead of the ancestors, which
     * read the replaced nodes as the rows did (check_ancestry); a row the walk
     * planned absent beneath a node dropped here was skipped, so none of its
     * fates moves. */
    size_t replaced = 0;
    for (size_t i = 0; i < verdicts->replaces.count; i++) {
        if (above_deployable_row(verdicts, replaces[i]->filesystem_path)) {
            replaces[replaced++] = replaces[i];
        }
    }
    verdicts->replaces.count = replaced;

    /* The ancestors: every directory row the run does not act on, absent as the
     * run will find it, that stands above a deployable row. Absent has two
     * readings, both fate-aware now: the rung's — beneath a squatter the run
     * replaces first, a directory row's or dotta's node — or the workspace's
     * own occupant (a clean item's is its look, present). ensure_parents creates
     * exactly these on the way down to a deployed path, with the metadata decided
     * here; a candidate the world makes present before then is simply not created
     * and costs nothing, and one made present past the probe meets the create's
     * refusal, never a convergence (fs_create_dir_exclusive).
     *
     * Every gate reads the verdicts, not the plan: a skipped directory row flows
     * past the first into the candidate pool, and the later gates keep it out —
     * one skipped beneath a squatted ancestor that stays, or beneath an absent
     * one skipped for its pair, is not a parent this run can create (the rung's
     * reason), a TYPE-, FOREIGN- or UNREADABLE-skipped row is not absent (present,
     * as its item read), and a landing-skipped one, like one absent and skipped
     * for its pair, has no deployable row beneath it (the invariant,
     * deploy_preflight's doc). */
    for (size_t i = 0; i < all_dirs.count; i++) {
        const workspace_item_t *item = all_dirs.entries[i];
        const char *path = item->filesystem_path;

        if (directory_is_deployable(verdicts, path)) {
            continue;
        }

        /* Its ancestry, as the ladder asks it. An ancestor takes no skip (below),
         * so this one is the rung's answer alone: its reason is read and it is
         * never pushed. */
        deploy_skip_t skip = { .item = item };
        bool absent = false;

        check_ancestry(verdicts, item, &skip, &absent);
        if (skip.reason != DEPLOY_SKIP_NONE) {
            continue;   /* beneath a squatter that stays, or an absent row skipped for its pair */
        }

        if (!(absent || item->occupant == FS_OCCUPANT_NONE) ||
            !above_deployable_row(verdicts, path)) {
            continue;
        }

        /* The pair, without the ownership rung: an ancestor is outside the plan
         * and has no skip to take, and the rows beneath it are decided by now.
         * A pair this run cannot set meets the refusal at the create, leaving
         * nothing behind (fs_create_dir_exclusive): the first act beneath carries
         * it as its outcome, and every later one fails naming the ancestor
         * (deploy_execute) — the under-approximation this pass accepts for a
         * foreign-owned claim the plan does not hold, derived or tracked outside
         * the run, above a landing the invoker can write. A pending row the walk
         * skipped for its pair is never here: no deployable row stands beneath
         * it. */
        deploy_verdict_t verdict = {
            .item     = item,
            .occupant = FS_OCCUPANT_NONE,
            .content  = DEPLOY_CONTENT_ROW,
            .claims   = DIVERGENCE_MODE | DIVERGENCE_OWNERSHIP,
            .uid      = (uid_t) -1,
            .gid      = (gid_t) -1,
        };

        error_t err = resolve_deployment_ownership(
            &verdict, opts->strict_ownership, &verdicts->warnings
        );
        if (err) return err;

        verdicts->ancestors.entries[verdicts->ancestors.count++] = verdict;
    }

    *out = verdicts;
    return NULL;
}

/* ══════════════════════════════════════════════════════════════════
 * Execute
 * ══════════════════════════════════════════════════════════════════ */

/**
 * A place the run needed a directory at and created none, and the sentence every
 * act beneath it fails with
 *
 * A directory row not converged, a parent the way could not create, or dotta's
 * node the way could not replace, noted by the act that met the failure
 * (note_uncreated) and read before every act after it (poisoned_above). The path
 * is the run's own copy, since a parent's spelling lives only in the climb that
 * met it (ensure_parents). The sentence is minted once, when the place is noted,
 * and borrowed by each act it fails.
 */
typedef struct {
    const char *filesystem_path;  /* The place, the run's arena copy */
    size_t len;                   /* strlen(filesystem_path): the prefix of every path beneath it */
    error_t error;                /* "'<path>' was not <verb>", minted once (base/error.h "Lifetime") */
} deploy_uncreated_t;

/**
 * One execution of the verdicts: what deploy_execute was handed, plus the state
 * the run accumulates. Lives exactly as long as deploy_execute; the parents it
 * created, the nodes and copies of dotta's it removed and the holds it took outlive
 * it, handed to the receipt as it returns — the holds for the caller's release.
 */
typedef struct {
    content_cache_t *cache;             /* every row's bytes, either kind (deploy_file) */
    const workspace_t *ws;              /* a landing directory's item (holdable_directory) */
    const deploy_preflight_t *verdicts; /* the ancestors' metadata, the nodes and copies to remove */
    arena_t *arena;                     /* every list below grows here */
    deploy_outcome_t *ancestors;        /* every claimed parent created: the receipt's ancestors */
    size_t ancestor_count;
    size_t ancestor_capacity;
    const workspace_item_t **replaced;  /* every node of dotta's the way replaced: the receipt's replaced */
    size_t replaced_count;
    size_t replaced_capacity;
    const workspace_item_t **cleared;   /* every copy of dotta's a clearance took: the receipt's cleared */
    size_t cleared_count;
    size_t cleared_capacity;
    deploy_hold_t *holds;               /* every hold taken, in the order taken: the receipt's taken */
    size_t hold_count;
    size_t hold_capacity;
    deploy_uncreated_t *uncreated;      /* every place not created, in the order noted (poisoned_above) */
    size_t uncreated_count;
    size_t uncreated_capacity;
} deploy_run_t;

/**
 * Remember a directory for the release (deploy_release)
 *
 * Only a directory whose owed mode is narrower than its working mode needs holding
 * — for the rest (0755, 0700, …) the working mode IS the owed one, so nothing
 * is held and nothing is done twice. The item is the workspace's, outliving the
 * run and its receipt (deploy_hold_t).
 *
 * Each directory is held once, by its caller's own shape: a planned row converges
 * once (deploy_execute's loop), a claimed parent is held at its first create
 * alone (create_ancestor), and a landing, once held, no longer denies the writes
 * beneath it (open_landing_directory).
 */
static void hold_directory(deploy_run_t *run, const workspace_item_t *item, mode_t mode) {
    if (deploy_working_mode(mode) == mode) return;

    run->holds = arena_grow(
        run->arena, run->holds, &run->hold_capacity, run->hold_count + 1,
        sizeof(*run->holds)
    );

    run->holds[run->hold_count++] = (deploy_hold_t){ .item = item, .mode = mode };
}

/**
 * Note a place the run needed a directory at and created none
 *
 * Called by the act that met the failure, with the verb that act failed at: a
 * directory row's create or replace ("converged", deploy_directory), a parent
 * on the way, either arm of create_ancestor ("created", ensure_parents), and
 * dotta's node on the way, any of its three steps ("replaced", replace_node).
 * That act keeps its own cause; the sentence is the place's, true of every act
 * beneath it, so it is minted here once and each of them borrows it (base/error.h
 * "Lifetime").
 */
static void note_uncreated(deploy_run_t *run, const char *path, const char *verb) {
    run->uncreated = arena_grow(
        run->arena, run->uncreated, &run->uncreated_capacity, run->uncreated_count + 1,
        sizeof(*run->uncreated)
    );

    run->uncreated[run->uncreated_count++] = (deploy_uncreated_t){
        .filesystem_path = arena_strdup(run->arena, path),
        .len = strlen(path),
        .error = error_create(ERR_FS, "'%s' was not %s", path, verb),
    };
}

/**
 * Set what a landing changes of the claim, on the node that stands
 *
 * What agreed at the load is left as it stands by now: a mode or an owner a hook
 * moved since is not put back, which no preview said. A directory's mode is its
 * working one until the release, as a created one's is, and a mode left is its
 * own: -1 has every bit, so none is widened and nothing is held. The landing
 * beneath such a directory opens it where it refuses (open_landing_directory).
 *
 * @param run Run context (must not be NULL)
 * @param v Verdict whose node stays (must not be NULL; borrowed, read-only)
 * @return Error or NULL on success
 */
static error_t set_claims(deploy_run_t *run, const deploy_verdict_t *v) {
    const manifest_row_t *row = v->item->row;
    const divergence_type_t changed = v->item->divergence & v->claims;
    const mode_t mode = changed & DIVERGENCE_MODE ? row->mode : (mode_t) -1;
    const bool directory = v->occupant == FS_OCCUPANT_DIRECTORY;

    error_t err = fs_set_ownership(
        row->filesystem_path, v->occupant, directory ? deploy_working_mode(mode) : mode,
        changed & DIVERGENCE_OWNERSHIP ? v->uid : (uid_t) -1,
        changed & DIVERGENCE_OWNERSHIP ? v->gid : (gid_t) -1
    );
    if (!err && directory) hold_directory(run, v->item, mode);

    return err;
}

/**
 * Materialize one absent ancestor whose own parent exists: a directory the view
 * claims (any profile, in scope or not, either class) with the metadata its
 * ancestor verdict carries, anything else with the word no claim makes — the
 * mode DIR_MODE_DEFAULT, the invoker's own owner, no group (core/metadata.h
 * metadata_ownership) — the pair a claimless row gets, so a directory the second
 * try made root's is handed back like the leaf beneath it. Not a borrowing: the
 * leaf's owner is never read, so a service user's claim below never reaches the
 * system directories above it. An identity that cannot create it meets the refusal
 * an invention would have papered over. The default is exact (fchmod), not
 * umask-masked — dotta reproduces modes, it does not negotiate them — and already
 * carries the owner triad, so a parent no row claims is never held.
 *
 * The verdicts are the authority for what is claimed here, not the view: a
 * directory row preflight did not foresee as absent (present then, gone since)
 * has no metadata decided for it, is created like an unclaimed parent, and is
 * left for the next load to read — which sees its record and its row, and, where
 * the row is tracked, says [mode] if the two disagree.
 *
 * Creation only, either class (fs_create_dir_exclusive): every path it creates
 * was absent when the run probed it, or emptied by the run's own unlink of dotta's
 * node, and one the world made present in between meets ERR_EXISTS as the outcome
 * of the act that met it, and of every later act beneath it by name (its callers
 * note it) — not this run's to converge, the way a planned row would be
 * (deploy_directory). The header's stance on every mid-run surprise, applied to
 * the create itself.
 *
 * Two callers: the climb, at each missing parent of a planned path
 * (ensure_parents), and the replace, at dotta's node's own place (replace_node),
 * where no row stands — an orphan's path — so it takes the claimless arm by
 * construction.
 *
 * @param run Run context (must not be NULL)
 * @param path Absent ancestor to create (must not be NULL)
 * @return Error or NULL on success
 */
static error_t create_ancestor(deploy_run_t *run, const char *path) {
    const deploy_verdicts_t *ancestors = &run->verdicts->ancestors;

    for (size_t i = 0; i < ancestors->count; i++) {
        const deploy_verdict_t *v = &ancestors->entries[i];

        if (strcmp(v->item->filesystem_path, path) != 0) {
            continue;
        }

        const manifest_row_t *dir = v->item->row;

        error_t err = fs_create_dir_exclusive(
            dir->filesystem_path, deploy_working_mode(dir->mode), v->uid, v->gid
        );
        if (err) return err;

        /* Listed and held once: a parent this run created for an earlier row's
         * write, and the world took away since, is created again here and is
         * the run's already — its first hold releases it */
        for (size_t j = 0; j < run->ancestor_count; j++) {
            if (run->ancestors[j].verdict == v) {
                return NULL;
            }
        }

        hold_directory(run, v->item, dir->mode);

        run->ancestors = arena_grow(
            run->arena, run->ancestors, &run->ancestor_capacity, run->ancestor_count + 1,
            sizeof(*run->ancestors)
        );
        run->ancestors[run->ancestor_count++] = (deploy_outcome_t){ .verdict = v };
        return NULL;
    }

    /* A parent no row claims: the word no claim makes, asked of its one producer
     * rather than spelled here a second time — two absences name nothing to miss,
     * so the pair always resolves. Left root's, a climb that claims it — a
     * profile's first capture through it, or a named re-derivation reaching it
     * (core/profiles.h profile_capture_ancestors, profile_derive_ancestors) —
     * would claim it root's, and dotta's own artefact would enter the sheet as
     * intent. */
    uid_t uid;
    gid_t gid;
    (void) metadata_ownership(NULL, NULL, &uid, &gid);

    return fs_create_dir_exclusive(path, DIR_MODE_DEFAULT, uid, gid);
}

/**
 * Open a planned path's landing directory for the run
 *
 * The nearest present ancestor is where the write lands, and its bits must not
 * deny a new entry. An absent chain below it is created at working modes and
 * cannot refuse; the ancestor itself can — a claimed 0555 directory that is already
 * exactly as recorded denies the very child it was captured with. When the run
 * may hold it (holdable_directory) it does, at a working mode built from its
 * current mode so that the release restores exactly what was there, recorded or
 * not (an excluded or out-of-scope row is not the plan's to converge) — set on
 * the directory that stands and never created (fs_set_dir_mode): one the world
 * took away since the climb leaves nothing to set, and the write beneath meets
 * the absence as its row's outcome. Anything else is left alone and the write
 * reports the refusal — so is what refuses every identity (a read-only filesystem,
 * an immutable flag), which denies the run nothing: the hold's chmod lifts the
 * bits and no more, and would meet the refusal as flatly as the write.
 *
 * The questions check_landing asked of the same ancestor, less the one time has
 * answered: a pending row has been converged by the directory pass before any
 * file lands, so it stands here as a directory, at its working mode where the
 * run set it, and held here as any other where it left it (set_claims). Prediction
 * and mechanism, one rule.
 *
 * @param run Run context (must not be NULL)
 * @param ancestor Nearest present ancestor, NUL-terminated (must not be NULL)
 * @param occ What stands there
 * @param st Its lstat
 * @return Error or NULL on success
 */
static error_t open_landing_directory(
    deploy_run_t *run,
    const char *ancestor,
    fs_occupant_t occ,
    const struct stat *st
) {
    if (occ != FS_OCCUPANT_DIRECTORY || !fs_denied(ancestor, W_OK | X_OK)) {
        return NULL;
    }

    const workspace_item_t *item = holdable_directory(run->ws, ancestor, st);
    if (!item) {
        return NULL;  /* not the run's to hold: the write meets the refusal */
    }

    mode_t current = st->st_mode & 0777;
    error_t err = fs_set_dir_mode(item->filesystem_path, deploy_working_mode(current));
    if (err) return err;
    hold_directory(run, item, current);

    return NULL;
}

/* The way and the replace each ask the other: the way to a planned path replaces
 * dotta's node above it first (replace_node), and the replace asks the way of
 * the node's own path, the landing its unlink and its create land through. The
 * pair turns once: no node stands above a node — one above it would have withheld
 * its look (core/workspace.h workspace_displaced_t) — so the way of a node's
 * path replaces nothing. */
static error_t ensure_parents(deploy_run_t *run, const char *path);

/**
 * Replace dotta's node above a planned path, where the run replaces one there
 * and no act has yet
 *
 * The node preflight decided to replace (deploy_preflight_t's replaces) the path
 * lies strictly beneath — one at most, nodes never nesting — unless the run's
 * replaced list holds it already: the first act beneath a node replaces it, and
 * every later one finds a directory in its place. Asked first on every act's
 * way (ensure_parents), after that act's content read (deploy_file), so a run
 * whose acts beneath the node all fail before their way leaves it standing.
 *
 * Three steps, each the mechanism preflight predicted. The node's own way: its
 * parent stands, the node having been looked at in it, and is held open where
 * it refuses the run and the run may hold it — the landing check preflight asked
 * of the node's path (check_landing). The node itself, one unlink, never through
 * it (clear_occupant). And a directory in its place, created as a parent no row
 * claims is (create_ancestor's claimless arm: no row stands at an orphan's path).
 * Listed on the run's replaced once that directory stands, and its record retires
 * with the record of every row beneath it (cmds/apply.c apply_write_record).
 *
 * A replace stopped at any of the three is a place the run created no directory
 * at: noted ("replaced", note_uncreated), the act that met it carrying its cause,
 * every later act beneath it failing unattempted (poisoned_above). An unlink
 * that landed before a refused create leaves the path empty and the node's record
 * kept, which the next load reads absent and reclaims.
 *
 * @param run Run context (must not be NULL)
 * @param path Planned path whose way is made (must not be NULL)
 * @return Error or NULL on success — a way with no node on it included
 */
static error_t replace_node(deploy_run_t *run, const char *path) {
    const workspace_items_t *replaces = &run->verdicts->replaces;
    const workspace_item_t *node = NULL;

    for (size_t i = 0; i < replaces->count && !node; i++) {
        const char *place = replaces->entries[i]->filesystem_path;

        if (path_beneath(path, place, strlen(place))) node = replaces->entries[i];
    }
    if (!node) return NULL;

    /* Replaced already, by an earlier act beneath it */
    for (size_t i = 0; i < run->replaced_count; i++) {
        if (run->replaced[i] == node) return NULL;
    }

    error_t err = ensure_parents(run, node->filesystem_path);
    if (!err) err = clear_occupant(node->filesystem_path, node->occupant);
    if (!err) err = create_ancestor(run, node->filesystem_path);
    if (err) {
        note_uncreated(run, node->filesystem_path, "replaced");
        return err;
    }

    run->replaced = arena_grow(
        run->arena, run->replaced, &run->replaced_capacity, run->replaced_count + 1,
        sizeof(*run->replaced)
    );
    run->replaced[run->replaced_count++] = node;
    return NULL;
}

/**
 * Create the missing parents of a planned path, top-down from its nearest present
 * ancestor — dotta's node on the way replaced first (replace_node), and that
 * ancestor opened for the run when it refuses and the run may hold it.
 *
 * Mutation, not decision. Whether the path can land was preflight's question,
 * and the directory pass has already replaced any planned squatter above it; a
 * non-directory ancestor met here (the world moved since) is a named error rather
 * than a mkdir errno. A dangling symlink is one: mkdir would report EEXIST for
 * a path that leads nowhere.
 *
 * A parent it cannot create, either arm of create_ancestor, is noted
 * (note_uncreated): the act that met the refusal carries its cause, and every
 * later act beneath the parent fails naming it, unattempted (poisoned_above).
 * Its two other refusals meet a place the run was not to create, and note nothing
 * — every act beneath meets them again: an ancestor that is not a directory,
 * and a landing that stands and refuses its open, a world that moved after the
 * landing check asked, since a landing the run may not hold is PERMISSION at
 * preflight (holdable_directory).
 *
 * @param run Run context (must not be NULL)
 * @param path Planned path whose parents must exist (must not be NULL)
 * @return Error or NULL on success
 */
static error_t ensure_parents(deploy_run_t *run, const char *path) {
    /* Dotta's node on the way first: the climb below would meet it — a file as
     * no directory, a link stood through into its target (probe_ancestor) */
    error_t err = replace_node(run, path);
    if (err) return err;

    char *scratch = heap_strdup(path);

    size_t ancestor_slash;
    fs_occupant_t occ;
    bool is_dir;
    struct stat st;
    if (!nearest_ancestor(scratch, &ancestor_slash, &occ, &is_dir, &st)) {
        goto cleanup;                            /* let the write surface the errno */
    }

    size_t len = ancestor_len(ancestor_slash);
    char saved = scratch[len];
    scratch[len] = '\0';                         /* the ancestor, on its own */

    if (!is_dir) {
        err = error_create(
            ERR_FS, "Cannot create parents of '%s': '%s' is not a directory",
            path, scratch
        );
        goto cleanup;
    }
    err = open_landing_directory(run, scratch, occ, &st);
    scratch[len] = saved;
    if (err) goto cleanup;

    /* Every slash past the ancestor ends one missing parent; the final component
     * is the planned path itself. */
    char *tail = scratch + ancestor_slash + 1;
    for (char *slash = strchr(tail, '/'); slash; slash = strchr(slash + 1, '/')) {
        *slash = '\0';
        err = create_ancestor(run, scratch);
        if (err) {
            /* Not created: this act fails with the cause, and every later act
             * beneath the parent fails naming it rather than trying the create
             * again — after ERR_EXISTS too, since what the world created there
             * may be a link, and nothing lands through one */
            note_uncreated(run, scratch, "created");
            goto cleanup;
        }
        *slash = '/';
    }

cleanup:
    free(scratch);
    return err;
}

/**
 * Clear dotta's copies beneath a planned path — the ones its clearance vouched for
 *
 * replace_node's twin beneath the path: the copies preflight's walk vouched for
 * (deploy_preflight_t's clears), found by position — the run's list holds every
 * deployable row's, and only this row's lie beneath its path, no row standing
 * beneath a standing blob — in the order the walk took them, deepest first, so
 * a directory goes once everything in it has. Each one node and never through a
 * link (clear_occupant), on the run's cleared list as it goes, whose records
 * retire (cmds/apply.c apply_write_record). Refused midway, the act carries that
 * removal's cause: each copy before it stays gone and listed, and the rest stand.
 *
 * @param run Run context (must not be NULL)
 * @param path Planned path whose copies go (must not be NULL)
 * @return Error or NULL on success — a path with no copy beneath it included
 */
static error_t clear_copies(deploy_run_t *run, const char *path) {
    const workspace_items_t *clears = &run->verdicts->clears;
    const size_t len = strlen(path);

    for (size_t i = 0; i < clears->count; i++) {
        const workspace_item_t *copy = clears->entries[i];

        if (!path_beneath(copy->filesystem_path, path, len)) continue;

        error_t err = clear_occupant(copy->filesystem_path, copy->occupant);
        if (err) return err;

        run->cleared = arena_grow(
            run->arena, run->cleared, &run->cleared_capacity, run->cleared_count + 1,
            sizeof(*run->cleared)
        );
        run->cleared[run->cleared_count++] = copy;
    }

    return NULL;
}

/**
 * Land an edit and the change Git made beside it, one text in the file's place
 *
 * @param run Run context (must not be NULL)
 * @param v Verdict for the row, its content a merge (must not be NULL; borrowed,
 *          read-only)
 * @param out_stat The length of the row's content, which the file holds beside
 *          the edit (must not be NULL; written on success alone)
 * @return Error or NULL on success; the file stands as it was under an error
 */
static error_t deploy_merge(
    deploy_run_t *run, const deploy_verdict_t *v, state_stat_t *out_stat
) {
    const manifest_row_t *file = v->item->row;

    /* The text, made of the file as it stands now: the write goes over whatever
     * stands there, so a line a hook added since the load is merged with the
     * rest, where the load's own text would drop it unsaid */
    content_merge_t merge;
    error_t err = workspace_merge(run->cache, v->item, v->side, &merge);
    if (err) goto cleanup;

    switch (merge.result) {
        case CMP_MERGE_NONE:
        case CMP_MERGE_CONFLICT:
            /* No text to write: a line added since meets Git's change in a file
             * settled for no side, or the file was left with no lines */
            err = error_create(
                ERR_CONFLICT, "Changed on disk since the preview, where Git changed it too"
            );
            break;

        case CMP_MERGE_OURS:
            /* The file holds every byte of it, as one settled for ours does where
             * Git changed nothing else. No new node for the same bytes, which
             * would leave its other names behind: the claims the landing changes
             * are set on the one that stands */
            err = set_claims(run, v);
            break;

        case CMP_MERGE_THEIRS:
        case CMP_MERGE_BOTH:
            /* The way to it, as any write's (deploy_file) */
            err = ensure_parents(run, file->filesystem_path);
            if (err) goto cleanup;

            /* Then the write, over the regular file just read, so nothing in
             * its way is left to clear. The node is new, and what the landing
             * does not change of its claim is given to it off that read's own
             * look: the mode, so one a hook closed since the load is not opened
             * again, and the pair an edit keeps. A pair the row and disk agree
             * on is the row's all the same, whose group is the creation's where
             * the claim names none: the file's own may be none of the run's to
             * give */
            err = fs_write_file_raw(
                file->filesystem_path, (const unsigned char *) merge.merged.data,
                merge.merged.size,
                v->item->divergence & v->claims & DIVERGENCE_MODE
                    ? file->mode : merge.st.st_mode & 0777,
                v->claims & DIVERGENCE_OWNERSHIP ? v->uid : merge.st.st_uid,
                v->claims & DIVERGENCE_OWNERSHIP ? v->gid : merge.st.st_gid,
                NULL
            );
            break;
    }
    if (!err) *out_stat = state_stat_from_length(merge.theirs.size);

cleanup:
    content_merge_free(&merge);
    return err;
}

/**
 * Deploy a single view row to its filesystem path.
 *
 * Mechanism only: the verdict says what stands at the path, what stands there
 * once this is done and what the landing applies. Where the content stands, its
 * claim alone is set, and where it is an edit's and Git's in one, the act is
 * deploy_merge's. Else the row is written — its content first, then the way to
 * it (the missing parents created, the landing held where it refuses), then its
 * node created whole beside the path, then the directory in its way cleared,
 * the copies its clearance vouched for before it (clear_copies), then the node
 * published over the path (sys/filesystem.h fs_temp_t). Nothing here looks at
 * the disk to decide anything; a path the world has moved under since preflight
 * meets the mechanism's refusal (rename over a directory is EISDIR, rmdir of a
 * directory that filled up is ENOTEMPTY) and the refusal is the row's outcome.
 *
 * A sealed row at a terminal, its key cold, is asked for the key before the way
 * to it is created, so a parent the run then cannot create costs a prompt answered
 * for nothing.
 *
 * The row:
 * - file->type: the entry its content is read as, and the node that lands it —
 *   a link to its target, anything else a file of its bytes
 * - file->encrypted: handled transparently by the content cache
 * - file->blob_oid: the tree entry's, by construction — a blob row never carries
 *   a zero OID
 *
 * @param run Run context (must not be NULL)
 * @param v Verdict for the row (must not be NULL; the row is borrowed from the
 *          workspace's view, read-only for deploy)
 * @param out_stat The stat behind the content this leaves at the path, in the
 *          record's vocabulary (must not be NULL): the load's, where the content
 *          stood, UNSET for an edit; the row's length alone, where the two were
 *          merged; the written descriptor's fstat (state_stat_from_write — taken
 *          before the rename that publishes it, so it describes exactly the bytes
 *          this run wrote); the entry default at a link. UNSET on every error
 *          return
 * @return Error or NULL on success
 */
static error_t deploy_file(
    deploy_run_t *run, const deploy_verdict_t *v, state_stat_t *out_stat
) {
    /* The stat's resting state: UNSET unless an arm below binds one. The symlink
     * arm never does — a link is created by path (symlink(2) opens no descriptor
     * to describe), and readlink is its whole re-verification. */
    *out_stat = STATE_STAT_UNSET;

    const manifest_row_t *file = v->item->row;

    /* What stands there stays: the row's claims alone, on that node. Nothing is
     * read, so no key is asked, and no entry lands, so no way is made to it;
     * the load's stat still stands behind the content, which neither call moves */
    if (v->content == DEPLOY_CONTENT_DISK) {
        error_t err = set_claims(run, v);
        if (!err) *out_stat = v->item->stat;
        return err;
    }
    if (v->content == DEPLOY_CONTENT_MERGE) return deploy_merge(run, v, out_stat);

    /* Its content first, whichever kind it is: a row whose content cannot be
     * read creates nothing on its way and removes nothing in it. Read as the
     * entry the row's type says it is (infra/content.h): a link's bytes are its
     * target, never a seal, and come back the C string symlink(2) is handed,
     * empty or not; a file's are decrypted where sealed */
    const buffer_t *content = NULL;
    error_t err = content_cache_get_from_blob_oid(
        run->cache, &file->blob_oid, gitops_type_filemode(file->type),
        file->storage_path, file->profile, &content
    );
    if (err) return err;

    /* Then the way to it: parents created, the landing held where it refuses */
    err = ensure_parents(run, file->filesystem_path);
    if (err) return err;

    /* Then its node, whole, beside the path, while what stands at the path stands:
     * a write the world refuses — a full disk, a file-size limit, a name the
     * kernel will not take — is refused before anything in its way moves.
     * SECURITY: the ownership the verdict resolved lands as the node is created,
     * and a file's mode with it, through the temporary's descriptor before its
     * first byte, so no moment has the wrong pair — a link, the one node without
     * a descriptor, takes it by lchown on the temporary. */
    fs_temp_t temp = FS_TEMP_INIT;
    struct stat written;
    if (file->type == PATH_TYPE_SYMLINK) {
        err = fs_temp_symlink(&temp, content->data, file->filesystem_path, v->uid, v->gid);
    } else {
        err = fs_temp_file(
            &temp, file->filesystem_path, (const unsigned char *) content->data,
            content->size, file->mode, v->uid, v->gid, &written
        );
    }
    if (err) goto cleanup;

    /* Then what the publish cannot replace, a directory (EISDIR): the one the
     * verdict named, never one found by a fresh look from down here — emptied
     * first of the copies its clearance vouched for (clear_copies), then removed
     * itself. Refused midway, what went before it stays gone and the rest stands,
     * the row fails with that removal's cause, and the write is taken back: no
     * row stands beneath a standing blob, so no later act's way runs through
     * what is left */
    if (v->occupant == FS_OCCUPANT_DIRECTORY) {
        err = clear_copies(run, file->filesystem_path);
        if (!err) err = clear_occupant(file->filesystem_path, v->occupant);
        if (err) goto cleanup;
    }

    /* Then the publish, the one step between a removal and the path standing
     * again: rename(2) replaces a regular file, a link (the link itself, not
     * what it points to — at a link row, no conflict and no --force) or a device
     * in place, and creates the path where nothing stands */
    err = fs_temp_publish(&temp);
    if (err) goto cleanup;

    /* The write's own stat, distilled where the write authority is in scope:
     * authorship, not a read, vouches for the triple, so its own open second
     * needs no smudge (state_stat_from_write). */
    if (file->type != PATH_TYPE_SYMLINK) *out_stat = state_stat_from_write(&written);

cleanup:
    /* However the row ended, no temporary outlives it: one created and not
     * published is taken back */
    fs_temp_deinit(&temp);
    return err;
}

/**
 * Materialize one planned tracked directory to its expected state.
 *
 * Mechanism only, by what the verdict says stands there once this is done
 * (deploy_content_t): a directory that stands is converged in place; any other
 * row lands a new entry — its landing opened, a squatter cleared (one node, the
 * one the verdict named) — and then the create-or-fix, which is idempotent: a
 * planned directory whose reality healed meanwhile is simply confirmed, and one
 * that became a symlink since is refused by O_NOFOLLOW rather than chmod'd through.
 *
 * The directory lands at its working mode and is released to its exact recorded
 * mode by the caller's release (deploy_working_mode, deploy_release), so a recorded
 * mode without owner-write never refuses the tracked children written after it.
 *
 * A new entry that fails leaves no directory of the run's at the path, so the
 * path is noted (note_uncreated) and every act beneath it fails unattempted; a
 * claim that is refused leaves the directory standing, and notes nothing.
 *
 * @param run Run context (must not be NULL)
 * @param v Verdict for the row (must not be NULL; the row is borrowed, read-only)
 * @return Error or NULL on success
 */
static error_t deploy_directory(deploy_run_t *run, const deploy_verdict_t *v) {
    const char *path = v->item->filesystem_path;

    /* The directory stands: its claim alone, through its own descriptor. No new
     * entry lands, so there is no landing to open — and refused, the directory
     * still stands, so the acts beneath it land in it or fail on their own */
    if (v->content == DEPLOY_CONTENT_DISK) {
        error_t err = set_claims(run, v);
        if (!err || error_code(err) != ERR_NOT_FOUND) return err;

        /* Gone since the load, it is created below at its claim, as at a path
         * nothing stood at: left to a file landing beneath it, a private one
         * would come back as a parent no row claims, open to all
         * (create_ancestor) */
    }

    /* A new entry lands through the parent, a squatter's place cleared first,
     * so the landing is opened before either, the one check_landing predicted,
     * as deploy_file opens its own (ensure_parents): the missing parents created,
     * the nearest present one held where it refuses and the run may hold it. A
     * squatter's parent stands, the squatter being in it, and nothing is created
     * — the final component is the path itself. An absent path beneath a
     * non-directory is one preflight blocked when unplanned and the directory
     * pass replaces when planned (prefix order); one still there is ensure_parents'
     * named error. */
    error_t err = ensure_parents(run, path);

    /* A squatter, cleared before the mkdir through the landing just opened —
     * the single node the verdict named. It is never a directory (that is the
     * row's own content standing), and --force was preflight's question. */
    if (!err && v->content == DEPLOY_CONTENT_ROW && v->occupant != FS_OCCUPANT_NONE) {
        err = clear_occupant(path, v->occupant);
    }

    /* Then the directory, at its working mode and held for the release. One the
     * world put there since preflight is converged, a link refused */
    const mode_t mode = v->item->row->mode;
    if (!err) {
        err = fs_create_dir_with_ownership(path, deploy_working_mode(mode), v->uid, v->gid);
    }
    if (!err) hold_directory(run, v->item, mode);

    /* No directory of the run's came to stand — the create never happened, or
     * the squatter survived its replace — so nothing beneath may land through
     * what stands there: every later act beneath the path fails naming it */
    if (err) note_uncreated(run, path, "converged");

    return err;
}

/**
 * The failure a planned path's act meets before it starts, or NULL
 *
 * Deploy's order is parents first and its mechanism creates on the way down, so
 * per-act failure needs the preflight invariant's execution mirror: a place the
 * run needed a directory at and created none (deploy_uncreated_t) — a create
 * that never happened, a squatter that survived its replace, a parent the way
 * could not create; never a fix refused, whose directory stands. An act beneath
 * it would create the place again — a row's as a parent no claim names, a parent's
 * against the same refusal — or land through whatever stands there, the hazard
 * the ancestry rung refuses at preflight met again at execution time. So it is
 * not attempted, and fails with the place's own sentence.
 *
 * The first match is the outermost: an act's way is created from the top down,
 * a place that fails there is noted before the act's own, and no act runs beneath
 * a noted place, so along any one path the outer place is noted first. Only the
 * world, taking a directory away mid-run, can note an outer place after an inner
 * one; the act fails as surely, naming the inner. The list is empty on every
 * healthy run, which is what makes the scan free.
 */
static error_t poisoned_above(const deploy_run_t *run, const char *path) {
    for (size_t i = 0; i < run->uncreated_count; i++) {
        const deploy_uncreated_t *uncreated = &run->uncreated[i];

        if (path_beneath(path, uncreated->filesystem_path, uncreated->len)) {
            return uncreated->error;
        }
    }

    return NULL;
}

/**
 * Carry the verdicts out
 *
 * Every run hands its holds to the receipt, and the caller's release asks each
 * back to its exact mode however the rows fared (deploy_release), so the tree a
 * failure leaves behind is incomplete but never wider than recorded — save a
 * hold the directory refuses, which the receipt names. Row failures land in the
 * receipt (deploy_receipt_t's contract); nothing is returned beside it.
 */
deploy_receipt_t *deploy_execute(
    arena_t *arena,
    const workspace_t *ws,
    const deploy_preflight_t *verdicts,
    content_cache_t *cache
) {
    CHECK_NULL(arena);
    CHECK_NULL(ws);
    CHECK_NULL(verdicts);
    CHECK_NULL(cache);

    /* The receipt is sized to the verdicts up front, in the arena the run is
     * handed — one slot per verdict, filled in verdict order as each act lands,
     * each outcome whole (a member it leaves out is zero, and a zeroed stat IS
     * the UNSET triple), the failed bucket to both kinds together — every promised
     * row could fail. count gates what a consumer reads, so an untaken slot is
     * invisible and the receipt holds exactly what happened. */
    deploy_receipt_t *receipt = arena_calloc(arena, 1, sizeof(*receipt));
    receipt->deployed.entries = arena_calloc(
        arena, verdicts->files.count, sizeof(*receipt->deployed.entries)
    );
    receipt->converged.entries = arena_calloc(
        arena, verdicts->directories.count, sizeof(*receipt->converged.entries)
    );
    receipt->failed.entries = arena_calloc(
        arena, verdicts->directories.count + verdicts->files.count,
        sizeof(*receipt->failed.entries)
    );

    deploy_run_t run = {
        .cache    = cache,
        .ws       = ws,
        .verdicts = verdicts,
        .arena    = arena,
    };

    /* Directories first: parents before the files beneath them, and under --force
     * a squatting symlink is gone before anything is written through it. Verdict
     * order is the plan's prefix order = parents before children, which is also
     * what lets a replace settle everything beneath it: a planned path under a
     * replaced directory carries an absent occupant, and by the time it is reached
     * the replace has made that true. */
    for (size_t i = 0; i < verdicts->directories.count; i++) {
        const deploy_verdict_t *v = &verdicts->directories.entries[i];

        error_t err = poisoned_above(&run, v->item->filesystem_path);
        if (!err) err = deploy_directory(&run, v);
        if (err) {
            /* The row's own outcome; the cause already names its subject */
            receipt->failed.entries[receipt->failed.count++] = (deploy_outcome_t){
                .verdict = v, .error = err,
            };
            continue;
        }

        /* Record success */
        receipt->converged.entries[receipt->converged.count++] = (deploy_outcome_t){
            .verdict = v,
        };
    }

    /* Every verdict is work the plan chose, by construction: the planner routed
     * the row through deploy_needs_work and past every reason to skip it, so
     * this loop applies no filter of its own. Clean in-scope rows with deployed_at
     * == 0 are apply's adoption step, which stamps the path owned without
     * deploy_file. */
    for (size_t i = 0; i < verdicts->files.count; i++) {
        const deploy_verdict_t *v = &verdicts->files.entries[i];
        state_stat_t stat;

        error_t err = poisoned_above(&run, v->item->filesystem_path);
        if (!err) err = deploy_file(&run, v, &stat);
        if (err) {
            /* The row's own outcome, as above */
            receipt->failed.entries[receipt->failed.count++] = (deploy_outcome_t){
                .verdict = v, .error = err,
            };
            continue;
        }

        /* Record success, with the stat behind the content it left */
        receipt->deployed.entries[receipt->deployed.count++] = (deploy_outcome_t){
            .verdict = v, .stat = stat,
        };
    }

    /* The run's own lists, the receipt's to carry: the parents its acts created,
     * the nodes of dotta's they replaced and the copies they cleared, and the
     * holds they took, which the caller lets go once every act beneath them is
     * done, the run's and any it runs next (deploy_release) */
    receipt->ancestors = (deploy_outcomes_t){
        .entries = run.ancestors, .count = run.ancestor_count,
    };
    receipt->replaced = (workspace_items_t){
        .entries = run.replaced, .count = run.replaced_count,
    };
    receipt->cleared = (workspace_items_t){
        .entries = run.cleared, .count = run.cleared_count,
    };
    receipt->taken = (deploy_holds_t){
        .entries = run.holds, .count = run.hold_count,
    };
    return receipt;
}

/* ══════════════════════════════════════════════════════════════════
 * Release
 * ══════════════════════════════════════════════════════════════════ */

/**
 * Let the run's holds go
 *
 * Holds are taken top-down along each path — the directory pass runs in prefix
 * order and ensure_parents creates from the nearest present ancestor downward —
 * so reverse order releases a child before its parent, and a parent released to
 * a mode without owner-search never stands between us and a child still to be
 * released. A landing opened later may stand above a hold taken earlier on another
 * path, and is released first; but the mode it is released to is the one it had,
 * and the run reached beneath it at that mode, so it keeps every search the
 * releases beneath it need. A run that holds root opens no landing at all: root
 * is denied nothing the bits refuse (fs_denied). The caller's acts in between
 * take no hold, and remove no held directory — each is a view row's, never an
 * orphan's — nor anything above one: a directory the active row beneath keeps
 * released, and dotta's node above a row, the landing's, which the way replaced
 * before any hold beneath it was taken; so the order stands across them.
 *
 * However the acts fared, every held directory is asked back to its exact mode,
 * and the next run holds what it needs afresh. Through the directory's own
 * descriptor (fs_set_dir_mode), never a chmod(2) on a path that may have become
 * a symlink meanwhile, and never a directory created anew: one the world took
 * away has nothing left to release. Every hold is attempted; one the directory
 * refuses stays held and is the receipt's, each in the order released, with its
 * cause (deploy_receipt_t's held).
 */
void deploy_release(arena_t *arena, deploy_receipt_t *receipt) {
    CHECK_NULL(arena);
    CHECK_NULL(receipt);

    /* Sized to the holds: every one could be refused */
    deploy_holds_t held = {
        .entries = arena_calloc(arena, receipt->taken.count, sizeof(*held.entries)),
    };

    for (size_t i = receipt->taken.count; i-- > 0;) {
        const deploy_hold_t *hold = &receipt->taken.entries[i];
        error_t err = fs_set_dir_mode(hold->item->filesystem_path, hold->mode);
        if (!err) continue;

        /* Left wide, or out of reach: the hold, with the refusal in the primitive's
         * own words — the receipt carries the path and both modes beside it */
        held.entries[held.count++] = (deploy_hold_t){
            .item = hold->item, .mode = hold->mode, .error = err,
        };
    }

    receipt->held = held;
}
