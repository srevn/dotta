/**
 * deploy.h - File and directory deployment engine
 *
 * Plan / preflight / execute, in that order, and the release:
 *
 *   deploy_plan_build   — decide *what* from (workspace, scope), once
 *   deploy_preflight    — decide the fate of every planned row, from the
 *                         workspace's look and the row: a verdict (how it is
 *                         materialized) or a skip (why it is not)
 *   deploy_execute      — carry the verdicts out; decides nothing
 *   deploy_release      — let the holds go, once the caller's other acts are
 *                         done
 *
 * Preview, prompt, reporting and apply's record phase all read the one plan and
 * the one set of verdicts; execution applies no filter and takes no decision of
 * its own. Same shape as core/cleanup, save the release, which the caller times.
 *
 * Design principles:
 * - Every decision is taken at preflight, before anything changes, from the
 *   occupant the workspace's look found (workspace_item_t.occupant) and the row
 *   — and, for a directory in a blob row's way, the entries a readdir finds beneath
 *   it (the clearance), and for a conflict settled for theirs, the text that
 *   side leaves (core/deploy.c check_edit) — one fate per planned row, a verdict
 *   or an explicit skip, and one per node of the plan, replaced or kept. A
 *   confirmation prompt may sit between preflight and execute; nothing looks
 *   again across it, and nothing pretends to: the mechanisms refuse what a verdict
 *   no longer describes (O_NOFOLLOW, EISDIR, EEXIST, ENOTEMPTY) and the refusal
 *   is that row's outcome, not the run's end. A merge reads the file it writes
 *   over, as it stands by then, and compares it with nothing the load saw
 *   (core/deploy.c deploy_merge). The one unlink of dotta's node is the mechanism
 *   that cannot tell: whatever non-directory the world put in the node's place
 *   by then — across the prompt, a hook — goes as the node did, one node all
 *   the same, and a directory there refuses it. The same stance as core/cleanup
 * - One element type per phase: the plan buckets borrowed items and authors
 *   nothing; preflight authors the fates — a verdict or a skip, carrying everything
 *   decided about the row; execute authors the outcomes — one per verdict, landed
 *   or failed, the one split execute itself takes. A verb inside a landed bucket
 *   is derived from the fate, never stored twice
 * - A dry run is the preview: the caller reads the verdicts and calls no executor,
 *   so there is no dry-run flag beneath the plan
 * - Removals are single-node, each one node and never a tree, and only to land
 *   a row: what stands at a planned path, the row's own node landing there; a
 *   copy of dotta's beneath a blob row's path, which the row's landing removes
 *   with what stands at its path or not at all — every entry beneath judged first
 *   (deploy_clearance), and each copy removed deepest first, before the directory
 *   it stood in (deploy_preflight_t's clears); or dotta's own node above a planned
 *   path, a file or a link where the rows beneath need a directory, replaced by
 *   one as part of the first act beneath it (deploy_preflight_t's replaces). A
 *   file or link row's node is created whole beside its path before anything in
 *   its way is removed (sys/filesystem.h fs_temp_t), so a write the world refuses
 *   — a full disk, a file-size limit, a name the kernel will not take — removes
 *   nothing; a directory row's squatter goes first, rename(2) putting no directory
 *   over a non-directory. Either arm's window is the one step after its removal,
 *   the rename or the mkdir: refused there, or killed, the run leaves the path
 *   empty over the record that stood, which reads [deleted] wherever a claim of
 *   that record's profile asserts the path with the content the record confirmed
 *   — at once where it is the row's own — and [undeployed] under any other, [stale]
 *   beside it where the claim moved past what the record confirmed, until a plain
 *   apply creates it (core/workspace.c classify_absent). A copy whose removal
 *   is refused fails its row with that removal's cause, every removal before it
 *   standing and its record retired (cmds/apply.c apply_write_record): no row
 *   stands beneath a standing blob, so no later act's way runs through what is
 *   left. The clearance is preflight's look, and the removals meet what the
 *   prompt's window left: a directory copy a link replaced in that window turns
 *   the removals beneath it into removals inside the link's target, as cleanup's
 *   prune does (stated); and, unlike git, the clearance does not refuse the
 *   process's working directory (stated). Dotta's node goes on the way to the
 *   first act beneath it, after that act's content read and before its node is
 *   created, since the temporary is created in the directory that takes the node's
 *   place or beneath it: a write refused there leaves that directory standing
 *   empty and the node gone, its bytes Git's where dotta confirmed them, and a
 *   create refused after its unlink leaves the path empty with the node's record
 *   kept, which the next load reads absent and reclaims. The node goes alone,
 *   never through it, so a link's target keeps whatever was written through it
 *   — an edit of a row beneath included, which no screen names, nothing beneath
 *   the node being looked at (core/workspace.h workspace_displaced_t) — and the
 *   row lands Git's bytes (stated)
 * - Directories are materialized in two phases: held at a working mode (the mode
 *   owed, owner rwx on: deploy_working_mode) while the run writes beneath them,
 *   then released to the exact mode owed, deepest first, by the caller once every
 *   act beneath them is done — the run's, and whatever the caller runs next
 *   (deploy_release) — the way cmd_export materializes a profile in its own two
 *   phases. A directory the view claims therefore never refuses a path beneath
 *   it where the run may hold it — its owner's or root's to change, and its read
 *   granted, since a hold reaches the directory through a descriptor opened for
 *   reading — and preflight predicts no modes
 * - Metadata is reproduced, not negotiated: every landing applies the row's mode
 *   and resolved ownership, but what stays with an edit (deploy_verdict_t's
 *   claims), through the node's own descriptor, a write's before its first byte,
 *   so no byte ever stands with the wrong owner. A claim that differs alone, or
 *   that alone is Git's to bring beside an edit, is set on the node that stands,
 *   what agreed left as it is by then, and nothing is written for it
 *   (deploy_content_t). On a mount that keeps no owner or mode of its own the
 *   kernel answers success and changes nothing, so the difference reads again
 *   at every load (stated)
 * - Silent: outcomes travel in the receipt — a row's failure among them, its
 *   cause on the outcome; the nodes and copies the run removed; the holds the
 *   run took, and each the release could not let go — verdicts and skips in the
 *   preflight, with the anomalies met while deciding (an identity that could
 *   not be resolved), which are the caller's to print; the one error this module
 *   returns is preflight's strict_ownership refusal, met before anything changes.
 *   This module emits no prose of its own; verbosity and tense are the caller's,
 *   the same convention as every other core module
 */

#ifndef DOTTA_DEPLOY_H
#define DOTTA_DEPLOY_H

#include <types.h>

#include "base/error.h"
#include "core/scope.h"
#include "core/state.h"
#include "core/workspace.h"
#include "infra/content.h"

/**
 * Deployment options — read by deploy_preflight alone, as cleanup's are
 */
typedef struct {
    bool force;               /* Overwrite modified files; replace a type conflict */
    merge_side_t side;        /* Whose version stands where both sides changed; NONE: such a row is skipped */
    bool strict_ownership;    /* Fail if ownership cannot be resolved */
} deploy_options_t;

/**
 * What stands at the path once the row has landed — decided once, at preflight
 *
 * The content, and never the claim: the row's, written whole through the parent;
 * what stands there already, on the node that stays; or the two in one text,
 * written as the row's is. An edit the landing keeps (core/deploy.c check_edit)
 * is one of the last two: DISK where a claim alone is Git's to bring, MERGE where
 * a change of the text is. A directory's whole content is its kind, so one standing
 * at its row is DISK and anything else there ROW.
 *
 * A node holds one claim under however many names a hard link gives it. Two rows
 * on one node whose claims differ are therefore set by turns, each run undoing
 * the last, until the claims agree or the link is broken; beside an edit the
 * last one set stands, and the other row reads it as part of the edit, which an
 * update commits under both (stated).
 */
typedef enum {
    DEPLOY_CONTENT_ROW,   /* The row's, written whole: a new entry lands */
    DEPLOY_CONTENT_DISK,  /* What stands there: its claim alone is set, in place */
    DEPLOY_CONTENT_MERGE  /* An edit and the row's change in one text, a file's alone: a new entry, unless the file holds it all */
} deploy_content_t;

/**
 * How one planned row is materialized — decided once, at preflight
 *
 * Everything a consumer needs of the row's own path and nothing it has to go
 * and get: the row's item — the row, with its analysis — what stands at its path,
 * what stands there once it has landed, and the ownership the landing applies.
 * The occupant is the workspace's lstat, never a fresh one — or FS_OCCUPANT_NONE
 * for a row preflight planned absent beneath a squatter this run replaces first
 * (check_ancestry), whose own path the workspace never looked at and which the
 * run empties before anything lands there.
 *
 * The item is the one the fate is taken for, filled verbatim on every arm — the
 * planned-absent arms and the skip's included (deploy_skip_t). Its row is the
 * fate's: the view holds one row per path, and an active path's item is that
 * row's own, so the row is read off the item (item->row) and never carried beside
 * it. An item's join facts (row, record, profile) are sound on every fate; a
 * row beneath a squatter carries no look at all (core/workspace.h
 * workspace_displaced_t), which is why the fate's own occupant says what the
 * run will find. What a fate declines to consult it declines at the reader, never
 * by blanking the pointer.
 *
 * Never NULL, so a reader dereferences it without a test. A fate is taken for a
 * pending row, a verdict or a skip, or for an ancestor, a verdict alone, and
 * each holds an item by construction, since every active path has one
 * (core/workspace.h workspace_active): a pending row's is the item its bucket
 * holds, an ancestor's the directory item the pass walks (workspace_directories).
 *
 * The decided facts are exactly the ones not on the row: the occupant, the content,
 * the side, the claims and the ownership. The side is the one a conflict was
 * settled for, the verdict's and never the run's: a merge reads the file again
 * when it lands (core/deploy.c deploy_merge), and under the run's a line a hook
 * added since that meets Git's change would be settled unsaid, in a file the
 * preview settled nothing in. An axis of the claims stands as the row's once it
 * has landed, set by the landing or found so: beside the item's divergence they
 * say what the landing changes. An axis left out is an owner this host cannot
 * resolve, Git's to bring still, which the record takes no word of
 * (core/workspace.h workspace_anchor, workspace_learn), or a claim that stays
 * with the edit, one the user alone moved or one both did where ours is the side,
 * the record's word of it the row's all the same. The ownership is the claim's
 * pair as this host's ids (resolve_deployment_ownership), where the landing sets
 * one; -1 leaves the half that stands and never says why — the claim names no
 * group, the pair stands already, it is left out — so what stands is asked of
 * the claims alone. The mode the landing applies is the row's, read there — total
 * for every kind that carries one (check_ownership carries the rationale) — on
 * a node that stays, only where it changes it (core/deploy.c set_claims). A merge
 * lands a new node, where nothing stands to be left, so its act gives it what
 * the claims leave with the edit, off the file it reads (core/deploy.c
 * deploy_merge). What the row's way needs beyond its path is the run's, never a
 * verdict's (deploy_preflight_t): the ancestors it may create, dotta's node above
 * it, the copies beneath it — each found again by the act whose way meets it.
 */
typedef struct {
    const workspace_item_t *item;    /* Borrowed (workspace lifetime), never NULL; the row is item->row */
    fs_occupant_t occupant;          /* What the run will find at the path */
    deploy_content_t content;        /* What stands there once the row has landed */
    merge_side_t side;               /* Whose version stands where both sides changed; NONE: nothing was settled */
    divergence_type_t claims;        /* The claim axes that stand as the row's once it has */
    uid_t uid;                       /* Ownership the landing sets; -1 leaves what stands */
    gid_t gid;
} deploy_verdict_t;

/**
 * A verdict array with its count — the shape manifest_rows_t gives rows
 */
typedef struct {
    deploy_verdict_t *entries;
    size_t count;
} deploy_verdicts_t;

/**
 * Is something known to be standing at the path?
 *
 * FS_OCCUPANT_UNKNOWN deliberately answers no. Deploy judges nothing it could
 * not see: an occupant it failed to stat conflicts with nothing, and the row is
 * skipped as unreadable rather than judged on a guess (the ladder's leftover
 * rung). The workspace's own presence rule (occupant != FS_OCCUPANT_NONE,
 * workspace.h) assumes an unstattable path present; this is deploy's stricter
 * reading, for judgments — one producer, read by occupant_conflicts (the ladder's
 * type rung) in deploy.c, and by cmds/apply.c apply_print_deploy_preview (the
 * overwrite count).
 */
static inline bool deploy_occupant_present(fs_occupant_t occ) {
    return occ != FS_OCCUPANT_NONE && occ != FS_OCCUPANT_UNKNOWN;
}

/**
 * How a verdict converges its row — the word a screen says of it, and no more:
 * whether a new entry lands, and so whose creation a directory is, is the content's
 * to say (deploy_content_t)
 *
 * NONE is a row whose one difference is an owner this host cannot resolve: the
 * landing sets nothing, at every run, and preflight's warning is the whole account
 * of it. A verdict all the same, since what stands there is still the record's
 * to take (cmds/apply.c apply_write_record).
 *
 * And MERGE is every conflict a side settled where the edit stays, one of a claim
 * alone among them: for ours it may change nothing on disk, and is settled all
 * the same.
 */
typedef enum {
    DEPLOY_CONVERGE_NONE,     /* What stood there stays, and nothing of it is set */
    DEPLOY_CONVERGE_CREATE,   /* Nothing stood at the path */
    DEPLOY_CONVERGE_FIX,      /* What stood there stays, its claim set in place */
    DEPLOY_CONVERGE_MERGE,    /* What stood there stays, merged with the row's change: a file's alone */
    DEPLOY_CONVERGE_REPLACE   /* What stood there gave way to the row's own node */
} deploy_convergence_t;

static inline deploy_convergence_t deploy_convergence(const deploy_verdict_t *v) {
    if (v->occupant == FS_OCCUPANT_NONE) return DEPLOY_CONVERGE_CREATE;

    switch (v->content) {
        case DEPLOY_CONTENT_ROW:
            return DEPLOY_CONVERGE_REPLACE;
        case DEPLOY_CONTENT_DISK:
            if (v->side != MERGE_SIDE_NONE) return DEPLOY_CONVERGE_MERGE;
            return v->item->divergence & v->claims ? DEPLOY_CONVERGE_FIX : DEPLOY_CONVERGE_NONE;
        case DEPLOY_CONTENT_MERGE:
            return DEPLOY_CONVERGE_MERGE;
    }

    CHECK_ARG(false, "a content no enumerator names");
}

/**
 * Is this row's content not dotta's to overwrite unasked?
 *
 * The counterpart of occupant_conflicts (deploy.c), answered from the workspace's
 * divergence verdict: content is compared against a blob that is not on disk,
 * so the load-time verdict is the only authority there is — no lstat can improve
 * on it.
 *
 * A TYPE verdict counts: another kind than the row's stands, and it is not the
 * node dotta last saw there — disk left that node on the kind, the content's
 * axis across kinds (core/workspace.h divergence_type_t) — so whatever stands
 * there is the user's, never measured against the row. A Git move without an
 * edit — STALE, the bytes or the kind, or CLAIM_MOVED, a claim — never conflicts:
 * what stands on disk is what dotta last saw there — its confirmed copy, a blob
 * the row's own branch held at its name among them, recorded by the flush before
 * apply plans (cmds/apply.c cmd_apply), or its own directory — or an edit whose
 * every change the row holds too (core/workspace.c workspace_analyze_content),
 * so the overwrite loses nothing. Mode, ownership and encryption divergence never
 * conflict, whoever moved them: a claim is never an edit (core/workspace.h
 * workspace_item_route, whose STALE arm rests on this).
 *
 * @param item The row's workspace verdict (must not be NULL)
 */
static inline bool deploy_content_conflicts(const workspace_item_t *item) {
    return item->divergence & (DIVERGENCE_CONTENT | DIVERGENCE_TYPE);
}

/**
 * May a landing remove this node, and on whose word? — the landing's consent
 *
 * The one table for every node of dotta's a landing removes beside its row's
 * own occupant: its node above a row, which the first act beneath it replaces,
 * and a copy beneath a blob row, which that row's landing clears (core/workspace.h
 * workspace_state_t: OBSTRUCTING, OVERRIDDEN). Pure in the item the load made,
 * so --force is each reader's to apply. Its rule is two facts about every path:
 * a landing removes a node dotta keeps any record of, and bytes Git may lack
 * only under --force.
 *
 *   no item — a stranger's — or one no landing   REFUSED      no flag lifts it
 *   removes: a scope exit's orphan, another node where dotta's stood, a stale
 *   key, a row
 *   a landing's, its look failed                 UNREADABLE   no flag lifts it:
 *                                                             nothing says what
 *                                                             an unlink would meet
 *   a landing's directory                        OK           it holds no bytes;
 *                                                             what it holds is
 *                                                             judged entry by entry
 *   a landing's file or link as dotta            OK           its bytes are Git's
 *   confirmed it (core/workspace.h workspace_untouched)
 *   a landing's file or link otherwise           NEEDS_FORCE  edited, never
 *                                                             confirmed, or a
 *                                                             read that failed:
 *                                                             bytes Git may lack
 *
 * A node meets the last two cells alone — it stands as its record's kind, a file
 * or a link (core/workspace.c workspace_obstructs) — a copy any of the last four,
 * and an entry a clearance's walk meets any of the five. A scope exit's orphan
 * is read by another table, cleanup's (core/cleanup.h cleanup_skip_reason), whose
 * reasons are the copy's where these are the user's order to land: the two stay
 * two, and the state says which reads an orphan.
 *
 * Readers: core/deploy.c vouch_clearance (each entry a clearance's walk meets)
 * and deploy_preflight (dotta's node above a row, its consent), cmds/apply.c
 * apply_print_deploy_preview (the nodes' and the copies' discards). A reader
 * not on this list is a bug.
 */
typedef enum {
    DEPLOY_CLEARANCE_OK,            /* Unasked: dotta's copy as it confirmed it, or a directory */
    DEPLOY_CLEARANCE_NEEDS_FORCE,   /* --force's: dotta's file or link, edited, never confirmed, or unread */
    DEPLOY_CLEARANCE_UNREADABLE,    /* No flag's: dotta's, but its look failed */
    DEPLOY_CLEARANCE_REFUSED        /* No flag's: nothing of dotta's a landing removes */
} deploy_clearance_t;

static inline deploy_clearance_t deploy_clearance(const workspace_item_t *item) {
    if (!item) return DEPLOY_CLEARANCE_REFUSED;

    switch (item->state) {
        case WORKSPACE_STATE_OBSTRUCTING:
        case WORKSPACE_STATE_OVERRIDDEN:
            /* A landing's: by its look, then its kind, then its bytes */
            if (item->occupant == FS_OCCUPANT_UNKNOWN) return DEPLOY_CLEARANCE_UNREADABLE;
            if (item->occupant == FS_OCCUPANT_DIRECTORY) return DEPLOY_CLEARANCE_OK;
            return workspace_untouched(item) ? DEPLOY_CLEARANCE_OK : DEPLOY_CLEARANCE_NEEDS_FORCE;

        case WORKSPACE_STATE_DEPLOYED:
        case WORKSPACE_STATE_UNDEPLOYED:
        case WORKSPACE_STATE_DELETED:
        case WORKSPACE_STATE_ORPHANED:
        case WORKSPACE_STATE_UNTRACKED:
        case WORKSPACE_STATE_UNSCANNED:
        case WORKSPACE_STATE_RELEASED:
            /* An active row, a scan's item, a scope exit's orphan — another node
             * where dotta's stood, a stale key among them: no landing's */
            return DEPLOY_CLEARANCE_REFUSED;
    }

    CHECK_ARG(false, "a state no enumerator names");
}

/**
 * Why a planned row is not deployed this run
 *
 * The counterpart of cleanup_skip_reason_t, and the same contract: values are
 * listed in precedence order, and the reason is the first that applies, so a
 * row several reasons claim is reported under the one that outranks the rest.
 *
 * Two classes, and the class is the whole of what a consumer needs beyond the
 * label (deploy_skip_needs_force):
 *
 *   consent      dotta could act and did not, because nothing said to —
 *                TYPE, CONTENT. --force lifts them, and a side a CONTENT it settles
 *                (core/workspace.h workspace_item_t's merge); the run kept its
 *                promise, so they do not reach the exit code.
 *   incapacity   dotta could not act — PERMISSION, FOREIGN, ANCESTOR,
 *                OCCUPIED, UNREADABLE, OWNERSHIP. No flag lifts them (the posture
 *                cleanup takes towards a released file and a directory a look
 *                failed at); the run planned the row and did not deliver it, so
 *                the exit code says so. At an edit that stays, --force gives
 *                the edit up in place of lifting FOREIGN, so the remedy named
 *                is the run that keeps it. Three of them are the invoker's refusals
 *                and root's to lift — PERMISSION, FOREIGN, OWNERSHIP — and a
 *                run that holds none closes its skips by naming it (apply's sudo
 *                line); one that holds root meets none of them, save a PERMISSION
 *                where the bits deny root as well (a MAC policy, an NFS export
 *                that squashes root). What refuses every identity — a read-only
 *                filesystem, an immutable flag — is no skip: the write meets it.
 *
 * The split is deploy's exit contract, and workspace_item_route's UNVERIFIABLE
 * arm (workspace.h) restates its incapacity half from the route side — a change
 * here keeps that description true. cleanup_receipt_t draws the same table from
 * its side, with a third column between these two — attempted, and the world
 * moved — where the engines part: deploy's execute-time refusal (EEXIST, EISDIR,
 * ENOTEMPTY) is a failed row, cleanup's a skipped directory, and both headers
 * say why.
 *
 * Precedence. ANCESTOR ranks first: a look taken through a squatted claimed
 * ancestor is void, so no judgment made through it can outrank the fact — the
 * ancestry rung (check_ancestry) asks it before any probe of the row's own, the
 * landing check included, whose access(2) resolves through a squatting symlink
 * and answers for the target's tree. The reason spans both producers: a squatter
 * at a path no row claims is the landing check's find, one at a directory row's
 * is the rung's — and, since the rung's reach is the view's directory rows rather
 * than the walk's, whether it is the rung that answers no longer depends on how
 * the user spelled the add. The two producers stay one reason and one exit
 * contribution; what a consumer may tell apart is the squatter's class, which
 * the skip carries (deploy_skip_t) — the remedy differs by whose node stands
 * there where the refusal does not. And why UNREADABLE ranks after every path
 * rung where its siblings (cleanup_skip_reason, workspace_item_route) rank the
 * same fact first: the landing check, when it has something to say, names the
 * ancestry that refused the look — the actionable half of the very same fact.
 * UNREADABLE is what is left when the landing had nothing to say. FOREIGN is
 * the landing's twin where nothing but the node that stands will do, a directory
 * or an edit that stays: a write lands a new entry through its parent, which
 * PERMISSION asks, where a claim is set in place through a descriptor opened
 * for reading, which only a run that may hold the node can do — its owner, or
 * root, its read granted (core/deploy.c holdable). A file that holds the row's
 * content already is written whole where the run may not hold it, a rename needing
 * nothing of the node it replaces. Only an edit merged with Git's change is asked
 * both, a write that keeps the owner it finds, and the node first: whose the
 * edit is outranks where it would land. OWNERSHIP ranks last of all, an incapacity
 * behind the consent reasons, because it is the row's rung and not the path's:
 * the ownership is resolved for a row every other rung passed (a skipped row
 * can neither warn nor fail strict_ownership — deploy_preflight's invariant),
 * so the question is never asked of a row another reason already holds, and its
 * place in the order is the place the decision takes. Save where it names an
 * ancestor: a pending directory row on the way that this run skipped for its
 * pair, nothing standing there as the run will find it, is the ancestry rung's
 * to answer, before any probe of the row's own (check_ancestry) — no directory
 * will stand there, so no rung beneath it can say more, and the remedy is that
 * pair's.
 *
 * The clearance answers at the type rung, for a blob row whose occupant is a
 * directory (core/deploy.c check_clearance), and three reasons are its stops:
 * OCCUPIED where an entry is no landing's to remove, UNREADABLE where an entry
 * could not be looked at or a directory it walks could not be read, PERMISSION
 * where a directory it would empty denies the run the removals in it. And TYPE
 * is its edit, a copy only --force removes. The walk goes on past an edit and
 * ends at a stop, so a stop outranks every edit wherever readdir met each, whatever
 * their order here — one cause a skip, and the next run names the next
 * (deploy_blocker_t).
 *
 * Each reason is a sentence about the row that carries it, read off that skip's
 * own fields (cmds/apply.c apply_print_deploy_skips): the ancestor it names
 * (PERMISSION, ANCESTOR, a TYPE or an OWNERSHIP that names one), the path a
 * clearance names at the row's path or beneath it (OCCUPIED, a clearance's
 * PERMISSION and UNREADABLE, and a TYPE its edit holds back), its own item (a
 * TYPE and a CONTENT at the row's own path, by the row's route, as one —
 * cmds/apply.c apply_route_label; UNREADABLE; and FOREIGN, the owner its look
 * found — another, or the run itself, its read refused — and a PERMISSION that
 * names its landing, the bit that refused: the search where the row's own look
 * was refused beneath it, else the write), its own claim (an OWNERSHIP that names
 * none). So a row beneath a skipped squatter takes the squatter's class and never
 * its reason (check_ancestry): the squatter's sentence is about the squatter,
 * whatever reason a later rung adds, and a TYPE one's is the displaced class's
 * (core/workspace.h workspace_displaced_t). A row beneath an absent directory
 * skipped for its pair takes OWNERSHIP all the same, read as a sentence about
 * its own way — that directory named, which needs root to create — and never
 * about the directory's claim, which the directory's own line says.
 *
 * Dotta's node above rows of the run takes a skip of its own where the run keeps
 * it, with no row: two of the reasons, in their order — PERMISSION where its
 * parent denies the run the unlink and the create in its place (the landing check,
 * asked of the node's own path), TYPE where nothing but --force consents to
 * replacing it (deploy_clearance) — each a sentence about the node, its own item
 * read for the second. A row beneath it takes its class, as beneath any skipped
 * squatter.
 *
 * Symlink rows need no arm of their own: a foreign kind at a link row's path is
 * TYPE (deploy.c occupant_conflicts), a retargeted link is CONTENT (the target
 * compare), and the undecryptable arm of UNREADABLE cannot fire for one (a link's
 * bytes are its target, never a seal: infra/content.h).
 */
typedef enum {
    DEPLOY_SKIP_NONE = 0,     /* Not skipped — the row has a verdict */
    DEPLOY_SKIP_ANCESTOR,     /* A non-directory squats an ancestor this run does not converge */
    DEPLOY_SKIP_FOREIGN,      /* The directory or the edit that must stay is another's, or denies the run the read */
    DEPLOY_SKIP_PERMISSION,   /* The landing's bits deny the run: an ancestor not ours, or none reachable */
    DEPLOY_SKIP_OCCUPIED,     /* A directory holding what no landing may remove stands at the path */
    DEPLOY_SKIP_TYPE,         /* A different kind of path stands where the row lands (--force) */
    DEPLOY_SKIP_CONTENT,      /* Disk holds content dotta did not put there (--force) */
    DEPLOY_SKIP_UNREADABLE,   /* The path could not be read: no verdict, no guess */
    DEPLOY_SKIP_OWNERSHIP     /* A pair this run cannot set, the row's or its way's (no root held) */
} deploy_skip_reason_t;

/**
 * Is --force the remedy for this skip?
 *
 * The consent/incapacity split, as a value. "Needs force" is the module's own
 * word (DEPLOY_CLEARANCE_NEEDS_FORCE). Total over the reasons, so a new one is
 * classed here or the build fails.
 *
 * Readers: cmds/apply.c apply_print_deploy_skips (the block's level and each
 * row's, and the --force line) and cmd_apply (the exit, which counts the
 * incapacities), and core/deploy.c check_ancestry (the class a row beneath a
 * skipped squatter takes). A reader not on this list is a bug.
 */
static inline bool deploy_skip_needs_force(deploy_skip_reason_t reason) {
    switch (reason) {
        case DEPLOY_SKIP_TYPE:
        case DEPLOY_SKIP_CONTENT:    return true;
        case DEPLOY_SKIP_ANCESTOR:
        case DEPLOY_SKIP_PERMISSION:
        case DEPLOY_SKIP_FOREIGN:
        case DEPLOY_SKIP_OCCUPIED:
        case DEPLOY_SKIP_UNREADABLE:
        case DEPLOY_SKIP_OWNERSHIP:  return false;
        case DEPLOY_SKIP_NONE:       break;
    }

    CHECK_ARG(false, "a skip is classed by its reason");
}

/**
 * Where a clearance stopped, or its first edit — the path a skip names at its
 * row's path or beneath it
 *
 * A blob row's clearance walks everything beneath its path (core/deploy.c
 * check_clearance) and stops at what its landing may not remove, --force included:
 * an entry no landing's (OCCUPIED), one it could not look at or a directory it
 * could not read (UNREADABLE), a directory whose bits deny the run the removals
 * in it (PERMISSION) — the occupant at the row's own path among them. Or it goes
 * on past a copy only --force removes, the first of which is its edit (TYPE).
 * The path is a stop's, the walk's copy of it, or the edit's own; the item the
 * edit's alone, whose bits say why only --force removes it; the fault an UNREADABLE
 * stop's, classed off the bits at the path when the walk stopped (sys/filesystem.h
 * fs_denied: UNREADABLE where they refused this identity, UNVERIFIED for any
 * other failure), so no engine reads a load's fault. A stop outranks every edit
 * (deploy_skip_reason_t), and one cause rides a skip: the first stop in readdir's
 * order, else the first edit — the next run names the next (stated).
 *
 * Read by cmds/apply.c apply_print_deploy_skips: the path on the row's line,
 * the item for the edit's word and the closer its failed read takes, the fault
 * for the sudo closer. A reader not on this list is a bug.
 */
typedef struct {
    const char *path;                /* A stop's (the walk's copy) or the edit's; NULL: none */
    const workspace_item_t *item;    /* The edit's (TYPE); NULL on a stop */
    workspace_fault_t fault;         /* An UNREADABLE stop's, off the bits at the path; NONE elsewhere */
} deploy_blocker_t;

/**
 * One planned row the run does not deploy — or dotta's node above rows of the
 * run that the run keeps
 *
 * The shape deploy_verdict_t gives a row the run does deploy: the row's item,
 * and the facts decided about it — a node's item, an orphan's, carrying no row
 * (deploy_skip_reason_t: its two reasons). `ancestor` is the path the reason
 * names — the ancestor that refused, the non-directory in the way, the squatted
 * directory above the row, the absent directory on its way only root can create
 * as claimed. Every such path is an ancestor of the row's own, and so a prefix
 * of the item's filesystem_path by construction (check_landing truncates the
 * planned path; a squatted directory stands strictly above every row that names
 * it, and the note the row's item keeps holds its length — core/workspace.h
 * workspace_squatted_t; an absent directory is a row the walk decided above the
 * path) — carried as the byte length of that prefix, not a copy. 0 where the
 * reason has no ancestor to name: it is about the planned path itself (OWNERSHIP
 * is, save beneath an absent directory skipped for its pair), or (PERMISSION
 * alone) the ancestry could not even be reached to name its refusing node.
 * `ancestry` is the named squatter's class where the skip is the squatter's only
 * report — ANCESTOR's alone, where the run gives the squatter no fate, written
 * where that reason is decided (core/deploy.c check_ancestry): the class the
 * load noted beside the squatter, which every path beneath it reads through the
 * squatter its item keeps (core/workspace.h workspace_squatted_t), so apply's
 * remedy, which parts on it (cmds/apply.c apply_print_deploy_skips), and status's
 * Displaced paths section read one class. A view row's squatter, TRACKED to
 * CONFLICT: a record's memory is no claim on a planned row (the reach rule,
 * core/workspace.h workspace_displaced_t), and dotta's node above a row is the
 * landing's, held wherever a row of the run lies beneath it (deploy_plan_t's
 * nodes). NONE on every other skip: on a row beneath a squatter the run planned
 * and skipped, whose remedy is that squatter's own skip, listed above it, and
 * on a squatter nothing claims, the landing check's find, which no class names.
 * `blocker` is the path a clearance names at the row's path or beneath it — where
 * its walk stopped, or the first copy only --force removes (deploy_blocker_t) —
 * and none on every skip the walk did not write.
 *
 * The item is the verdict's: the one the row's bucket holds, or the node the
 * plan holds, and never NULL (deploy_verdict_t). Whether it holds a look is the
 * row's ancestry's to say — a node's is always its own — and the item says so
 * itself: a row its ancestry answered for — beneath a squatter that stays, or
 * planned absent and then refused by the row's rung — carries an item nothing
 * looked at, occupant UNKNOWN and no path bit (the squatter above it kept instead,
 * core/workspace.h workspace_displaced_t), never a blanked pointer. So a reader
 * consults the look only where the reason is a sentence about it — a CONTENT
 * skip's route, an UNREADABLE skip's fault, a FOREIGN skip's owner, the bit a
 * landing's PERMISSION names: path rungs, asked only where the ancestry did not
 * answer. OWNERSHIP reads its claim off the row and never the item's look, which
 * a row planned absent does not have — or, where it names an ancestor, the ancestry
 * rung's answer, nothing of the row but its path.
 *
 * Nothing here is owned: the item is borrowed (workspace lifetime), as every
 * item and row in this module is.
 */
typedef struct {
    const workspace_item_t *item;    /* Borrowed (workspace lifetime), as the verdict's — never NULL */
    deploy_skip_reason_t reason;
    size_t ancestor;                 /* Prefix length of the named ancestor; 0 = none */
    workspace_displaced_t ancestry;  /* ANCESTOR only: the class of a squatter the run gives no fate */
    deploy_blocker_t blocker;        /* A clearance's stop or first edit, at or beneath the path; none elsewhere */
} deploy_skip_t;

/**
 * A skip array with its count — the shape deploy_verdicts_t gives verdicts
 */
typedef struct {
    deploy_skip_t *entries;
    size_t count;
} deploy_skips_t;

/**
 * Preflight: the skips, the anomalies, and the verdicts
 *
 * The verdicts are the *how*, one per row the run WILL deploy, each kind in path
 * order — the order deploy_execute acts in within a kind, the directories first,
 * parents before the paths beneath them — and then the ancestors: the directory
 * rows outside the plan that the run may create on the way to a planned path —
 * either class, since the plan holds the tracked ones and the ancestors pass is
 * where a derived claim is acted on, save one the plan promoted (see
 * deploy_plan_build, deploy_preflight).
 *
 * Beside them, what of dotta's own the landings remove on their way — the run's,
 * never a verdict's (deploy_verdict_t): its nodes above rows (replaces), each
 * replaced by the first act beneath it that lands; and its copies beneath blob
 * rows (clears), each cleared by the file row above it — a directory row's squatter
 * is never a directory, so no clearance walks one — every row's together and
 * deepest first, so a directory goes once everything in it has. The act whose
 * way meets each finds it by position (core/deploy.c replace_node above its path,
 * clear_copies beneath it), and the preview and the prompt count each kind off
 * its own list. The copies are what each clearance's readdir met, so a directory
 * changing under its walk can put one there twice: twice on every count and list
 * read off them, and removed once — the second removal finds it gone, which is
 * success (core/deploy.c clear_occupant).
 *
 * A consumer reads every array by its count, so none needs a NULL guard: an empty
 * one may hold no spine at all. A value of the arena it was decided in, as every
 * array it holds is: nothing frees one.
 */
typedef struct {
    /* The rows the run does not deploy, both kinds, in path order, the order
     * they are decided in: a squatted directory therefore precedes the rows beneath
     * it — and dotta's nodes the run keeps, each before the rows beneath it.
     * With the verdicts and the nodes replaced below this is a partition of the
     * plan's pending rows and of its nodes:
     *
     *   files.pending ∪ directories.pending = verdicts(files ∪ directories) ∪
     *       skipped's rows
     *   nodes = replaces ∪ skipped's nodes ∪ the nodes every row beneath which
     *       was skipped, which stand as they are
     *
     * — deploy's own totality equations, the counterpart of cleanup.h's. */
    deploy_skips_t skipped;

    /* The directory rows among them that nothing will stand at as the run finds
     * them: skipped for a pair, absent at the load or planned absent beneath a
     * squatter the run replaces — each a skip's item, in path order. No directory
     * will stand at one, so every row decided beneath it is skipped naming it.
     * Read by the ancestry rung alone (core/deploy.c check_ancestry); empty on
     * every healthy run. */
    ptr_array_t skipped_absent;

    /* Anomalies met while deciding — the run goes on; the caller prints them.
     * Only rows the run will touch contribute: a skipped row's ownership is not
     * resolved, so it can neither warn nor fail strict_ownership. */
    string_array_t warnings;

    /* The how — one per row the run WILL deploy */
    deploy_verdicts_t directories;       /* Pending directory rows, parents first */
    deploy_verdicts_t files;             /* Pending file rows */
    deploy_verdicts_t ancestors;         /* Directory rows the run may create on the way */
    workspace_items_t replaces;          /* Dotta's nodes the run replaces, path order, on their rows' way */
    workspace_items_t clears;            /* Dotta's copies the run clears, each row's deepest first */
} deploy_preflight_t;

/**
 * One kind's partition of the active items in scope
 *
 * Every file item and every tracked directory item that passes the scope's profile
 * and path dimensions lands in exactly one bucket, or nowhere: one that is both
 * clean and excluded enters none (neither work nor apply's to own). Out-of-scope
 * items are invisible, and so is an ancestor claim, which is no convergence of
 * the run's — the plan drops it before scope (deploy_plan_build) — save one dotta's
 * own copy squats, the view having moved past it, which the plan holds as it
 * holds a tracked row: promoted, and always work.
 *
 * Three buckets carry work the run deliberately does not do. They differ by reason,
 * and the reason is the only thing a consumer needs from them — so the bucket
 * an item sits in *is* its reason tag, and a path -e names is reported as excluded
 * even when another reason would also skip it — --skip-existing, or a landing's
 * orphan in its way a flag keeps (a named path is the more explicit intent).
 *
 * Each bucket is a slice of the items it holds, filled once the plan has decided
 * every item (core/workspace.h workspace_buckets_t): deploy.c deploy_classify
 * names the bucket for each, and nothing else adds to one. The items are borrowed
 * (workspace lifetime — arena-allocated, their addresses stable by construction),
 * each bucket's array the plan's arena's.
 */
typedef struct {
    workspace_items_t pending;    /* Need work — deploy_preflight decides how, deploy_execute acts */
    workspace_items_t clean;      /* In scope, no work — apply's to adopt or acknowledge */
    workspace_items_t excluded;   /* Need work, skipped by -e — reported, never touched */

    /* Need work, skipped by --skip-existing: something already occupies the path.
     * Files only. A tracked directory row writes no data — it creates a container
     * and converges its metadata in place — so skipping one would preserve nothing
     * and would instead strand the tracked children the flag exists to deploy.
     * Its one destructive act, replacing a squatter, is force-gated at preflight
     * already, save over dotta's own untouched copy, which loses nothing. */
    workspace_items_t skipped_existing;

    /* Need work, skipped because a landing's orphan in the row's way stays —
     * dotta's node above it, or a copy beneath it where the row is a blob: -e
     * names it, or --keep-orphans keeps it (deploy_ceded_t), and the row lands
     * only with every removal its way needs. Never existing too where a node
     * stands above: a row beneath a node was never looked at, so nothing occupies
     * its path for --skip-existing to keep. */
    workspace_items_t skipped_kept;
} deploy_partition_t;

/**
 * The landing's orphans in scope that no landing of this run removes, by why
 *
 * Dotta's nodes above rows and the copies beneath blob rows alike, each bucket
 * reported beside the work the plans withheld (cmds/apply.c apply_print_withheld),
 * never touched. One a flag spares keeps the row in its way from landing
 * (deploy_partition_t's skipped_kept), and the rest of that row's way waits with
 * it; one no row of the run reaches — the row in its way left out by the line's
 * narrowing — waits for a run that lands one.
 */
typedef struct {
    workspace_items_t excluded;    /* -e names it */
    workspace_items_t kept;        /* --keep-orphans keeps it */
    workspace_items_t unreached;   /* In scope, no row of the run in its way: it waits for a run with one */
} deploy_ceded_t;

/**
 * Deployment plan — deploy's classification of the active items in scope, one
 * partition per kind, and of the landing's orphans: dotta's own nodes above rows
 * of the view (core/workspace.h WORKSPACE_STATE_OBSTRUCTING), each replaced by
 * the first act beneath it, and the copies beneath blob rows (OVERRIDDEN), each
 * cleared by its row's landing — no bucket's where a row of the run reaches it,
 * that row's clearance deciding it at preflight (deploy_preflight_t's clears),
 * or the row's own skip keeping it. A value of the arena it was built in: nothing
 * frees one.
 *
 * Both kinds' items arrive ordered by filesystem_path (workspace_directories,
 * workspace_files), so within each kind's pending a row precedes every path beneath
 * it. Two consumers lean on that: preflight merges the two into one path order
 * and decides every row after its ancestors' fates, of either kind (the ancestry
 * rung and the landing read them), and the execute loop converges a parent before
 * the paths beneath it — which is what lets a replaced directory settle its subtree
 * for the rows that follow (see deploy_preflight, deploy_execute).
 *
 * The nodes are what preflight's walk trusts, in its order: path order, the
 * outermost alone — a node beneath another was never looked at, so is none —
 * each with a pending row beneath it, and never at a row's path, a record being
 * an orphan exactly where no row stands. So the walk decides each node before
 * the first row that sorts after it, and none is left when the rows are.
 */
typedef struct {
    deploy_partition_t files;         /* The file items */
    deploy_partition_t directories;   /* The tracked directory items, and promoted rungs */
    workspace_items_t nodes;          /* Dotta's nodes above rows of the run, to replace */
    deploy_ceded_t ceded;             /* The landing's orphans in scope this run leaves standing, by why */
} deploy_plan_t;

/**
 * One verdict's outcome — the act's stat where it landed, the cause where it
 * did not
 *
 * The stat is the record's own triple, what stands behind the content the act
 * left at the path. A write's is distilled by the executor from the fstat of
 * the descriptor it wrote (state_stat_from_write) — taken after the last byte
 * and before the rename that publishes it, so it describes exactly what this
 * run wrote, never what a later look at the path would find. A claim set in place
 * wrote nothing, and keeps the one the load found the content by (core/workspace.h
 * workspace_item_t's stat), which a chmod and a chown leave as it was. Where
 * that one is a length alone, the file written in the very second of the load,
 * a mode that denies its owner the read leaves nothing to vouch for the content:
 * the path reads [unreadable] until a load under sudo (stated). A merge's is
 * the row's content's length alone (state_stat_from_length), the file holding
 * the edit beside it.
 *
 * UNSET where the act authored no stat — the executor's fact, not a consumer's
 * re-derivation: a symlink is created by path (symlink(2) opens no descriptor
 * to describe, and readlink is its whole re-verification), and a directory's
 * write is fchmod/fchown through its own descriptor, whose record carries no
 * triple at all. The record phase passes the triple blind: an ownership event
 * writes UNSET as no stat (core/workspace.h workspace_anchor). An edit a claim
 * alone was set beside, or settled over, is UNSET too, the act having taken no
 * content in, and is no such event: its record keeps the base and the stat it
 * had (core/workspace.h workspace_learn).
 *
 * The error is the failed bucket's tail — the row's own cause, verbatim (ENOSPC,
 * a blob that would not load, an ancestor this run did not converge or create)
 * — and NULL in every landed bucket: the bucket is the tag, as UNSET already is
 * for the stat. A failure has a dozen causes and the remedy differs by cause,
 * so the receipt keeps each for the caller to render, as cleanup's does
 * (cleanup_outcome_t). Borrowed, as every error is (base/error.h).
 *
 * The verdict is borrowed from the preflight, whose arrays are sized once and
 * never reallocated, so every address is stable for the receipt's life — which
 * is no longer than the preflight's (deploy_receipt_t).
 */
typedef struct {
    const deploy_verdict_t *verdict;   /* Borrowed (the preflight's lifetime) */
    state_stat_t stat;                 /* The row's content's there; UNSET where it authored none */
    error_t error;                     /* The failed bucket's cause; NULL elsewhere (borrowed) */
} deploy_outcome_t;

/**
 * An outcome array with its count — the shape deploy_verdicts_t gives verdicts
 */
typedef struct {
    deploy_outcome_t *entries;
    size_t count;
} deploy_outcomes_t;

/**
 * The mode a held directory carries while the run writes beneath it
 *
 * The mode the release owes it with the owner triad forced on. Everything the
 * run lands beneath a directory lands through the owner's own write and search
 * bits — mkdir for a child directory, a temporary created and renamed over its
 * path for a file or a link — so a recorded mode that lacks them (0555, 0500, a
 * 0600 captured on a directory the walker could not enter) would refuse the very
 * children it was captured with. Two phases instead: materialize at the working
 * mode, write the subtree, then release each held directory to its exact mode,
 * deepest-first (deploy_hold_t). Group and other bits are never widened — a 0700
 * directory is 0700 throughout — and the window is the owner's own, from the
 * act that takes the hold to the caller's release (deploy_release), which follows
 * every act beneath it, another engine's included. cmd_export materializes a
 * profile the same way (export.c, materialize_entries); this is the same rule
 * on the other materializer.
 *
 * A run killed inside the window, or a release refused, leaves the directory at
 * its working mode. Where the hold owed the row's mode and the record says it —
 * every directory the run created or fixed, once apply's record phase lands
 * (cmds/apply.c apply_write_record), and a clean one it opened for a write beneath
 * — the next load reads the working mode as the user's [mode], update's to commit,
 * until a plain apply narrows it, save on a derived rung: its claim says only
 * what to create it as, so it reads clean and stays wide (stated).
 *
 * One producer, read in two files: core/deploy.c — each hold's mode
 * (deploy_directory, set_claims, create_ancestor, open_landing_directory), and
 * whether a directory needs a hold at all (hold_directory) — and cmds/apply.c
 * apply_print_deploy_receipt, for a hold the release could not let go: the mode
 * it was left at. A reader not on this list is a bug.
 */
static inline mode_t deploy_working_mode(mode_t mode) {
    return mode | S_IRWXU;
}

/**
 * One directory the run holds at its working mode — on the receipt, one the run
 * took, or one the release could not let go
 *
 * A hold carries a directory at deploy_working_mode while the acts land beneath
 * it, and the release narrows it back to `mode` once they are done, the caller's
 * other acts included, deepest first (deploy_release). The run takes one for a
 * directory it creates or sets the mode of — a planned row, or a claimed ancestor
 * created on the way — owing its row's mode, and one for a claimed directory a
 * write must land in whose bits deny the run, owing the mode it had; and only
 * where the working mode would widen what is owed. Each is a directory row of
 * the view, either class, so each has its item. In this module "hold" means only
 * this.
 *
 * On the receipt a hold sits in one of two arrays, the array its tag, as the
 * failed bucket is deploy_outcome_t's: `taken`, every hold the run took, `error`
 * NULL — the directory at its working mode until the release; `held`, one the
 * release could not let go — the directory stands at deploy_working_mode(mode),
 * or the release could not reach it — `error` the release's refusal, verbatim.
 */
typedef struct {
    const workspace_item_t *item;   /* Borrowed (workspace lifetime): the directory's, never NULL */
    mode_t mode;                    /* The exact mode the release owes it */
    error_t error;                  /* On held, the release's refusal; NULL on taken (borrowed) */
} deploy_hold_t;

/**
 * A hold array with its count — the shape deploy_outcomes_t gives outcomes
 */
typedef struct {
    deploy_hold_t *entries;
    size_t count;
} deploy_holds_t;

/**
 * Deployment receipt — the run's: one outcome per verdict, in act order, the
 * nodes and the copies of dotta's its landings removed, and the holds: every
 * one the run took, and each the release could not let go
 *
 * Four outcome arrays: three mirroring the preflight's split for the rows that
 * landed, and `failed` for the rows that did not — landed or failed is the one
 * split execute itself takes, so execute buckets it; everything else the receipt
 * restates rather than re-decides. The verb inside a landed array is derived,
 * never stored twice (deploy_convergence), so the caller can still say "replaced"
 * where a squatter went and "fixed" where what stood stays. Work the run
 * deliberately did not do is the plan's to report, never the receipt's — the
 * plan decided it, so only the plan can report it before a run that ends up
 * executing nothing. A failure is a row's own outcome: it lands in `failed` with
 * its cause, the run goes on, and the caller's exit contract reads the count;
 * nothing is returned beside the receipt (deploy_execute).
 *
 * With `failed` the receipt partitions the promise — execute's totality equation,
 * the mirror of preflight's:
 *
 *   verdicts(directories ∪ files) = converged ∪ deployed ∪ failed
 *
 * — every promised row accounted for, however the rows fared. The ancestors stay
 * outside it, as they stand outside the plan.
 *
 * The promise's arrays are sized to their verdicts at entry (calloc), `failed`
 * to both kinds together (every promised row could fail), and all three fill in
 * verdict order; count gates every read, so an untaken slot is invisible and
 * the receipt holds exactly what happened, by construction.
 *
 * The verdict's content is also the ownership gate apply's record phase reads:
 * a converged directory whose content is the row's was created by dotta and anchors
 * as owned; one converged in place was not — anchoring it would set deployed_at
 * on a directory the user created, and hand it to the prune on the next scope exit.
 *
 * `ancestors` is outside the plan: the claimed directories the run created as
 * parents of a planned path (create_ancestor), each once, either class, in the
 * order created — the run's own list, handed to the receipt whole as execute
 * returns, as `taken` is. They carry their recorded mode and ownership like any
 * other directory row, and dotta created them — so the record phase anchors them
 * as owned, the same event as a created directory — but the plan never named
 * them and the preview never counted them, so the caller's summary keeps them
 * apart from the created count. A parent no row claims has no receipt and no
 * record.
 *
 * `replaced` and `cleared` are outside the plan too: what of dotta's own the
 * landings removed, each by its own act, in act order — the run's own lists,
 * handed to the receipt whole as execute returns, as `ancestors` is, the outcomes
 * of the preflight's two (deploy_preflight_t's replaces, clears). `replaced`
 * holds dotta's nodes the way replaced, each unlinked with a directory standing
 * in its place; `cleared` the copies the clearances took, each removed on its
 * row's way. The record phase retires each one's record, and a node's takes with
 * it the record of every row beneath it, which a capture through the node wrote
 * and no look did (cmds/apply.c apply_write_record) — no row stands beneath a
 * copy. A replace stopped short — its way refused, its unlink, or the create in
 * its place — is on neither: the act that met it carries its cause, and every
 * later act beneath it fails naming the node (deploy_execute); and a copy is on
 * `cleared` once its own removal has landed, whatever its row does after.
 *
 * `taken` and `held` are the holds' (deploy_hold_t). `taken` is execute's: every
 * hold the run took, in the order taken, each directory still at its working
 * mode when execute returns — the release's to let go, and read by it alone
 * (deploy_release). `held` is the release's: the holds it could not let go, in
 * the order released — deepest first — each with its cause. Every hold taken is
 * released to its exact mode or is held, the release's own totality beside
 * execute's above:
 *
 *   taken = released ∪ held
 *
 * A held directory's act stands where it landed — on converged, on ancestors,
 * or on no array for a landing opened for a write beneath it — and only its exact
 * mode did not. Outside the promise, as the ancestors are; the exit contract
 * counts each with the rows the run could not land (cmds/apply.c cmd_apply), a
 * path the run leaves off its claim, and the screen names it a directory left
 * wide (cmds/apply.c apply_print_deploy_receipt). Each is handed to the receipt
 * whole by the pass that builds it, as that pass's last act: taken by execute,
 * the run's own list; held by the release, sized to taken — every hold could be
 * refused — and filled in the order released.
 *
 * A value of the arena its run was handed, as its arrays are: nothing frees one.
 * Its outcomes borrow the verdicts, so a receipt lives in the arena they were
 * decided in, or in one they outlive.
 */
typedef struct {
    deploy_outcomes_t deployed;      /* Planned files and links, each with the stat behind its content */
    deploy_outcomes_t converged;     /* Planned directories */
    deploy_outcomes_t ancestors;     /* Claimed directories created on the way, each once */
    workspace_items_t replaced;      /* Dotta's nodes the way replaced — their records retire */
    workspace_items_t cleared;       /* Dotta's copies the clearances took — their records retire */
    deploy_outcomes_t failed;        /* Rows that did not land — both kinds, each with its cause */
    deploy_holds_t taken;            /* Every hold the run took, in the order taken — the release's to let go */
    deploy_holds_t held;             /* Holds the release could not let go, each with its cause */
} deploy_receipt_t;

/**
 * Build the deployment plan
 *
 * Walks the workspace's orphans for the landing's (workspace_orphans, by the
 * switch every engine reads them with: OBSTRUCTING, OVERRIDDEN), then its directory
 * items and file items once — a directory where its profile tracks it, an ancestor
 * claim being no convergence of the run's save where dotta's own copy squats
 * it, Git having moved past that copy (STALE: the squatter is Git's pending move,
 * which the run converges — promoted, a replace) — gating each on
 * scope_accepts_path(kind), the profile asked with the path, then classifying
 * it by deploy's work predicate (missing, or diverged in content / mode / ownership
 * / type / stale) and by the reasons its work is skipped: scope_is_excluded(kind),
 * then a landing's orphan in its way a flag spares, then skip_existing. Every
 * item was analyzed — neither kind is a load's to decline (workspace_load) — so
 * a clean one is a path the load looked at and found agreeing.
 *
 * A path beneath a squatted directory needs no rule of the plan's own: the
 * workspace looked at nothing there, so the row's item keeps the squatter above
 * it and no path bit (core/workspace.h workspace_displaced_t), and the work
 * predicate asks for that squatter first (deploy_needs_work). Such a row is work,
 * and not occupied for --skip-existing's purpose; -e still excludes it. What
 * becomes of it is preflight's alone, asked of this run's own fates rather than
 * guessed from scope: the directory pass converges the ancestor and the row is
 * written fresh beneath it, or the pass does not and the row is skipped with
 * it, in the ancestor's class (check_ancestry, deploy_preflight). Scope still
 * bounds the plan in the ordinary way — a row scope rejects (-p, a path filter)
 * is not planned on its ancestor's account, Coherent Scope, and converges on
 * the next apply that covers it.
 *
 * A landing's orphan is the plan's where a row of the run needs its place — in
 * scope, -e naming the row not — whatever the orphan's own scope: dotta's node
 * above rows is the landing's of every row beneath it, so a -p naming their profile
 * reaches another profile's node (the landing's reach above), and a copy beneath
 * a blob row is that row's landing's, whoever's copy it is. A node a row reaches
 * is the plan's to replace (nodes); a copy a row reaches is no bucket's, that
 * row's clearance deciding it at preflight, or the row's own skip keeping it.
 * One in scope that no row reaches waits for a run that lands one (unreached).
 * The user's word spares one, and with it the row in its way that would otherwise
 * be work (SKIP_KEPT): -e naming the orphan, the named path first, else
 * --keep-orphans. A spared one is reported, never touched (deploy_ceded_t).
 *
 * @param arena Arena the plan and its buckets live in (must not be NULL)
 * @param ws Workspace with divergence analysis (must not be NULL)
 * @param scope Operation scope (must not be NULL; read at plan time alone —
 *        everything else a fate carries is workspace vocabulary)
 * @param skip_existing --skip-existing: a file row whose path is already occupied
 *        is not work. A plan fact, not an execution one — the occupancy comes
 *        from the workspace's own lstat, so preflight, the prompt and the executor
 *        all see one answer. Not overridden by --force: --force also overrides
 *        cleanup's skip reasons and the confirmation prompt, so the combination
 *        is meaningful and the narrower flag keeps its promise.
 * @param keep_orphans --keep-orphans: the landing's orphans are kept, dotta's
 *        node above rows and a copy beneath a blob row, and the rows in their
 *        way skipped with them — the flag cleanup's plan reads for the scope
 *        exit's orphans (core/cleanup.h cleanup_plan_build), read here for the
 *        landing's. The bucket is the answer every later stage reads.
 * @return The plan
 */
deploy_plan_t *deploy_plan_build(
    arena_t *arena,
    const workspace_t *ws,
    const scope_t *scope,
    bool skip_existing,
    bool keep_orphans
);

/**
 * True when the plan carries no work of either kind. A node is never work on
 * its own: every one the plan holds has a pending row beneath it.
 */
static inline bool deploy_plan_is_empty(const deploy_plan_t *plan) {
    return plan->files.pending.count == 0 && plan->directories.pending.count == 0;
}

/**
 * How many paths in scope the plan holds and the run leaves: the rows whose work
 * a flag or a landing's orphan withholds, and the landing's orphans left standing
 */
static inline size_t deploy_plan_withheld(const deploy_plan_t *plan) {
    const deploy_partition_t *files = &plan->files;
    const deploy_partition_t *dirs = &plan->directories;
    const deploy_ceded_t *ceded = &plan->ceded;

    return files->excluded.count + files->skipped_existing.count + files->skipped_kept.count +
           dirs->excluded.count + dirs->skipped_existing.count + dirs->skipped_kept.count +
           ceded->excluded.count + ceded->kept.count + ceded->unreached.count;
}

/**
 * Decide the fate of every planned row: a verdict, or a skip
 *
 * Decided in path order, both kinds in one walk, and then the ancestors — so
 * every row's fate is decided after the fate of every one of its ancestors, of
 * either kind, which is all the rungs read of the fates decided so far. The skips
 * and the warnings come out in that order too. The run acts in another — the
 * directories, then the files (deploy_execute) — each kind's verdicts in path
 * order within it.
 *
 * One fate per pending row (the totality equation, deploy_preflight_t), each
 * question asked of its one authority, the first skip reason that applies winning
 * (deploy_skip_reason_t):
 * - Ancestry — the look must bind, and the way must be one the run can create,
 *   so this rung runs first and answers from the run's own fates (check_ancestry).
 *   A pending directory row on the way that this run skipped for its pair, nothing
 *   standing there as the run will find it, is asked first: no directory will
 *   stand there whatever converges above it, so the row takes OWNERSHIP naming
 *   it. Then a squatter above the path where the view requires a directory — a
 *   directory row's, or dotta's node above the row, kept on the row's item
 *   (core/workspace.h workspace_item_t's squatter_above) — which voids every
 *   probe taken beneath it, the landing check's included — the workspace took
 *   none there at all, so the row arrives with nothing measured: an ancestor
 *   the directory pass converges first, or a node the way replaces, means the
 *   row is planned absent and asked nothing else; one the run skips means the
 *   row takes that skip's class, ancestor named; one the run never acts on (scope,
 *   -p, -e, an ancestor claim the plan does not hold) is ANCESTOR — an incapacity,
 *   and the remedy is a run that reaches it, or, for a claim the run cannot reach
 *   at all because nothing plans it, a re-derivation of the chain.
 * - Landing — the write must be able to land. Every write goes through the *parent*
 *   — a temp file or a link renamed over the target, a mkdir — so the path's
 *   own permissions are never the question. A row whose content stands there
 *   already, or an edit a claim alone is set beside (Content, below), lands no
 *   new entry and asks no landing, only whether the run may hold the node and
 *   set its claim there (DEPLOY_CONTENT_DISK): a directory or an edit it may
 *   not is FOREIGN, the landing's twin, and any other file it may not, or a link,
 *   which no descriptor opens, is written whole. An edit merged with Git's change
 *   (DEPLOY_CONTENT_MERGE) is asked both. The question goes to the nearest present
 *   ancestor alone: everything absent beneath it is created by this run at a
 *   working mode and cannot refuse. A deployable directory row there is dotta's
 *   and never refuses, and neither does a claimed directory the run may hold —
 *   its owner's or root's to change, its read granted (holdable_directory); any
 *   other directory's bits must not deny the run a new entry (fs_denied) or the
 *   row is skipped (PERMISSION) — what refuses every identity there denies the
 *   run nothing, and is the write's to meet; a non-directory squatter at a path
 *   no row claims skips it too (ANCESTOR — the claimed ones were the ancestry
 *   rung's). Ancestors are not items, so the landing is probed fresh: what stands
 *   there, the bits it grants a new entry and, where the run would hold it, the
 *   read the hold opens it with; the mechanism (ensure_parents) asks the same
 *   questions of the same ancestor, so this predicts the run rather than modelling
 *   it.
 * - Type — the occupant the workspace's look found at the planned path, both
 *   kinds (workspace_item_t.occupant; a row planned beneath a squatter this run
 *   replaces is absent, and asked nothing). A different kind at the path — a
 *   non-directory where a directory belongs, the reverse, or a file row's other
 *   kind — is skipped unless --force (TYPE), save an occupant, under either kind
 *   of row, the workspace proved is dotta's own node — a copy it confirmed, or
 *   a directory its record names — with its kind moved by Git alone (STALE, and
 *   no edit of the user's beside it: deploy_content_conflicts): that one is
 *   replaced unasked, as a STALE row's bytes are overwritten. A directory in a
 *   blob row's way goes with everything beneath it or not at all: the clearance
 *   (check_clearance) judges every entry beneath it first, by the landing's table
 *   (deploy_clearance) — dotta's copy as it confirmed it goes unasked, any other
 *   copy of dotta's under --force alone (TYPE, its edit named), and what no landing
 *   may remove — a stranger's, one it could not look at, a directory it could
 *   not read or empty — skips the row whatever --force says (OCCUPIED, UNREADABLE,
 *   PERMISSION), the stop named and nothing removed. A row the workspace could
 *   not settle (a fault — an unexaminable occupant, or a look at its content
 *   that failed) is skipped as UNREADABLE when the landing had nothing to say:
 *   no verdict can say what the run will find there.
 * - Content — the workspace's divergence verdict, the only authority for a fact
 *   no lstat can settle. Skipped unless --force (CONTENT; STALE without CONTENT
 *   never skips: disk holds no change the row lacks, so the overwrite loses
 *   nothing), but for an edit one version holds beside what Git moved
 *   (core/workspace.h WORKSPACE_ROUTE_MERGE): it stays, Git's text merged into
 *   it and Git's claims set on it, each where Git moved it, and --force overwrites
 *   it as it does any other. A conflict the run names a side for lands the same
 *   way, that side's version standing at each place both changed — or as the
 *   row alone, where theirs leaves nothing of the edit — wherever one settles
 *   it (core/workspace.h workspace_item_t's merge). Mode, ownership and encryption
 *   divergence never skip.
 * - Ownership — the row's rung, last, asked of a row every path rung passed and
 *   the one rung a row planned absent takes: the pair the landing applies
 *   (resolve_deployment_ownership: the row's claim resolved on this host, half
 *   by half — the invoker's own owner where it names none, no group where it
 *   names none, on every run, core/metadata.h metadata_ownership), and whether
 *   this run may set it (identity_may_chown) — a pair that is not the invoker's
 *   to set is skipped (OWNERSHIP), the incapacity sudo lifts. A landing that
 *   sets no pair of the row's asks neither: the node that stands has it already,
 *   or an edit keeps its own. The mode the landing applies is the row's, total
 *   by build, or the one the edit keeps, and is not decided here. Under
 *   strict_ownership an owner or group this system does not know is an error,
 *   returned here — before the prompt, never mid-run; otherwise it is a warning
 *   and no change. A skipped row is not consulted, so it can neither warn nor
 *   fail strict_ownership.
 *
 * And one fate per node of the plan, decided in the same walk before the first
 * row that sorts after it — after its parent's fate, a prefix of its own path,
 * and before every row beneath it: replaced (replaces), or kept with a skip of
 * its own. Its ancestry is settled by construction — it was looked at, so no
 * squatter stands above it, and it stands, so its parent does — and two questions
 * are left, in the order the reasons rank: its reach, the landing rule asked of
 * its own path, since the unlink and the directory created in its place both
 * land through its parent (PERMISSION); then its consent — dotta's own copy as
 * it confirmed it goes unasked, any other only under --force (TYPE,
 * core/workspace.h workspace_untouched). At the walk's end a node with no
 * deployable row beneath it — every row there skipped on its own account — is
 * dropped from replaces, by the ancestors pass's own question: no act's way meets
 * it, so it stands, its record with it, and no replace is promised.
 *
 * Then the ancestors: every directory row the plan does not act on — an ancestor
 * claim it does not hold, a tracked or promoted row out of scope or skipped —
 * absent as the plan reads it (the workspace's occupant, or beneath a squatter
 * this run replaces) and standing above a *deployable* row. ensure_parents creates
 * exactly these on the way to a planned path (the parents beside them that no
 * row claims carry no metadata to decide), so their metadata is decided here
 * like any other row's, and a warning or a strict_ownership error about one is
 * met before the prompt like any other. This pass is why the plan has no ancestors
 * partition of its own: whether such a row is created turns on facts only preflight
 * holds — that the path is absent, and that something deployable stands beneath it.
 *
 * The deployable gate rests on an invariant the ladder establishes rather than
 * checks: beneath a directory this run leaves without a directory of its own —
 * a squatter it does not converge, an absent pending row it skips — every planned
 * row is skipped. Where a squatter stands at a skipped pending row, in that skip's
 * class, whatever its reason — the rung reads the ancestor's own fate; where it
 * stands at an ancestor outside the run's reach, by ANCESTOR; where the skipped
 * row is absent instead, by the rung too where the row was skipped for its pair
 * (OWNERSHIP, naming it), and otherwise by the row's own landing check — presence
 * is monotone up a path, so every planned row beneath meets the same refusing
 * ancestor (an unreadable one leaves its descendants' probes to fail the same
 * way). So the ancestors loop can never plan a parent for a subtree the run skips.
 *
 * Only rows the run will touch are consulted — the deployable ones, and the
 * ancestors it will create; a directory the run leaves alone cannot skip anything.
 * A planned row beneath a squatted ancestor this run converges (deploy_plan_build
 * routed it; the rung confirms it against the fates) is asked nothing: the path
 * is empty once the directory pass has replaced the squatter, and its landing
 * is that ancestor's — whose own row carries the conflict --force resolves, and
 * the landing question. Its verdict carries that absence; when the ancestor's
 * row is skipped instead, the row takes that skip's class, ancestor named (the
 * plan's premise — "the squatter is gone first" — holds row by row, never on
 * average).
 *
 * Runs as the invoker, the identity every write is made as (sys/identity), and
 * asks for no other: a landing whose bits deny the invoker is PERMISSION; a
 * directory or an edit it may not hold where it stands, another's or one whose
 * bits deny it the read, is FOREIGN; a pair it cannot set is OWNERSHIP — a row
 * is OWNERSHIP-skipped iff the pair its landing sets, or that of a pending
 * directory row on its way that nothing stands at, is not the invoker's to set
 * and the run holds no root. A run that holds root meets none of the three, since
 * the executors land the row through the syscall's second try (sys/filesystem)
 * and root holds any directory and sets any pair, save where the bits deny root
 * as well (fs_denied asks as root already). The ancestors are not asked the
 * ownership rung: a pending row the walk skipped for its pair is never one, every
 * row beneath it skipped naming it, and a claim the plan does not hold — derived,
 * or tracked outside the run — that the invoker cannot set, above a landing the
 * invoker can write, meets the refusal at the create: the first act whose way
 * meets it carries it, and every later act beneath fails naming the ancestor,
 * unattempted (deploy_execute).
 *
 * READ-ONLY: modifies neither the filesystem, the state database nor Git.
 *
 * @param ws Workspace with pre-loaded divergence analysis (must not be NULL)
 * @param plan Deployment plan (must not be NULL)
 * @param opts Deployment options (must not be NULL)
 * @param cache The run's content cache, a side's text read through it (must not
 *        be NULL)
 * @param arena Arena the preflight and every array it holds live in (must not
 *        be NULL)
 * @param out The preflight (must not be NULL; left as it was on a failure)
 * @return Error or NULL on success (a skip is not an error; a strict_ownership
 *         failure is)
 */
error_t deploy_preflight(
    const workspace_t *ws,
    const deploy_plan_t *plan,
    const deploy_options_t *opts,
    content_cache_t *cache,
    arena_t *arena,
    deploy_preflight_t **out
);

/**
 * Carry the verdicts out
 *
 * Directories first (a planned directory may be the parent of a planned file,
 * and under --force a squatting symlink must be gone before a file is written
 * beneath it), then files, each in verdict order. Every verdict is acted on;
 * nothing outside them is *fixed*, and nothing is re-decided: what the verdict
 * says stands at the path is what the executor clears or converges, and a path
 * the world has moved under since preflight meets the mechanism's refusal rather
 * than a fresh judgment. Whatever a planned path's occupant was, clearing it
 * removes exactly one node, and so does clearing each copy its clearance vouched
 * for.
 *
 * A file whose claim alone is set reads nothing, asks no key and lands no entry,
 * and a merge whose text the file holds already lands none either. Any other
 * file or link row's act runs in the order a failure must stop it: its content
 * read, or merged with the file that stands, the way to it created — dotta's
 * node on it replaced first — its node created whole beside its path, what stands
 * in its way cleared — the copies its clearance vouched for, deepest first, then
 * the directory they stood in — the node published — so a row whose content cannot
 * be read creates nothing on its way and replaces no node there, and one whose
 * node cannot be created removes nothing at its path.
 *
 * Missing parents are the mechanics of landing a planned path, created top-down
 * as part of its write: a directory the view claims (any profile, in scope or
 * not, either class) with the mode and ownership its ancestor verdict carries,
 * anything else with the word no claim makes, DIR_MODE_DEFAULT and the invoker's
 * own owner — what a claimless row gets, so a directory a raised mkdir created
 * is handed back like the leaf beneath it, and no owner is borrowed from below.
 * Creation is all this pass may do: a parent the world made present after the
 * probe meets ERR_EXISTS rather than a convergence (fs_create_dir_exclusive),
 * since whatever now stands there is not this run's to fix, nor to land through
 * (the failure rule below). The claimed ones land in the receipt's ancestors;
 * the ones no row names are never reported. A claimed parent the verdicts did
 * not foresee — present at preflight, gone by the time the run reaches it — is
 * created like an unclaimed one, and the next load reads whatever it has to say
 * about its mode.
 *
 * Dotta's node on the way — one preflight replaces (deploy_preflight_t's replaces)
 * — goes before the parents beneath it, as part of the first act whose way meets
 * it: its own way first, its parent held open where it refuses the run and the
 * run may hold it; then the node, one unlink, never followed; then a directory
 * in its place, created as a parent no row claims is, since no row stands at an
 * orphan's path. A run whose acts beneath it all fail before their way leaves
 * it standing. The receipt lists each one replaced (replaced).
 *
 * Dotta's copies beneath a blob row — the ones its clearance vouched for
 * (deploy_preflight_t's clears) — go as part of that row's act alone, found beneath
 * its path: each one node, never through a link, deepest first, then the directory
 * they stood in. A removal refused among them fails the row, every copy before
 * it gone. The receipt lists each one cleared (cleared).
 *
 * Directories are materialized in two phases. Every directory the run creates
 * or sets the mode of carries its recorded mode with the owner triad forced on
 * while the run writes beneath it; a claimed directory the run may hold
 * (core/deploy.c holdable_directory: its owner's or root's to change, its read
 * granted) that already stands where a planned path must land and refuses it is
 * opened the same way, whichever class it is — a claim's mode was captured with
 * the very children it would refuse. None is let go here: the receipt carries
 * every hold (taken), and the caller lets them go once every act beneath them
 * is done — this run's, and whatever it runs next (deploy_release) — however
 * the rows fared, each to its exact mode, deepest first: recorded for the ones
 * the plan materialized, the mode it had for the ones merely opened. Group and
 * other bits are never widened. This is the one transient the run leaves, standing
 * until the caller's release and none after it; it is what lets a 0555 directory
 * captured with children be redeployed with them, and what makes the landing
 * check a question about the directories the run may not hold. A hold the release
 * cannot let go is the release's outcome (deploy_receipt_t's held).
 *
 * Individual row failures are non-fatal: the row lands in the receipt's failed
 * bucket with its cause and the run goes on — save the one failure that crosses
 * rows, a place the run needed a directory at and created none: a directory row
 * whose create or replace failed, a parent the way could not create, claimed or
 * not, or dotta's node the way could not replace. The act that met it carries
 * its cause; every later act beneath it fails unattempted, naming the outermost
 * such place in a sentence minted once — "'<path>' was not converged" for a row,
 * "'<path>' was not created" for a parent, "'<path>' was not replaced" for a
 * node — since a write there would land through whatever stands at the place,
 * or meet the same refusal again (poisoned_above, the preflight invariant's
 * execution mirror). A parent the world made present after the probe is such a
 * place too: what stands there may be a link, and nothing lands through one. A
 * failed converge-in-place poisons nothing — the directory stands, and children
 * land in it or fail on their own merits — nor does a refusal at a place the
 * run did not try to create: an ancestor that is not a directory, a landing that
 * stands and refuses its open (ensure_parents).
 *
 * Every failure is an outcome on the receipt — a row's in `failed`, the run going
 * on, and a hold the release could not let go in `held`, the release's own — so
 * nothing is returned beside it, as cleanup_execute returns its own: the caller
 * lets the holds go, prints the receipt, records what landed and reads the counts
 * for its exit.
 *
 * View rows are self-contained (blob_oid, type, storage path), and the content
 * cache reads every one — a link's bytes as its target, a file's decrypted where
 * sealed (infra/content.h) — and for a merge the record's base. The record
 * (path_records, observations) is the caller's to write, after deployment succeeds.
 *
 * @param arena Arena the receipt, its arrays and the run's holds live in (must
 *        not be NULL; the verdicts' own, or one they outlive)
 * @param ws Workspace the plan was built from (must not be NULL; the
 *        claimed-ancestor lookup for a landing directory the run may hold)
 * @param verdicts The verdicts to carry out — deployable rows only, by
 *        construction: the skips never enter these arrays (must not be NULL)
 * @param cache Content cache, every row's bytes read through it (must not be NULL)
 * @return The receipt, the arena's, its holds still taken — the caller's to let
 *         go (deploy_release); never NULL
 */
deploy_receipt_t *deploy_execute(
    arena_t *arena,
    const workspace_t *ws,
    const deploy_preflight_t *verdicts,
    content_cache_t *cache
);

/**
 * Let the run's holds go — every directory it carried at a working mode, back
 * to its exact mode, deepest first
 *
 * A phase of its own, after deploy_execute, so the caller runs every other act
 * of its run in between and none meets a directory the release has narrowed: a
 * removal inside a directory a fix narrows needs it writable still. Called after
 * the caller's last act, however any act fared; a receipt with no holds — the
 * empty one a run that executed nothing reads — is let go at no cost. Through
 * each directory's own descriptor (fs_set_dir_mode). Hands `held` to the receipt
 * whole, as its last act: the holds it could not let go, each with its refusal,
 * an outcome on the receipt, so nothing is returned.
 *
 * Readers of what it fills: cmds/apply.c apply_print_deploy_receipt and cmd_apply's
 * exit (held). A reader of held before the release is a bug.
 *
 * @param arena Arena `held` lives in (must not be NULL; the one deploy_execute
 *        was handed, as every array of the receipt does)
 * @param receipt The receipt deploy_execute answered, or the empty one (must
 *        not be NULL)
 */
void deploy_release(arena_t *arena, deploy_receipt_t *receipt);

#endif /* DOTTA_DEPLOY_H */
