/**
 * workspace.h - The join of the view, the record and the filesystem
 *
 * The workspace pairs three things per managed path:
 * 1. The view (core/manifest.h, built from Git at load): what *should* stand at
 *    each active path, from which profile
 * 2. The record (the store's dotta.db, core/state.h): what dotta *did* there —
 *    deployed, confirmed, observed
 * 3. The filesystem: what *actually* stands there
 *
 * Detects and categorizes the divergence between them to prevent data loss and
 * provide clear visibility into workspace consistency.
 *
 * Snapshot ownership:
 *   The workspace is the authority for the join within its lifetime: the view
 *   (core/manifest.h — every enabled profile at a revision of its branch, built
 *   at dispatch and borrowed here: the run's, `ctx->run.manifest`, at the revisions
 *   the line names) and the record (read once, state_records, and held by the
 *   items). Downstream consumers (deploy, cleanup, command-internal analyses)
 *   read both through workspace accessors — the active items, each carrying its
 *   row and the record at its path (workspace_active, workspace_directories,
 *   workspace_files), the orphans (workspace_orphans), and the item at a path
 *   (workspace_find) — rather than building a view or calling state_records
 *   themselves. The view has no writer: it is current by construction and nothing
 *   invalidates it. The record has three writers while a workspace is live —
 *   the load's own flush, its last step (workspace_load), workspace_anchor and
 *   workspace_learn — and each writes a record whole, built before its statement
 *   (core/state.h state_write), and points the path's item at it once the store
 *   holds it: the flush after its own commit, or at its end in the caller's
 *   transaction; the other two at once, in the run's. The record an item held
 *   before is never written, so a reader that took it earlier reads what the
 *   load read, whenever it reads. Retirements (state_retire, from apply's record
 *   phase and the verbs) go to the database directly — no later reader in the
 *   run consults a retired path.
 *
 *   Exception: the verbs — add, remove, revert, and update after its commit —
 *   write the record through state.h directly, what only their commit knows:
 *   add and update what their captures committed, where the post-commit view
 *   they build with manifest_build says the claim stands; update, remove and
 *   revert the reclaim, the record of a node already gone retiring at a claim
 *   their commit changed. add, remove and revert load no workspace, and nothing
 *   reads update's after its record write, so there is no snapshot for the write
 *   to desync. profile enable / disable write only the enabled set, sync writes
 *   nothing, and completion builds the view a source reads and writes nothing
 *   (cmds/completion.c completion_files).
 *
 *   The workspace's products (rows, records, verdicts) are read through the
 *   workspace; the run's resources (the repository, the content cache) are read
 *   through the dispatch context, at every layer — the workspace borrows them
 *   for its own reads and lends none of them (include/runtime.h, "Members not
 *   welcome" #3). A core step that acts on the workspace's plan and reads Git
 *   or content takes those handles by name beside the workspace (deploy_execute).
 *
 * Identity:
 *   The join is by spelling, and so is every fact the workspace holds about a
 *   path but one: where each row and each orphan record stands, indexed by the
 *   (dev, ino) the load's own look at that path found, for the two verbs that
 *   act on an entry through a string and could otherwise act on a spelling the
 *   load knows the entry by another name of — cleanup's unlink (an orphan whose
 *   entry a row stands on is a stale key, whatever its owner or Git's answer:
 *   released, never pruned) and the scan's offer (a child whose entry a row or
 *   a record stands on is no discovery). An entry is a name in a directory; a
 *   key is one spelling of it, and a filesystem can reach one entry through as
 *   many spellings as there are links above it, folds it performs on the name,
 *   and roots the table spells two ways (infra/mount.h).
 *
 *   The scan's roots read identity for a third reason of their own — one walk
 *   per directory (workspace_analyze_untracked) — and read it off that same look.
 *   Only the untracked walk asks the disk which entry a string names, at a child
 *   no claim settles; a filter, a namer or a join that wanted to is asking a
 *   question the model does not answer.
 */

#ifndef DOTTA_WORKSPACE_H
#define DOTTA_WORKSPACE_H

#include <git2.h>
#include <limits.h>
#include <string.h>
#include <types.h>

#include "base/error.h"
#include "base/output.h"
#include "base/string.h"
#include "core/manifest.h"
#include "core/state.h"
#include "infra/compare.h"
#include "infra/content.h"
#include "infra/label.h"

/* An owned file orphan's departure is its profile's history's answer
 * (core/profiles.h), read by pointer; it is named here and defined there. */
typedef struct profile_departure profile_departure_t;

/**
 * Workspace state - where an item exists
 *
 * Represents the deployment status of a file or directory across the view (Git),
 * the record (the store's dotta.db) and the filesystem.
 *
 * This enum captures WHERE an item exists, separate from WHAT is wrong with it
 * (see divergence_type_t). States are mutually exclusive.
 *
 * Among the orphans the state says which engine settles the record, written once
 * at the load whatever the command's scope: ORPHANED and RELEASED are a scope
 * exit's (core/cleanup.h); OBSTRUCTING and OVERRIDDEN are a landing's, by place
 * (core/deploy.h) — dotta's own node where the view's rows beneath it need a
 * directory, which the first of them to land replaces, and a copy beneath a blob
 * the view stands, which that blob's landing clears.
 *
 * OVERRIDDEN is the record against the view, standing from whenever a blob came
 * to stand above it until that blob goes or its landing clears the copy; not
 * manifest_diff_stats_t's `overridden` (core/manifest.h), which counts one
 * transition's own delta between two views.
 */
typedef enum {
    WORKSPACE_STATE_DEPLOYED,      /* The view claims the path and something stands there */
    WORKSPACE_STATE_UNDEPLOYED,    /* The view claims the path and nothing does: apply's to create */
    WORKSPACE_STATE_DELETED,       /* The view still claims what dotta confirmed there, and nothing does */
    WORKSPACE_STATE_ORPHANED,      /* A record whose path the view lacks */
    WORKSPACE_STATE_UNTRACKED,     /* Beneath a tracked directory, in neither the view nor the record */
    WORKSPACE_STATE_UNSCANNED,     /* Where the scan could not look: nothing at or beneath it is offered */
    WORKSPACE_STATE_RELEASED,      /* An orphan dotta lets go: the path stays, the record retires */
    WORKSPACE_STATE_OVERRIDDEN,    /* An orphan beneath a standing blob: that blob's landing clears it */
    WORKSPACE_STATE_OBSTRUCTING    /* An orphan in the way of rows beneath it: their landing replaces it */
} workspace_state_t;

/**
 * Divergence type - what is wrong with an item
 *
 * Bit flags; multiple can be set simultaneously (e.g., content changed AND mode
 * changed). This enum captures WHAT is wrong, separate from WHERE the item exists
 * (see workspace_state_t).
 *
 * The bits divide in two, by what their operands are:
 *
 * The path bits — CONTENT, MODE, OWNERSHIP, TYPE, STALE, CLAIM_MOVED — measure
 * the active path against the view: what stands on disk versus the row (STALE
 * and CLAIM_MOVED through the record of its node, or its absence: the pair dotta
 * confirmed and the claim it last saw or left, versus the row's). They are what
 * a measure found, so one that could not run leaves none of them: why it could
 * not is the item's fault (workspace_fault_t), never a bit. No path bit survives
 * absence — properties of what is not there cannot be compared.
 *
 * The blob bit — ENCRYPTION, alone — measures the blob Git holds against the
 * config's auto-encrypt policy (core/policy.h). The filesystem is not a party,
 * so it is the one bit a row in any state can carry, absence included; and because
 * no write to the path can change how a blob is stored, it is never deploy's
 * work — update resolves it, re-storing the blob sealed or committing the link
 * that stands over it (cmds/update.c update_partition); status reports it.
 *
 * Who moved. On the content axis two bits split a difference by its mover: CONTENT
 * that disk is not what dotta last confirmed there — where it confirmed nothing,
 * any difference from the row whose mover no base proves (workspace_base: the
 * route's UNCONFIRMED), the row's own branch asked of it (core/workspace.c
 * workspace_ask_bases) — STALE that Git moved past what dotta last saw there —
 * the kind, which every record names, or the bytes a base confirmed
 * (workspace_stale), a blob the row's own branch held at its name that disk stands
 * at among them (workspace_ask_bases) — both, a conflict. The kind is the content's
 * axis across kinds, and TYPE its CONTENT: another kind than the row's stands,
 * and it is not the node dotta last saw — a directory by its kind alone, a file
 * or a link by the pair dotta confirmed (any, where it confirmed none) — the
 * frame across kinds, under a file row and a directory row alike (core/workspace.c
 * workspace_analyze_file, workspace_analyze_directory). On a claim axis the axis
 * bit says what differs, and CLAIM_MOVED beside it that the claim is Git's to
 * bring: Git's side holds another than the record of this node — moved since
 * dotta reconciled it, or held as a first look found it, never reconciled
 * (workspace_claims_moved) — or no record of this node holds any (core/workspace.c
 * workspace_analyze_claim), or it names an owner this host cannot resolve, which
 * no move of disk's can satisfy (core/workspace.c workspace_compare_ownership);
 * without it the difference is the user's. Only Git's side is asked of a claim:
 * apply converges every claim whoever moved it (core/deploy.h
 * deploy_content_conflicts), so the user's side would name a state no verb treats
 * apart. One bit for both claim axes, since no reader tells them apart, and set
 * only beside an axis bit it attributes — by workspace_analyze_claim, and by
 * workspace_compare_ownership in the one return it makes of both — so no screen
 * shows it alone. Its readers: workspace_item_route (the CONFLICT and STALE arms),
 * workspace_item_line ([stale]), cmds/apply.c cmd_apply (the count of what Git
 * moved) and core/cleanup.c cleanup_skip_reason (a known flag no orphan carries);
 * every other surface reads the route. A reader not on this list is a bug.
 *
 * The words on screen: MODE is the mode and OWNERSHIP the ownership wherever a
 * screen names a claim axis that differs — the tags (workspace_item_line), which
 * apply's fixed directories print too (cmds/apply.c apply_print_deploy_receipt),
 * diff's status line (cmds/diff.c diff_status_line), and a skipped orphan's label
 * and legend (cmds/apply.c apply_print_cleanup_skips, cmds/status.c
 * status_print_workspace) — and a sentence that names both says "mode and
 * ownership", never "permissions", which is one word for two axes. STALE and
 * CLAIM_MOVED are one word: [stale] on a tag (workspace_item_line), and "changed
 * in Git" in a sentence — apply's count (cmds/apply.c cmd_apply) and skip label
 * (cmds/apply.c apply_route_label), diff's status line (cmds/diff.c
 * diff_status_line), which names a claim's axes in the act after it, this one
 * bit for both axes attributing none — and "changed in Git and on disk" where
 * the route reads both sides moved (CONFLICT, workspace_item_route): apply's
 * skip label and diff's status line, status's Conflicts header naming the way
 * out instead (cmds/status.c status_print_workspace). The one move of Git's side
 * no bit carries, the path's own profile (workspace_reassigned), is [reassigned]
 * on a tag, and beside an edit the same two say "changed on disk and reassigned",
 * whatever else of the path moved with it: a profile disabled changes nothing
 * in Git. The words are the three-way frame's: Git's side differs from what dotta
 * last saw or left at the path — the record, save the mode of a directory a run
 * could not narrow back (core/deploy.h deploy_working_mode, stated), or a first
 * look where none stands: its claim, or a blob the row's own branch held, which
 * it found disk at. Read as "a commit moved it" they are true of a move of Git's
 * alone, and not of a claim dotta never saw disk stand on, which the record cannot
 * tell apart from one Git moved once the first flush has written what the look
 * found, nor of a blob disk held when dotta first looked, which Git had moved
 * past before it, nor of an owner no host here can name, nor of what came with
 * the path's own profile, said so wherever no edit stands beside it (stated).
 * The frame's other side, a move of the user's said in a clause of its own, is
 * "locally", never "here": what a capture commits — "modified locally", "type
 * changed locally", "<axes> changed locally" (workspace_route_t) — a deletion's
 * "deleted locally" on diff's status line, and status's Undeployed legend, "gone
 * locally" (cmds/status.c status_print_workspace); "changed in Git and on disk"
 * and "changed on disk and reassigned" name both moves in one phrase, and keep it.
 *
 * A path bit names its axis — CONTENT the bytes, MODE the mode, OWNERSHIP the
 * owner and group — so a mask of them can name axes where no difference is meant:
 * the ones a look or a fix established, which the record learns (workspace_load,
 * workspace_learn), the ones an ownership event's write landed, which its record
 * takes the row's word on (core/deploy.h deploy_claims_landed, workspace_anchor),
 * and the claims Git moved past the record (workspace_claims_moved).
 */
typedef enum {
    DIVERGENCE_NONE        = 0,       /* No divergence detected */
    DIVERGENCE_CONTENT     = 1 << 0,  /* Disk is not the bytes dotta confirmed — nor the row's, where it confirmed none */
    DIVERGENCE_MODE        = 1 << 1,  /* The mode is not the claim's */
    DIVERGENCE_OWNERSHIP   = 1 << 2,  /* Owner or group is not the claim's */
    DIVERGENCE_ENCRYPTION  = 1 << 3,  /* Blob stored plaintext where the auto-encrypt policy claims the path */
    DIVERGENCE_TYPE        = 1 << 4,  /* Type changed (file/symlink/dir) */
    DIVERGENCE_STALE       = 1 << 5,  /* Git moved past what dotta last saw: its kind, or bytes it confirmed */
    DIVERGENCE_CLAIM_MOVED = 1 << 6   /* A claim Git's to bring: no record of its node holds it, or unresolvable here */
} divergence_type_t;

/**
 * Whose claim holds the squatter standing above a path, and who moved it — the
 * displaced fact, with its reach
 *
 * A directory is squatted when the view requires a directory at the path and
 * the load's look found something else standing there — a claim says so, or the
 * view's rows beneath it need one where dotta's own file or link stands — or,
 * where nothing requires one, when a link stands there that a record beneath it
 * would be looked at through. **Nothing beneath a squatter is looked at.** A
 * look there would answer for the occupant — a symlink to a directory answers
 * for the link's target, so a child would read clean, present, modified or new
 * about a tree that is not this path's; a file answers ENOTDIR, and a link to
 * nothing ENOENT, so a child would read absence caused by the squatter as the
 * user's own deletion to propagate. No such answer is the path's, and one act
 * would be read as an intent per path beneath it. So the ask comes before every
 * look the load takes (workspace_squatter_above): beneath a squatter the row or
 * the record is an item as the partition made it, DEPLOYED- or ORPHANED-shaped,
 * occupant UNKNOWN, with no path bit and nothing owed the record. Every displaced
 * active item is therefore DEPLOYED with no path bit — a file row's blob bit
 * rides, Git's and no look's — which is what lets a consumer that forgets the
 * squatter above an item do nothing rather than something wrong: the absence
 * arms are never reached beneath a squatter, so none of them needs a clause.
 *
 * Two authorities can make the claim, and they reach differently — the reach rule:
 *
 *   TRACKED / DERIVED   the view requires a directory at the path: a directory
 *   STALE / CONFLICT    row of either class claims it (core/manifest.h), or
 *                       the view's rows beneath it need one where dotta's own
 *                       file or link stands, at no row (OBSTRUCTING, the node a
 *                       landing replaces: core/deploy.h). Nothing beneath it is
 *                       looked at, a row's or a record's, nor captured — add
 *                       refuses a capture through it but where the capture's
 *                       own climb retires the claim (cmds/add.c
 *                       add_refuse_ancestry): the view's need displaces everything
 *                       beneath it. The four say whose node the squatter is and
 *                       who moved it, and so whose verb removes it: the user's
 *                       own node, one dotta keeps no record of, at a row the
 *                       profile tracks (TRACKED, apply --force) or at a rung it
 *                       only passes through (DERIVED, the named re-derivation);
 *                       or dotta's own, the node its record describes, observed
 *                       or owned, which Git moved past, at a row of either class
 *                       or at none — untouched (STALE, apply, unasked) or edited
 *                       since, or never confirmed (CONFLICT, apply --force).
 *                       The class is the squatter's own route, inherited
 *                       (workspace_item_route: KIND, KIND_DERIVED, STALE, CONFLICT)
 *                       — a node's, the consent its landing asks
 *                       (workspace_untouched) — so every screen that speaks of
 *                       a path beneath it names the squatter's verb. At a lost
 *                       blob's place (core/manifest.c manifest_layer) no
 *                       re-derivation frees a DERIVED squatter, the blob's explicit
 *                       claim naming the path: the named one re-derives nothing
 *                       there (cmds/update.c cmd_update), and the way out — the
 *                       node moved aside — is one no screen names (stated).
 *   RECORD              only a record remembers a directory there — the view
 *                       requires none — and none stands there: a record of a
 *                       directory with another kind of node in its place, or a
 *                       link at a path the load looks at — a record's with no
 *                       row beneath it, or a row's of another kind — with a record
 *                       beneath it, the link being the one node a key beneath
 *                       resolves through. The orphans beneath it, the ORPHANED
 *                       and RELEASED items, are not looked at, and nothing else
 *                       is. Noted at a record's path, it lasts only as long as
 *                       that record, which retires only with them: a run reaches
 *                       the record only with every orphan its note displaces
 *                       (core/cleanup.c cleanup_plan_build), so no later load
 *                       looks through the node at what it displaced. A view row
 *                       beneath such a path — another kind of node where a
 *                       directory record was — is read through it: no enabled
 *                       claim names the path — one that did would stand there
 *                       over the row as a blob, or lose its place to the row
 *                       and leave a directory row there (core/manifest.c
 *                       manifest_layer) — and dotta keeps no record of the node,
 *                       so it is the machine's, which the row's profile's
 *                       derivation met and claimed no rung at (core/profiles.h
 *                       profile_capture_ancestors), and the look is the row's
 *                       own. A record's memory displaces only the orphans beneath
 *                       it — never a view row, so RECORD stands on no DEPLOYED
 *                       item.
 *
 * No item looked at at its own path keeps a squatter above it, the squatter's
 * own included: the ask is of proper ancestors, so a squatter is never its own
 * answer and carries its own verdict instead — TYPE, STALE, or both (the frame
 * across kinds), or a node's OBSTRUCTING. NONE is the class where no squatter
 * stands, which no note holds: what the route and a skip read there
 * (workspace_item_route, core/deploy.h deploy_skip_t).
 *
 * Noted by the look that found the squatter (workspace_squatted_t below) — a
 * view row's class refined once, from the record, by the directory analysis that
 * took that look, and a node's from its measure, by the join's look at its record,
 * each before any look beneath (workspace.c workspace_analyze_directory,
 * workspace_look_orphan: STALE, CONFLICT) — and kept by every look it withholds,
 * on the item (workspace.c workspace_look; workspace_item_t's squatter_above),
 * which asks the same scan before it takes one (workspace_squatter_above) — so
 * the class is read where it is asked, always as its squatter's analysis left
 * it, and both halves of the fact are one function: an item that keeps one is
 * an item with nothing measured.
 *
 * The words on screen, so the sentences cannot drift apart again: the directory
 * another kind stands at is *squatted*, the path beneath it is *displaced* —
 * the tag, status's section, this class — and every sentence about such a path
 * opens "not looked at", the predicate its neighbours spell "locked", "cannot
 * be read" and "could not be verified". The two that name the squatter say "beneath
 * a squatted directory" (cmds/diff.c diff_status_line, cmds/status.c
 * status_print_workspace's legend line for a displaced orphan), and where the
 * squatter is dotta's own copy the first adds its state in the squatter's own
 * words — "changed in Git", "changed in Git and on disk", the second of another
 * profile's copy too, whose own line says "changed on disk and reassigned": the
 * class is the route's, and names no profile (stated); the Displaced paths header,
 * where the word is grounded, spells the squatter out instead; and apply's label
 * for a row beneath a squatter it skipped names the squatter by its path, "not
 * looked at, beneath <dir>", the squatter's own line listed above it (cmds/apply.c
 * apply_print_deploy_skips). A landing's reason is no such sentence: it names
 * the way, never the look, and apply's ANCESTOR says the squatter "is not a
 * directory" — the one line that names it where the run gives the squatter no fate.
 *
 * Readers of the class, each through the squatter an item keeps (workspace_item_t's
 * squatter_above, whose paragraph names the readers of its presence):
 * workspace_item_route, the four routes; core/deploy.c deploy_reach, the node a
 * row lies beneath where the class is a node's; cmds/update.c cmd_update (the
 * named derivation's leaves, climbed beneath the user's squatter at a rung alone,
 * the one squatter the climb's retire answers for — but at a lost blob's place);
 * and core/deploy.c check_ancestry, which copies the class onto the skip of a
 * row whose squatter the run gives no fate, for cmds/apply.c
 * apply_print_deploy_skips to part its remedy on, so apply's remedy and status's
 * section read one class for one squatter.
 */
typedef enum {
    WORKSPACE_DISPLACED_NONE = 0,  /* No squatter stands above: no note's class */
    WORKSPACE_DISPLACED_TRACKED,   /* Beneath the user's squatter a tracked row claims */
    WORKSPACE_DISPLACED_DERIVED,   /* Beneath the user's squatter an ancestor claim holds */
    WORKSPACE_DISPLACED_STALE,     /* Beneath dotta's own copy Git moved past, untouched */
    WORKSPACE_DISPLACED_CONFLICT,  /* Beneath dotta's own copy Git moved past, edited or never confirmed */
    WORKSPACE_DISPLACED_RECORD     /* Beneath a squatter only a record remembers — orphans alone */
} workspace_displaced_t;

/**
 * A squatted directory, and whose claim holds it
 *
 * A directory belongs at the path and the load's look found another kind standing
 * there (workspace_displaced_t: the words, and the reach the claim's class
 * decides). One producer for both authorities of the reach rule: the look that
 * found the squatter (workspace.c workspace_look), over a view directory row
 * whose class names the claim, over dotta's own file or link at no row whose
 * own kind stands where the view's rows beneath it need a directory, over a
 * directory record no row stands at that another kind of node stands in the place
 * of, or over any path it looks at — a record's or a row's — where a link stands
 * with an orphan beneath it, noted where it was found, so the claim is the
 * producer's and is never re-derived: a view row's is refined once by the directory
 * analysis that took the look, and a node's by the measure the join takes of
 * it, each before any look beneath — dotta's own copy Git moved past, untouched
 * or not (workspace.c workspace_analyze_directory, workspace_look_orphan) — and
 * kept by every item it reaches, the outermost where two reach one
 * (workspace_item_t's squatter_above), its class read through it; a caller holding
 * an item is lent the orphans the note at its path displaces
 * (workspace_displaced_orphans).
 *
 * Both classes of directory row qualify: what matters is that some claim says a
 * directory belongs at the path, not whether the profile tracks the directory
 * itself (core/manifest.h). A path no enabled claim names and no record of dotta's
 * stands for is never noted, by design — a symlinked configuration directory of
 * the user's own arrangement is the user's, and deploy writes through it, cleanup
 * prunes through it, and update captures through it, all correctly. That case
 * survives the ancestry being claimed because the capture rule authors nothing
 * for a component that is not a real directory when the chain is walked: a
 * directory the user had already symlinked never becomes a claim in the first
 * place.
 *
 * The workspace's own list element, lent: the list is one arena block, sized by
 * the partition for every item that could note one and never grown, so a pointer
 * to an element is valid for the workspace's lifetime — which is what lets an
 * item keep one. The path is the row's or the record's (borrowed); `len` is its
 * strlen, hoisted for the scan — and, the squatted directory being a proper
 * ancestor of every path it reaches, the byte length of the prefix each of those
 * paths opens with.
 */
typedef struct {
    const char *filesystem_path;  /* The row's or the record's (borrowed) */
    size_t len;                   /* strlen(filesystem_path): the prefix of every path beneath it */
    workspace_displaced_t claim;  /* A row's class or a node's, TRACKED to CONFLICT; RECORD, a record's */
} workspace_squatted_t;

/**
 * The rule of the namespace a relocated claim lands in — the class of a relocation
 *
 * A relocation is an orphan whose own claim the view reads its profile holding
 * at another path, standing there or not: the record's (profile, storage path)
 * pair found the profile's row of the record's kind, which projects elsewhere
 * (workspace_analyze_orphans). What becomes of the copy left behind turns on
 * one question — did the user move the claim, or did the ground move under it —
 * and the answer is the mounting rule of the namespace the claim is named in
 * (infra/label.h), not the place either side stands at, nor what precedence stands
 * at the new one:
 *
 *   SHARED    home/ and root/ mount where the machine says — the invoker's HOME
 *             and `/`. Neither is anyone's to re-target, so a claim that moved
 *             under one moved because the machine's own HOME did. root/'s
 *             projection is a constant and never relocates at all; it is named
 *             here because the rule is the namespace's and the switch is
 *             exhaustive.
 *   BOUND     custom/ mounts at the target this machine binds for the profile —
 *             the user's word, and re-bound by the user's word alone.
 *
 * A fact of the placement, not an assertion about who moved the file: the program
 * read the record and the view, never the actor. NONE on every item that is not
 * a relocation — an orphan whose profile holds its name at no other path, and
 * every state but ORPHANED (the arms that release a copy or skip it decide before
 * the read, the one release after it — a directory's, by what it holds — sets
 * NONE again, and a DEPLOYED item's claim is at its own path). Two names a profile
 * holds read NONE all the same, being in none of its rows: one its settle did
 * not keep at its new path, the move landing two of its names there, and a second
 * chain through one path. Under a moved home their copies go as any orphan's,
 * unskipped — clean ones, which the next apply under the real home lands again.
 *
 * Assigned once, by the orphan analysis where it reads the relocation (workspace.c
 * workspace_analyze_orphans), off the label (workspace_label_relocation below);
 * the row it finds there is not kept, so an orphan item carries no row. Trusted
 * downstream, as the displaced class is. Readers: cleanup's two verdicts, which
 * skip a SHARED relocation unless --force and prune a BOUND one — the reason is
 * cleanup's and lives there (core/cleanup.h) — and the three screens that ask
 * only whether there is a relocation at all: the [relocated] tag
 * (workspace_item_line), apply's prune split, status's [relocated] legend line.
 * The presence question is this field against NONE at every one of them.
 */
typedef enum {
    WORKSPACE_RELOCATION_NONE = 0,  /* Not a relocation */
    WORKSPACE_RELOCATION_SHARED,    /* home/, root/ — the machine places the root */
    WORKSPACE_RELOCATION_BOUND      /* custom/ — the profile's binding places it */
} workspace_relocation_t;

/**
 * The class a relocated claim's namespace gives it — the label alone
 *
 * The rule of workspace_relocation_t, read once: home/ and root/ are SHARED,
 * custom/ is BOUND. Readers: core/workspace.c workspace_analyze_orphans (the
 * relocation read). A reader not on this list is a bug.
 */
static inline workspace_relocation_t workspace_label_relocation(label_t label) {
    switch (label) {
        case LABEL_HOME:
        case LABEL_ROOT:   return WORKSPACE_RELOCATION_SHARED;
        case LABEL_CUSTOM: return WORKSPACE_RELOCATION_BOUND;
    }

    CHECK_ARG(false, "a label no enumerator names");
}

/**
 * Why a look failed, by whose remedy it is — NONE where none did
 *
 * One field, two questions. Against NONE it answers the verb's: no verb resolves
 * an item a look failed at — apply skips it, update skips it, cleanup skips the
 * orphan — and every engine asks it so. Its class answers the user's, what do I
 * do, and the things that can make a look fail have three different answers to
 * that: a missing key, a permission, and a list of one-offs no key or privilege
 * settles. One remedy over all three is how a locked path came to be told to
 * fix its permissions.
 *
 * The fault is that partition, read off the root error's code at the one moment
 * a look holds it — lstat's errno at the join's look (core/workspace.c
 * workspace_look), a read's or a probe's error where an analysis made it;
 * crypto/keymgr.h's "The codes" is the producer's half of the contract, and
 * sys/filesystem's errno the other:
 *
 *   LOCKED       ERR_LOCKED: the run holds no usable master — none in reach,
 *                none read, none that opens this repository — or the feature is
 *                off over a sealed blob. One key settles every such row at once,
 *                with the switch turned on first where it is off: which of the
 *                two a run is, the configuration says (config->encryption_enabled
 *                — no keymgr is made with it off), so the remedy's printers read
 *                it and the class stays one.
 *   UNREADABLE   ERR_PERMISSION: the bits refused the read to the identity the
 *                run held (EACCES) — the invoker, or root as well where the run
 *                holds it and a policy denies root too (a MAC rule, an export
 *                that squashes root). Root is offered, never promised.
 *   UNVERIFIED   anything else: a foreign epoch, a cipher version this build does
 *                not read, a Git object that would not load, an I/O error, a
 *                probe that could not answer. Dotta names no remedy for these,
 *                because there is no one remedy to name, and no verb that lists
 *                such a path can print its cause (below).
 *
 * The class is the whole of what the item carries. The mechanism's own sentence
 * stays in the error the analysis dropped, and a verb that raises the refusal
 * itself prints it — "dotta show" and "dotta export" reading Git's side, add's
 * and update's captures reading disk's: a report is a list of paths and their
 * state, and every block in cmds/ says the class in its own fixed words, and
 * the remedy where the class has one, never quoting a line another layer wrote.
 *
 * Only DEPLOYED (both kinds), ORPHANED, OVERRIDDEN and OBSTRUCTING items can
 * carry one, and UNSCANNED always does — RELEASED is born of answers, never of
 * a failed look (the record's ownership and its profile's history's, each of
 * which may release a copy its look failed at and so clears the fault that look
 * wrote, a look that found another kind, the entry's compare, which a look that
 * failed leaves unasked, and which writes its release whole over a node the join
 * measured, and what a directory holds, read only where its measure found it
 * readable), and UNDEPLOYED, DELETED and UNTRACKED of looks that answered. And
 * only a file row can be LOCKED: a directory seals no content, so every fault
 * it can carry comes from an errno, and the scan reads no content at all.
 *
 * The words on screen: a tag says the class on every arm (workspace_item_line),
 * and a sentence says it "locked", "cannot be read" or "could not be verified"
 * — diff's status line (cmds/diff.c diff_status_line), and the header of a commit's
 * row whose look or read failed (diff_print_view) — where apply's label says
 * "locked", "unreadable" or "cannot verify" (cmds/apply.c apply_fault_label).
 * Status's legends, beneath Unverifiable paths and Orphaned paths (cmds/status.c
 * status_print_workspace), name the remedy alone. Update says no class: its summary
 * counts every failed look at a row under status's Unverifiable paths, whose
 * rows each carry their own (cmds/update.c update_print_skipped). The remedy is
 * the class's:
 *   LOCKED       the key, 'dotta key set', the switch first where encryption is
 *                off — status's legends, apply's key closers
 *   UNREADABLE   root, offered and never promised, to a run that holds none
 *                (sys/identity.h): "run under sudo to <its act>" on status's
 *                legends, "sudo may lift it" in its help (cmds/status.c
 *                spec_status), and "Run under sudo to <its act> them" closing
 *                apply's two skip blocks
 *   UNVERIFIED   none: status's Unverifiable paths header says what apply and
 *                update do with it, they skip it, as its Orphaned paths legend
 *                does of an orphan
 *
 * Readers — the engines, which ask it against NONE: workspace_item_route (the
 * UNVERIFIABLE arm), workspace_untouched, the orphan analysis's directory pass
 * (core/workspace.c workspace_analyze_orphans), core/cleanup.c cleanup_skip_reason
 * and cleanup_verdict, core/deploy.c deploy_needs_work and deploy_preflight;
 * and the screens: workspace_item_line (the tag — [locked] / [unreadable] /
 * [unverified], the same word on every arm — and the line's magenta beside it),
 * cmds/status.c status_print_summary (the workspace's line) and
 * status_print_workspace (Unverifiable's legend and Orphaned paths'), cmds/apply.c
 * apply_fault_label, apply_consent_label and the sudo and key closers of
 * apply_print_deploy_skips and apply_print_cleanup_skips, and cmds/diff.c's status
 * line (diff_status_line), its header for a commit's row whose look or read failed
 * (diff_print_view, classed by workspace_code_fault below), and the row --raw
 * has no patch for, said on stderr in its status line's words (diff_write_item).
 * A reader not on this list is a bug.
 */
typedef enum {
    WORKSPACE_FAULT_NONE = 0,     /* The look succeeded */
    WORKSPACE_FAULT_LOCKED,       /* No usable key this run — one key settles them all */
    WORKSPACE_FAULT_UNREADABLE,   /* Refused by permissions — sudo may lift it */
    WORKSPACE_FAULT_UNVERIFIED    /* Anything else — no remedy dotta can name */
} workspace_fault_t;

/**
 * Class a failed look by whose remedy it is
 *
 * The code, and nothing else: ERR_LOCKED is the run's key, ERR_PERMISSION the
 * run's identity — sudo the remedy offered, never promised — and every other a
 * refusal dotta cannot name one remedy for. The code is the root's (base/error.h
 * error_code): the layers above it added the subject the row already names, and
 * the producer chose it (crypto/keymgr.h, "The codes"). This is the one reader
 * of the two classes base/error.h "Codes" fixes for every producer, so every
 * code is named here, and a new one is classed by hand rather than folded into
 * the rest unasked.
 *
 * Readers: the load's folds — core/workspace.c workspace_look, workspace_measure
 * and workspace_scan, where they hold an errno, and workspace_error_fault, where
 * they hold an error — and cmds/diff.c diff_print_view, the row of a commit whose
 * look or read failed, which no load carries. A reader not on this list is a bug.
 *
 * @param code The failed look's code, never OK
 * @return Its class, never WORKSPACE_FAULT_NONE
 */
workspace_fault_t workspace_code_fault(error_code_t code);

/**
 * One path the workspace knows — a row of the view, a record the view lacks, or
 * an item of the scan's — with the load's look at it, the verdict over that look,
 * and the confirmation the record is owed
 *
 * One per active path and one per orphan record, made at the partition before
 * anything is looked at, with the record at its path paired onto it there; an
 * item of the scan's is one more, made with neither source, as one of its two
 * answers — a discovery, or a place it could not look (UNSCANNED). Items can be
 * files (PATH_KIND_FILE: content, claimed by a profile's tree) or directories
 * (PATH_KIND_DIRECTORY: metadata only, claimed by a profile's metadata.json,
 * planned and converged by core/deploy on apply's behalf). Arena-allocated and
 * never moved, so an item's address is stable for the workspace's lifetime —
 * the diverged items, deploy's and cleanup's buckets, the fates and apply's
 * collections hold items across phases by construction.
 *
 * The fields are grouped by their writer:
 *   the sources, the identity   the partition, once; the writers point `record`
 *                               at each record they write (the load's flush,
 *                               workspace_anchor, workspace_learn)
 *   the look                    workspace.c workspace_look, once per item a looker
 *                               reaches — and one retraction: the file analysis
 *                               sets the occupant to absence when its read met
 *                               ENOENT against a look that said a file stood
 *                               there, so the item and the index say one thing
 *   the verdict                 its kind's analysis, at the arm that decides it
 *                               — and a node's measure, dotta's file or link
 *                               above a row, the join's (workspace.c
 *                               workspace_look_orphan), its state the orphan
 *                               analysis's — save the fault where the look's
 *                               own lstat failed, which the look classes
 *                               (workspace.c workspace_look) and no analysis
 *                               classes again; and the bases' ask (workspace.c
 *                               workspace_ask_bases), which makes a content the
 *                               join noted over no base STALE where the row's
 *                               own branch held it at its name, and sets the
 *                               content it found either way
 *   the confirmation            its kind's analysis, beside the verdict, and the
 *                               bases' ask, which completes each content the
 *                               join noted over no base, or drops it where no
 *                               answer can be kept; the flush clears it once
 *                               the store holds it
 *
 * The occupant is the load's one look at the disk, carried as the sys layer names
 * it rather than folded to a presence bit: what the lstat found at the path —
 * the link itself, never its target. FS_OCCUPANT_NONE is absence;
 * FS_OCCUPANT_UNKNOWN is a path the load could not stat, or by the displaced
 * rule did not, or has not yet — the partition makes every item so, a look nobody
 * took — and assumes present either way (absence is never inferred from a failure
 * to look, and never from a look not taken). What it means is said beside it:
 * the fault where a look failed, the squatter above where none was taken, and
 * on a released record neither — letting a copy go needs no measurement. No reader
 * is lent an orphan the load did not analyze, whatever its look: the diverged
 * items (workspace_diverged) and workspace_find lend an orphan only where the
 * load analyzed the orphans. Presence is therefore `occupant != FS_OCCUPANT_NONE`
 * — the workspace's rule, and cleanup's; deploy judges by the stricter one
 * (deploy_occupant_present: UNKNOWN is not present, since deploy judges nothing
 * it could not see), and a new consumer picks one of the two and says which.
 * The divergence bits are the verdict over that look (DIVERGENCE_TYPE: the occupant
 * is not the row's or the record's kind); every consumer that once re-probed
 * the path to learn its type reads this field instead, so status, deploy and
 * cleanup cannot see three different occupants at one path. And where a look
 * failed outright, whose remedy that is: the fault (workspace_fault_t), NONE on
 * every item the analysis could verify.
 *
 * `st` is the look's stat, meaningful for a present occupant alone; where the
 * lstat failed, its errno is classed into the fault at the look and kept nowhere
 * (workspace.c workspace_look). The whole struct stat, because state_stat_matches,
 * content_compare_blob_to_disk and workspace_compare_ownership, which the analyses
 * hand it to, each take one, the entries index and the scan's roots read its
 * identity, deploy reads its owner where it would converge a directory in place
 * (core/deploy.c deploy_preflight's fix arm, through holdable), apply's FOREIGN
 * sentence says whose it is (cmds/apply.c apply_print_deploy_skips), and diff's
 * kind line what stands, off its type bits (cmds/diff.c diff_print_item) — where
 * a narrowed look would have to synthesize one back for each. A scan item's is
 * the scan's own lstat, where it answered.
 *
 * The identity is the source's strings, lent read-only: the row's for an active
 * item, the record's for an orphan, a scan item's own copies (profile: the view's
 * profile list's). A discovery's kind is FILE: the scan offers regular files
 * and symlinks alone (workspace.c workspace_analyze_untracked), which status's
 * New files label reads. An unscanned place's is its look's: a directory where
 * the walk could not look beneath one, a file otherwise.
 *
 * `base_oid`, `disk_oid`, `head` and `stat` are what the verdict found disk to
 * be and how far each side was read for it, in the record's own columns for them
 * (core/state.h state_record_t): a base — the blob, and what stands behind disk
 * being that blob — or, where none stands, the entry disk's bytes are, with the
 * triple behind them and the head their branch's history was read to. A base is
 * set where the content verdict found disk to be the row's pair (workspace.c
 * workspace_analyze_file) — the row's blob, under the base's own stat where the
 * fast path stood on it, or under the look's triple distilled from `st` where
 * the slow path read — and where the bases' ask found disk at a blob the row's
 * own branch held at its name (workspace.c workspace_ask_bases), under the triple
 * distilled beside its read; an entry where that ask found the branch holding
 * none of it, its history read to the view's head. The head stands beside that
 * entry, and on an owned file orphan whose departure is a deletion (`departure`
 * below): the head this load read the history to, finding nothing that changes
 * the record. Zero and UNSET on every other item. The row's content is on disk
 * whatever the record says, so its pair is set whatever the record. Two writers
 * carry them into the record: the flush (workspace.c workspace_flush), by a
 * learning of the content, which writes all four whole (workspace.c
 * workspace_learning), or an orphan's head alone; and apply's ownership events
 * over the clean rows (cmds/apply.c cmd_apply), which write the stat beside the
 * row's blob, the item's own on a clean row, and so also reach a record the load
 * could confirm nothing onto — one dotta owns, bound to another row. The content
 * is named beside the stat, so the stat means one thing, what stands behind the
 * content beside it, and never which content that is.
 *
 * The confirmation is the load's own: what the analyses established that the
 * record lacks, by axis, for the load's flush to write (workspace_load) and nothing
 * else to read — save the bases' ask, which completes the content's notes over
 * no base: the content (DIVERGENCE_CONTENT) where the look found disk to be the
 * row's pair and the record can take it, written with `base_oid` and `stat` —
 * no record, or one of another kind, whose place the row's first observation
 * takes where this host can name the look's owner and group (workspace.c
 * workspace_flush, which drops it otherwise), or one of the row's kind but the
 * one an acknowledgement owes the row (workspace_unacknowledged), the learning
 * writing the row's binding with the content (workspace.c workspace_analyze_file,
 * workspace_learning); the content too where the look found the row's own content
 * standing with no byte read — a stat standing over the row's very blob, the
 * row's directory — onto one dotta never owned bound to another row
 * (workspace_unlearned), its own content riding and the row's binding the whole
 * of what it lacks (workspace.c workspace_analyze_file,
 * workspace_analyze_directory); the content too where, over no base, the look
 * found disk's bytes none of the row's — no record, or one of the row's kind,
 * which confirmed none and was never owned — the record owed the bytes' answer,
 * which the bases' ask completes before anything reads it, or drops where no
 * answer can be kept (workspace.c workspace_ask_bases); and each claim of Git's
 * that the look found disk already standing on (DIVERGENCE_MODE,
 * DIVERGENCE_OWNERSHIP) — one Git moved past the record of this node, or, over
 * no record of this node, each axis it stands on (workspace.c
 * workspace_analyze_claim). The flush clears it once the store holds what the
 * item learned, so no command reads it: NONE on every item a load lends but where
 * a flush that took its own transaction was refused, or the item's arm wrote
 * nothing — a gone node's record whose place no observation takes, a node whose
 * owner or group this host cannot name — and on orphans and the scan's items
 * always.
 *
 * `record` is the record at the path as the load read it, then as each writer
 * wrote it — published, and never edited: a writer builds the record its write
 * makes before the statement, and points the item at it once the store holds it
 * (the header's writers). It is const so a reader holding the item cannot write
 * the record, and no writer casts one: the item alone is cast, where a writer
 * lent it const moves its pointer (workspace_anchor, workspace_learn), which is
 * defined because no item is an object defined const — every item is the arena's.
 * So a pointer a reader took before a write keeps the load's values, and a record's
 * strings are never freed before the arena (apply's reassignment_t, its from).
 *
 * `departure` is what an owned file orphan's profile's history says of its name
 * (core/profiles.h profile_departure_t): the reason its verdict is what it is,
 * asked once a profile between the orphan analysis's two loops (workspace.c
 * workspace_ask_departures) and borrowed, as `row` and `record` are. A deletion
 * read on from the record's head may have met no removal, and no reader of an
 * item's departure reads one. NULL on every other item, and on an owned file
 * orphan whose disabled profile's head would not read: no history answered it.
 * Readers: the orphan analysis's second loop, which decides the verdict by it
 * (workspace.c workspace_analyze_orphans), the line that says it
 * (workspace_item_line's metadata), and apply's prune split, which counts the
 * deletions (cmds/apply.c apply_print_cleanup_preview). A reader not on this
 * list is a bug.
 *
 * `squatter_above` is the squatted directory that withheld the look
 * (workspace_squatted_t): the outermost note above the path that reaches the
 * item — what the view requires, for a row's item and an orphan's, and a record's
 * memory too, for an orphan's alone (the reach rule, workspace_displaced_t).
 * Kept by the look, which asks for it before it takes one (workspace.c
 * workspace_look), and borrowed from the load's own notes, which never move.
 * NULL on every item looked at at its own path, the squatter's own among them,
 * and on every item the scan makes. Its claim is read where it is asked, never
 * copied, so a class the squatter's analysis refines after the note is made is
 * read as refined. It lends a path, a length and a class, never an item, so no
 * reader is lent through it an orphan the load did not analyze (workspace_find).
 * Fate-blind: whether this run converges the squatter is deploy's question, asked
 * of its own fates against this answer (core/deploy.c check_ancestry). Readers
 * of its presence — nothing at the path was looked at: the three analyses, which
 * take no verdict beneath it (workspace.c workspace_analyze_file,
 * workspace_analyze_directory, workspace_analyze_orphans); the line's [displaced]
 * (workspace_item_line); core/deploy.c deploy_needs_work, and deploy_plan_build's
 * --skip-existing test; core/cleanup.c cleanup_verdict and cleanup_emptied; and
 * cmds/status.c status_print_workspace's key for a displaced orphan. Readers of
 * the squatter itself: workspace_item_route, its class (workspace_displaced_t);
 * core/deploy.c deploy_reach, its path, where its class is a node's;
 * check_ancestry, all three — the path, to find the fate this run gave the squatted
 * directory's row, the length, to name it on the skip of a row it holds
 * (core/deploy.h deploy_skip_t), and the claim, for the remedy where the run
 * gave that row no fate; cmds/update.c cmd_update, its class and its path, above
 * a named leaf the user's squatter displaces; and workspace_displaced_orphans,
 * which reads the block's first orphan's against the note at an item's own path.
 * A reader not on this list is a bug.
 *
 * `blob_above` is the view's blob row standing above an overridden copy
 * (core/manifest.h manifest_blob_above): the answer the orphan analysis decides
 * the copy's state by (workspace.c workspace_analyze_orphans), kept as `departure`
 * is and borrowed from the view, as `row` is. Set where the state is OVERRIDDEN,
 * and only there: an orphan the ladder decides before that arm keeps NULL whatever
 * stands above its path — an absent copy beneath a blob is a reclaim — and none
 * stands beside a departure, an overridden copy being decided before any history
 * is asked. Readers: the line, which keeps its profile beside the copy's
 * (workspace_item_line's other), and cmds/status.c status_print_workspace's
 * Overridden copies, whose rows name the blob whole. A reader not on this list
 * is a bug.
 *
 * `squatter_above` and `blob_above` are the item's two relations to another path,
 * and one shape: a borrowed pointer to that path's own product, written by the
 * one pass that held both ends — the look, the orphan analysis — and NULL on
 * every other item. A third relation takes this shape, or says why not.
 */
typedef struct {
    /* The join's sources — borrowed for the workspace's lifetime */
    const manifest_row_t *row;           /* The view's claim; NULL on an orphan and a scan item */
    const state_record_t *record;        /* The record at the path, or NULL; the writers' alone */

    /* The identity — the source's strings, read-only */
    const char *filesystem_path;         /* Target path on filesystem */
    const char *storage_path;            /* Path in profile, e.g., home/.bashrc */
    const char *profile;                 /* The profile it is from (a scan item: the one it is in) */
    path_kind_t item_kind;               /* The identity source's kind (a scan item: its look's) */

    /* The look, taken once (workspace_look) */
    fs_occupant_t occupant;              /* What the lstat found; UNKNOWN where none was taken or it failed */
    const workspace_squatted_t *squatter_above; /* The squatted directory that withheld the look, or NULL */
    struct stat st;                      /* The look's stat, meaningful for a present occupant alone */

    /* The verdict — its kind's analysis's */
    workspace_state_t state;             /* Where the item exists (deployed/undeployed/etc.) */
    divergence_type_t divergence;        /* What's wrong with it (bit flags, can combine) */
    workspace_fault_t fault;             /* Whose remedy the failed look is; NONE where none failed */
    workspace_relocation_t relocation;   /* The rule of a relocated claim's namespace, or NONE */
    const profile_departure_t *departure; /* An owned file orphan's history's answer, or NULL */
    const manifest_row_t *blob_above;    /* The blob an overridden copy stands beneath, or NULL */
    git_oid base_oid;                    /* The base the verdict found disk at: the row's, or a blob its branch held */
    git_oid disk_oid;                    /* Or the entry disk's bytes are, where no base stands */
    git_oid head;                        /* The head the history was read to, the record unchanged by it; or zero */
    state_stat_t stat;                   /* The triple behind base_oid or disk_oid; UNSET where neither is set */

    /* The confirmation — its kind's analysis's; the flush clears it once the store holds it */
    divergence_type_t confirmation;      /* The axes the look established that the record lacks */
} workspace_item_t;

/**
 * The node a type stands as — the kind, in the ladder's division
 *
 * A regular file for either blob mode, a link, a directory: as finely as
 * infra/compare.h's ladder tells one from another — compare.c tests S_ISLNK for
 * a link and S_ISREG for either blob mode, and never the executable bit — so
 * FILE and EXECUTABLE are one kind, their difference the mode axis's. A directory
 * is the third kind. Named in the look's words because a kind is what a look
 * can tell apart: two types are one kind iff they stand as one occupant, and a
 * look finds a type's node iff it found this occupant. No type stands as an
 * absence, as a look failed or not taken, or as a FIFO, a socket or a device
 * (FS_OCCUPANT_NONE, FS_OCCUPANT_UNKNOWN, FS_OCCUPANT_OTHER).
 *
 * The record keeps the node it describes in the same words (core/state.h
 * state_record_t's kind), so a row and the record at its path are of one kind
 * iff this answers the record's — the ladder's first rung, asked of a record,
 * which no reader asks any other way. A record of another kind than its row
 * describes another node — the one the view moved past (workspace_stale below)
 * — so it is none of the row's: no bytes the row's are measured against
 * (workspace_compare_confirmed below answers it at the kind), no base for its
 * claim (workspace_claims_moved below), no record a learning is written onto
 * (core/workspace.c workspace_flush), no record an acknowledgement or a learning
 * moves onto the row (workspace_unacknowledged, workspace_unlearned below), and
 * no witness to its deletion (classify_absent). Whether that node still stands
 * is a look's to say. While it does, the row's deployment replaces dotta's own
 * node there, which is a reassignment (workspace_reassigned below); where the
 * look found the row's own kind in its place, that node is gone, and the load's
 * flush writes the row's first observation over the record wherever no verdict
 * reads it — a directory row's always, a file row's where the load learned the
 * row's content (workspace_load) — which apply adopts, a file's, as it adopts a
 * path with no record (cmds/apply.c cmd_apply's adoption); save where this host
 * has no name for the look's owner or group, which no observation spells, and
 * the gone node's record stays.
 *
 * The same division one layer down, over a stat: infra/compare.c mode_stands,
 * under a git filemode, and core/state.h state_stat_matches, under the record's
 * kind. core/workspace.c workspace_claim_stands asks a coarser question of its
 * own: a directory or not.
 *
 * Readers: the rung's, named above; workspace_observation (the kind a row's record
 * is born with); workspace_unconfirmed below (the kind a kept answer was asked
 * under); core/workspace.c workspace_flush (the observation, owed only where
 * the row's own kind stands, either kind of row, over no record or one of another
 * kind, and the learning, written onto a record of the row's kind alone),
 * workspace_analyze_file (the ladder's first rung, off the look before any read;
 * its content note asks the kind through workspace_unacknowledged, a record of
 * another kind taking the content through the observation written in its place,
 * where one is) and workspace_analyze_claim (the record of this node, whose claim
 * the row's is measured from — every axis unreconciled where none stands);
 * core/deploy.c occupant_conflicts (what stands at a planned path, against the
 * node its row lands); cmds/diff.c diff_print_item (another kind standing at a
 * row of either kind, drawn by both kinds off the load's look, no blob read)
 * and diff_print_view (the kind rung, off the look a commit's row takes before
 * its blob is read), and their twins under --raw, diff_write_item and
 * diff_write_view. A reader not on this list is a bug.
 */
static inline fs_occupant_t workspace_type_occupant(path_type_t type) {
    switch (type) {
        case PATH_TYPE_FILE:
        case PATH_TYPE_EXECUTABLE: return FS_OCCUPANT_REGULAR;
        case PATH_TYPE_SYMLINK:    return FS_OCCUPANT_SYMLINK;
        case PATH_TYPE_DIRECTORY:  return FS_OCCUPANT_DIRECTORY;
    }

    CHECK_ARG(false, "a path type no enumerator names");
}

/**
 * The row's content against the pair the record confirmed — a verdict from no look
 *
 * infra/compare.h's ladder asked of the record's confirmation instead of a disk
 * copy: the kind, then the bytes. It answers in that module's words, minus the
 * one only a read can reach — nothing is opened here, so no absence can be met.
 *
 * The kind rung is what keeps one object from standing for two contents: Git
 * hashes a link's target exactly as it hashes a file's bytes, so a single id
 * sits behind both and means a different thing under each. A row and a record
 * are one kind iff the row's type stands as the record's node
 * (workspace_type_occupant above, which says what another kind means); a directory
 * claims no content at all, so a blob row and a directory record are never one
 * another's, whatever their (zero) blobs say.
 *
 * Asked of a base alone (workspace_base below): a record that confirmed no bytes
 * holds no pair — its zero base is no one's bytes — and its kind is asked of
 * the record directly (workspace_stale below).
 *
 * Readers: core/workspace.c workspace_analyze_file's base fast path, which reaches
 * its row-against-disk verdict through this one — a live look standing behind
 * the pair's stat means disk IS the pair, so what the row is to the pair is what
 * it is to disk — workspace_stale below, the boolean reading of it, and cmds/diff.c
 * diff_vouched, the same fast path asked of a commit's row. A reader not on this
 * list is a bug.
 *
 * Not this: core/workspace.c workspace_compare_base's stat — the second question's
 * and an orphan's — whose reference IS the record's pair. Nothing stands on the
 * other side there, so a stat that matches is CMP_EQUAL by identity and no
 * comparison is owed.
 */
static inline compare_result_t workspace_compare_confirmed(
    const manifest_row_t *row, const state_record_t *record
) {
    if (record->kind != workspace_type_occupant(row->type)) {
        return CMP_TYPE_DIFF;
    }

    return git_oid_equal(&record->base_oid, &row->blob_oid) ? CMP_EQUAL : CMP_DIFFERENT;
}

/**
 * A pending reassignment: the record dotta owns names a profile the row does
 * not, and describes the node the row's deployment takes over
 *
 * The join over its two subjects — a view row and the record at its path — and
 * what stands at that path, since a record describes a node and only a look says
 * whether one stands: an item-shaped caller passes item->row, item->record and
 * item->occupant, the load's look; a fate-shaped caller, holding a deploy verdict,
 * passes the verdict's occupant instead, what the run will find at the path
 * (core/deploy.h deploy_verdict_t) — nothing, for a row planned absent, whose
 * item holds a look the run does not stand on. NULL on either side is no
 * reassignment: an orphan item carries no row, and a path dotta has no record
 * of has no owner to reassign it from.
 *
 * The record's kind decides what the look is asked (the ladder's first rung,
 * workspace_type_occupant above). Of the row's kind, the record is the row's
 * own node's history, and the reassignment stands whatever the look found: a
 * copy the user edited, replaced or deleted is still the one the record names,
 * and the write that answers the row re-stamps the record under it. Neither a
 * deletion of that copy nor an edit of it is one of the row's file: the absence
 * reads UNDEPLOYED, apply's to land (core/workspace.c classify_absent), and the
 * edit CONFLICT, --force's to settle either way (workspace_item_route). Of another
 * kind, it is another node's — a link where the row claims a file, a file where
 * it claims a directory — reassigned only while that node stands: the row's
 * deployment then replaces dotta's own node, and the replacement is the
 * acknowledgement, the line a same-kind reassignment reads. A look that found
 * anything else found that node gone — the row's own kind in its place, another
 * node, or nothing — and there is nothing to reassign: the path reads as one
 * the record does not name, and where the row's own kind stands the load's flush
 * observes it in the record's place where this host can name its owner and group
 * (workspace_load), a clean file adopted either way (cmds/apply.c cmd_apply).
 * No look — withheld beneath a squatter, or failed (FS_OCCUPANT_UNKNOWN) —
 * disproves nothing, and the reassignment stands: absence is never inferred from
 * a failure to look.
 *
 * Reads the LIVE record when handed the item's — after apply acknowledges
 * (workspace_anchor points the item at a record under the row's profile) the
 * same read of the item honestly answers false, so a consumer that wants the
 * load-time fact reads before the run's ownership events, or off the record the
 * load read, which they replace and never write (each of apply's writers reads
 * before its own).
 *
 * Only an owned record qualifies: an observed or confirmed record dotta never
 * deployed names the row a load last learned its content under, or first saw
 * the path under, never a deployer (workspace_unlearned below), and apply adopts
 * such a path rather than acknowledging it.
 *
 * Both kinds — and of a directory's two classes, the tracked one alone. A
 * reassignment is a question about tracking the path, which core/manifest.h asks
 * of tracked claims alone: a derived ancestor claim carries no intent to
 * acknowledge, deploy's plan drops such a row before scope and the directory
 * analysis stops at the same line, so nothing would ever discharge one. The clause
 * lives in the rule and not at the callers because most callers stand inside a
 * loop that has already settled the row's kind and class, and the ones that do
 * not cannot see that they need it. manifest_is_derived is that clause entire:
 * a file row's `tracked` is a don't-care, and the kind gates the read inside
 * the predicate.
 *
 * Orphans: false by construction — an orphan item carries no row, so no reader
 * needs an orphan guard.
 *
 * Readers: the route table, with the item's — a conflict beside an edit, and
 * alone the reassignment, for which the diverged items list a clean row
 * (core/workspace.c workspace_list) — and the line's DEPLOYED and UNDEPLOYED
 * arms (workspace_item_line), with the item's; the words of that conflict, apply's
 * label and the rows that name both profiles (cmds/apply.c apply_route_label,
 * apply_print_deploy_skips) and diff's line, beside its "acknowledged by apply"
 * of one alone (cmds/diff.c diff_status_line), with the item's; apply's two
 * acknowledgement loops — the writers that move the record onto the row's profile
 * — with the item's, and its pending reassignments off the verdicts and its record
 * phase, with the verdict's (cmds/apply.c cmd_apply, apply_write_record). A
 * record's WRITER asks the whole binding — profile and storage path both — of
 * the record dotta owns of the row's own node, which is workspace_unacknowledged
 * below; this is the half the screens name and the receipts count. Not
 * manifest_diff_stats_t's `reassigned`, which counts one transition's own delta
 * between two views; this is the record against the view, standing from whenever
 * it began.
 *
 * The record against the view has three words, and this is the binding's — the
 * one of the three that reads the look; workspace_stale below is the content's,
 * workspace_claims_moved the claim's. Each is a move of Git's side, apply's to
 * bring, and a conflict beside an edit (workspace_item_route).
 */
static inline bool workspace_reassigned(
    const manifest_row_t *row, const state_record_t *record, fs_occupant_t occupant
) {
    /* A record dotta owns, a claim the row makes, and another profile named */
    if (!row || !record || record->deployed_at == 0 || manifest_is_derived(row) ||
        strcmp(record->profile, row->profile) == 0) {
        return false;
    }

    /* Of the row's kind: the row's own node's history, whatever the look found */
    if (record->kind == workspace_type_occupant(row->type)) {
        return true;
    }

    /* Of another kind: its own node's, while a look finds it standing — and no
     * look disproves nothing */
    return occupant == FS_OCCUPANT_UNKNOWN || occupant == record->kind;
}

/**
 * Unacknowledged: the record dotta owns of the row's own node is bound to another
 * row — the record an ownership event moves onto this one, the acknowledgement
 *
 * The binding's whole, where workspace_reassigned above asks its profile half:
 * another profile's record, and one bound to another name of the row's own profile,
 * whose path the view gave to this one. The whole binding because it is what a
 * record follows: the blob a record carries was confirmed under it (core/state.h
 * state_record_t), so a record dotta owns, left on a name no row stands at, is
 * never confirmed again until the acknowledgement moves it — no learning moves
 * an owned record's binding, so every load re-hashes the path (core/workspace.c
 * workspace_analyze_file's content note), and its base drifts further from what
 * is there. One dotta never owned takes the row's binding wherever a load learns
 * its content under the row (workspace_unlearned below, its twin).
 *
 * Of the row's own node, the kind rung (workspace_type_occupant above): a record
 * of another kind describes another node — gone wherever the row's own kind stands
 * in its place — and moved onto the row it would make dotta's a node it never
 * put there, however the load came to leave that record standing: a directory
 * the user created, owned, and pruned at the next scope exit. Owned: a record
 * dotta only observed or confirmed names the row a load last learned its content
 * under, or first saw the path under, never a deployer — a load's learning moves
 * it onto the row (workspace_unlearned below), and an adoption takes a file's
 * path over after; a directory stays the flush's observation (cmds/apply.c
 * cmd_apply). NULL is none.
 *
 * Readers: cmds/apply.c cmd_apply's two loops over the clean items — the
 * acknowledgement — and apply_write_record's converged arm, where a directory
 * fixed in place moves such a record onto its row as a clean one does; and
 * core/workspace.c workspace_analyze_file's content note, which confirms the
 * row's content onto every record of its kind but such a one. A reader not on
 * this list is a bug.
 */
static inline bool workspace_unacknowledged(
    const manifest_row_t *row, const state_record_t *record
) {
    return record && record->kind == workspace_type_occupant(row->type) &&
           record->deployed_at > 0 &&
           !manifest_is_claim(row, record->profile, record->storage_path);
}

/**
 * Unlearned: the record dotta never owned of the row's own node is bound to another
 * row — the record a load's learning moves onto this one
 *
 * workspace_unacknowledged's twin across ownership. Of a record of the row's
 * own node bound to another row, the one dotta owns follows the row at an ownership
 * event, and the one it never owned at a learning of its content under the row,
 * which writes the row's binding with it (core/workspace.c workspace_learning).
 * So the binding of a record dotta never owned names the row a load last learned
 * its content under: what a blob it confirmed opens under, what an absence and
 * an edit ask of it (core/workspace.c classify_absent, workspace_item_route),
 * what the verbs' reclaims and an orphan's scope read of it. The whole binding,
 * as the acknowledgement asks it; a record of another kind gives way to the row's
 * first observation instead (workspace_load).
 *
 * Asked where a load finds the row's content standing with no byte read, where
 * the binding is the whole of what such a record lacks: the slow path's read
 * confirms the content onto every record of the row's kind but the one an
 * acknowledgement owes (workspace_unacknowledged above), and needs no such clause.
 *
 * Readers: core/workspace.c workspace_analyze_file's base fast path, over the
 * row's very blob, and workspace_analyze_directory, the row's directory standing.
 * A reader not on this list is a bug.
 */
static inline bool workspace_unlearned(
    const manifest_row_t *row, const state_record_t *record
) {
    return record && record->kind == workspace_type_occupant(row->type) &&
           record->deployed_at == 0 &&
           !manifest_is_claim(row, record->profile, record->storage_path);
}

/**
 * The frame's base for the bytes: the record, where it confirmed a blob — or NULL
 *
 * What the three-way frame reads dotta's last confirmed bytes from: a record
 * carrying a blob dotta verified on disk, a file's or a link's (core/state.h
 * state_record_t). A directory record confirms none, and neither does an
 * observation of bytes no base proves (workspace_unconfirmed below), so neither
 * is a base for the bytes — the kind is every record's to answer (workspace_stale
 * below), and what a claim is measured against is the record of the row's kind,
 * a directory's among them (workspace_claims_moved below). A value and not a
 * verdict: whose the record is, and whether the node standing at the path now
 * is the one it confirmed, are the reader's to ask (core/workspace.c
 * workspace_compare_base).
 *
 * Readers: core/workspace.c workspace_analyze_file (the bytes' base: the fast
 * path's stat, the length where Git has not moved past it, and the second
 * question), workspace_analyze_directory (whether dotta's own squatter is the
 * copy it confirmed), workspace_measure (a file compared only against one) and
 * classify_absent (whether the bytes an absence removed were ones dotta confirmed);
 * workspace_stale below (whether the bytes are asked at all); workspace_untouched
 * below (whether a measured copy is the one dotta confirmed); workspace_item_route
 * (whether a base proves an edit's mover, and of whose file it is: the UNCONFIRMED
 * arm); cmds/add.c add_refuse_ancestry (whether only --force replaces dotta's
 * own link above a capture, the half of workspace_untouched no measure is needed
 * for); cmds/diff.c diff_print_view (whether an absent row of a commit is a file
 * the user had, classify_absent's rule less its stale clause) and diff_vouched
 * (the base fast path's bytes, asked of a commit's row). A reader not on this
 * list is a bug.
 */
static inline const state_record_t *workspace_base(const state_record_t *record) {
    return record && !git_oid_is_zero(&record->base_oid) ? record : NULL;
}

/**
 * The record of bytes no base proves, where it is this row's and its history
 * read to the branch's head — or NULL
 *
 * What a load kept of disk's bytes where no base stands (core/state.h
 * state_record_t): the entry they were found to be at the binding's name, and
 * the head the history of the binding's branch was read to, holding none of them
 * there. It speaks for the row while the row is the claim it was asked under —
 * the record's binding, and its kind the row's — and nothing is left to ask while
 * that head is the view's for the row's profile (core/manifest.h manifest_head).
 * Then the row, read at that head or at a commit behind it, is of the history
 * that was read, and disk's bytes are not, in a store that keeps Git's connectivity
 * (core/workspace.c workspace_ask_bases). Whether disk still holds those bytes
 * is the look's to say, off the record's triple. A value and not a verdict, as
 * workspace_base above, whose twin it is: disk's entry and a base never stand
 * on one record (core/state.h, schema-enforced). The entry is asked for first,
 * since a head alone is dotta's own copy's and says nothing of bytes; and a view
 * that holds no head for the profile has none a history was read to.
 *
 * Stated: the entry is disk's bytes sealed as the row's were at that read. Where
 * a run reads the profile at another commit across a flip of the name's seal
 * (dotta apply p@C), the same bytes make another entry, and a copy that is the
 * row's very content reads unconfirmed: at C, over an entry kept at the head;
 * and at the head, where the run at C was the first to read the copy. Its reach
 * is a file dotta never deployed, its end a move of disk, the binding or the
 * head, and no byte is at risk: --force lands the content that stands there.
 *
 * Readers: core/workspace.c workspace_analyze_file (its second fast path). A
 * reader not on this list is a bug.
 */
static inline const state_record_t *workspace_unconfirmed(
    const manifest_t *view, const manifest_row_t *row, const state_record_t *record
) {
    /* An entry kept, and of this row: its kind, under its binding */
    if (!record || git_oid_is_zero(&record->disk_oid) ||
        record->kind != workspace_type_occupant(row->type) ||
        !manifest_is_claim(row, record->profile, record->storage_path)) {
        return NULL;
    }

    /* Its history read to the branch's head, the view's */
    const git_oid *head = manifest_head(view, row->profile);
    return head && git_oid_equal(head, &record->head) ? record : NULL;
}

/**
 * Untouched: the copy is the one its record confirmed, its kind and its bytes
 *
 * A measured copy against what dotta last confirmed at its path (core/workspace.c
 * workspace_measure): the record carries a confirmed blob (workspace_base above),
 * the measure read the copy — no fault — and found nothing off it but the claim
 * — a mode, an owner, which is a claim and never an edit (core/deploy.h
 * deploy_content_conflicts). Any other bit touches it, the bytes and one this
 * test does not name, and so does a read that failed. So dotta's copy as it
 * confirmed it, which holds no bytes Git lacks, goes unasked where a landing
 * needs its place; any other — edited, never confirmed, unread — only under
 * --force. The view squatter's own test, read there off the base's compare alone
 * (core/workspace.c workspace_analyze_directory). Asked of a measured copy alone:
 * dotta's node above a row, which the join measures, and a file or link beneath
 * a standing blob, which the orphan analysis does.
 *
 * Readers: core/workspace.c workspace_look_orphan (the class of dotta's node
 * above a row), core/deploy.h deploy_clearance (a landing's consent to remove a
 * file or a link of dotta's: its node above a row, a copy beneath a blob row).
 * A reader not on this list is a bug.
 */
static inline bool workspace_untouched(const workspace_item_t *item) {
    return workspace_base(item->record) && item->fault == WORKSPACE_FAULT_NONE &&
           (item->divergence & ~(DIVERGENCE_MODE | DIVERGENCE_OWNERSHIP)) == DIVERGENCE_NONE;
}

/**
 * Capturable: the node standing at the path is one its row's capture commits
 *
 * The item's look against its kind: a node a type of that kind stands as
 * (workspace_type_occupant above). At a file row a regular file or a link — the
 * row's own node, or its twin, which the capture commits as the new kind
 * (infra/content.h content_capture_file, content_capture_link: each refuses every
 * other node); at a directory row a directory, whose claim the capture takes
 * (core/profiles.h profile_capture_directory). Any other node no capture commits:
 * a directory at a file row, a file or a link at a directory row, and a FIFO, a
 * socket or a device, which no type stands as — nor an absence, nor a node no
 * look reached (FS_OCCUPANT_UNKNOWN). Who moved is the route's
 * (workspace_item_route), never this.
 *
 * Readers: workspace_item_route (the KIND rung: a kind Git did not move that no
 * capture commits), cmds/update.c update_partition (whether --force takes a
 * conflict or bytes no base proves — asked of a KIND too, the conflicts' section
 * mate, which it always refuses), cmds/apply.c apply_print_deploy_skips (whether
 * a consent skip has a disk-wins verb), cmds/diff.c diff_status_line (whether a
 * conflict's downstream line names one). A reader not on this list is a bug.
 */
static inline bool workspace_capturable(const workspace_item_t *item) {
    switch (item->occupant) {
        case FS_OCCUPANT_REGULAR:
        case FS_OCCUPANT_SYMLINK:   return item->item_kind == PATH_KIND_FILE;
        case FS_OCCUPANT_DIRECTORY: return item->item_kind == PATH_KIND_DIRECTORY;
        case FS_OCCUPANT_UNKNOWN:
        case FS_OCCUPANT_NONE:
        case FS_OCCUPANT_OTHER:     return false;
    }

    CHECK_ARG(false, "an occupant no enumerator names");
}

/**
 * Stale: the view moved past what dotta last saw at the path — the join's content
 * word
 *
 * The row against the record, on the two halves a record holds of the node it
 * describes, in workspace_compare_confirmed's order: the kind, which every record
 * names — dotta saw or put a node of that kind there, or there would be no record
 * (core/workspace.c classify_absent) — and the bytes, which a base alone confirmed
 * (workspace_base above). So a record of another kind than the row's is stale
 * whatever it confirmed, and one of the row's kind only where its base holds
 * another blob: a record that confirmed no bytes — an observation, the bytes it
 * keeps unconfirmed among them, a directory's under a directory row — names no
 * move of them. This is the word the screens and the record's own contract keep
 * for it, beside workspace_reassigned over the same two subjects and a look.
 *
 * Readers: core/workspace.c workspace_analyze_file (git_moved — the three-way
 * frame's first question, whichever kind stands, and half the gate on its second
 * and on the length, each asked on its own side of it), classify_absent (an absence
 * over what the view moved past deletes nothing it holds) and workspace_item_line
 * (the [stale] that rides [undeployed]), with cmds/status.c
 * status_print_workspace's legend line for that row and cmds/apply.c cmd_apply's
 * count of what Git moved, which asks it of a planned absence as the line does.
 * A reader not on this list is a bug.
 */
static inline bool workspace_stale(const manifest_row_t *row, const state_record_t *record) {
    return workspace_base(record) ? workspace_compare_confirmed(row, record) != CMP_EQUAL
                                  : record->kind != workspace_type_occupant(row->type);
}

/**
 * The claims Git's side holds otherwise than the record — the join's claim word
 *
 * The row's claim against the record's, axis by axis, in the divergence's words:
 * DIVERGENCE_MODE where the modes differ, DIVERGENCE_OWNERSHIP where the owner
 * or the group does. The record's claim is the one dotta last saw disk stand on
 * or put there (core/state.h state_record_t) — a first look's, or an act's since
 * — so an axis answered here is one Git's side holds otherwise: moved since dotta
 * reconciled it, or never reconciled, which the record cannot tell apart (the
 * words on screen, divergence_type_t); whether disk followed is the look's to
 * say. The words, never their reading on this host: a claim is what Git holds,
 * and two spellings of one owner are two claims.
 *
 * A link claims no mode, and is never asked for one: a link row's 0 is a
 * don't-care, and so is a link record's (its column NULL, core/state.h
 * state_record_t).
 *
 * NONE where the record is no base for the row's claim: no record; a record of
 * another kind (the kind rung, workspace_type_occupant above — another node's,
 * whose claim says nothing of the row's, whether or not that node still stands);
 * a derived row, whose claim says what to create the path as and nothing the
 * analysis measures (the clause workspace_reassigned keeps). The analysis reads
 * every axis of a row's claim over no record of its node as one none reconciled
 * (core/workspace.c workspace_analyze_claim); a fix learns nothing there.
 *
 * Readers: core/workspace.c workspace_analyze_claim, which both analyses of an
 * active item call (DIVERGENCE_CLAIM_MOVED where disk has not followed a moved
 * claim, the record's learning where it has), and cmds/apply.c apply_write_record
 * (the claims a fix set that the record still lacks). A reader not on this list
 * is a bug.
 */
static inline divergence_type_t workspace_claims_moved(
    const manifest_row_t *row, const state_record_t *record
) {
    if (!record || manifest_is_derived(row) ||
        record->kind != workspace_type_occupant(row->type)) {
        return DIVERGENCE_NONE;
    }

    divergence_type_t moved = DIVERGENCE_NONE;
    if (row->type != PATH_TYPE_SYMLINK && record->mode != row->mode) {
        moved |= DIVERGENCE_MODE;
    }
    if (!str_equal(record->owner, row->owner) || !str_equal(record->group, row->group)) {
        moved |= DIVERGENCE_OWNERSHIP;
    }
    return moved;
}

/**
 * Bound carrier for a borrowed slice of workspace items
 *
 * Structural type — parallels manifest_rows_t. Callers receive a typed handle
 * instead of triple-star out-params.
 *
 * Pass by value. Lifetime is the producer's:
 * - the workspace's own — the active items, both kinds or one (workspace_active,
 *   workspace_directories, workspace_files), the orphans, whole, the block beneath
 *   a path or the block an item's note displaces (workspace_orphans,
 *   workspace_orphans_beneath, workspace_displaced_orphans), and the diverged
 *   items (workspace_diverged) — borrow for the workspace's life;
 * - a classification's buckets (workspace_buckets_t: deploy's plan, core/deploy.h
 *   deploy_partition_t; cleanup's plan and verdicts, core/cleanup.h; status's
 *   partition, cmds/status.c status_partition; update's partition, cmds/update.c
 *   update_partition) point into arrays in the arena its buckets were made in;
 * - update's per-profile share of its work (cmds/update.c update_execute) points
 *   into an array the next profile refills: valid for one update_profile call.
 * The items are the workspace's however long a slice lives. Nothing frees a slice.
 */
typedef struct {
    const workspace_item_t *const *entries;
    size_t count;
} workspace_items_t;

/**
 * Which verb resolves a deployed item — the one route table
 *
 * The partition of WORKSPACE_STATE_DEPLOYED items that every surface routing a
 * deployed item reads, so no two surfaces can route one item two ways — the shape
 * cleanup_verdict gives the orphan side. One producer (workspace_item_route)
 * and seven readers, each named with the arm it reads; a reader not on this list
 * is a bug:
 *
 *   the clean predicate            CLEAN, the one arm a DEPLOYED item is left
 *                                  out of the diverged items on (workspace_clean,
 *                                  read by workspace.c workspace_list)
 *   the line                       CLEAN, the one arm rendered as agreement —
 *                                  [clean], or [ancestor] on a derived rung;
 *                                  STALE and REASSIGNED, the colour's cyan, apply's
 *                                  work at no cost to the user (workspace.c
 *                                  workspace_item_line)
 *   status's section partition     every arm, one bucket each
 *   update's filter                every arm, an arm a section as status's
 *                                  partition files them: CAPTURE accepted, and
 *                                  under --force CONFLICT and UNCONFIRMED at a
 *                                  node a capture commits (workspace_capturable);
 *                                  every other arm skipped and counted under
 *                                  the section status lists it in, which the
 *                                  summary says in status's titles (cmds/update.c
 *                                  update_print_skipped); REASSIGNED and CLEAN
 *                                  neither taken nor counted
 *   apply's skip label             CONFLICT, STALE, KIND, UNCONFIRMED, CAPTURE:
 *                                  a TYPE or a CONTENT skip's at its row's own
 *                                  path (cmds/apply.c apply_route_label)
 *   apply's disk-wins closer       CAPTURE, CONFLICT, UNCONFIRMED, at a node a
 *                                  capture commits (workspace_capturable): update's
 *                                  verb where every consent skip at its row's
 *                                  own path that names one reads CAPTURE, update
 *                                  --force's where any reads CONFLICT; and
 *                                  UNCONFIRMED on a line of its own, disk's kept
 *                                  in a profile of its own (cmds/apply.c
 *                                  apply_print_deploy_skips)
 *   diff's status line             every arm, both directions: the row's line,
 *                                  or none where the direction lists nothing;
 *                                  CONFLICT's downstream naming update --force
 *                                  at a node a capture commits
 *                                  (workspace_capturable), update's skip at any
 *                                  other
 *
 * The words on screen, beside the bindings this table does not repeat — the frame's
 * for CONFLICT and STALE (divergence_type_t), the squatter's for the four DISPLACED
 * arms (workspace_displaced_t), the failed look's for UNVERIFIABLE
 * (workspace_fault_t). A sentence says the route, a tag the bit: [type] stands
 * beside every arm a kind reaches.
 *   KIND           "a different kind stands on disk" — diff's status line —
 *                  and "a different kind" on apply's skip label
 *   KIND_DERIVED   "a different kind stands at a directory dotta only passes
 *                  through" — status's Squatted ancestors header, diff's status
 *                  line
 *   UNCONFIRMED    "not confirmed by dotta", a sentence where no title stands —
 *                  diff's status line — and the label beside it: "Unconfirmed
 *                  paths", the title of status's section and of update's preview
 *                  under --force (cmds/update.c update_print_preview), each header
 *                  saying the way out alone, the noun of update's skipped count
 *                  (cmds/update.c update_print_skipped), and "unconfirmed" on
 *                  apply's skip label; the sentence is apply_consent_label's
 *                  too, of an orphan whose record confirmed no bytes: the fact
 *                  where no base stands at all, read off no route (cmds/apply.c)
 *   CAPTURE        what moved, by the bit, the kind first — "type changed
 *                  locally", "modified locally", "<axes> changed locally" — diff's
 *                  status line; the first two on apply's skip label, a claim
 *                  waiting on no consent
 *
 * The route is the first arm its ladder reaches (workspace_item_route), so a
 * multi-bit divergence routes under the reason the ladder meets first: of Git's
 * three moves the content's is asked first, then the profile's, then a claim's
 * — beside an edit each is CONFLICT, and alone the content's and a claim's are
 * STALE, the profile's REASSIGNED. The values are listed where the ladder first
 * meets them, CLEAN, the zero value, first.
 *
 * Deployed items only. Every other state routes trivially by the state itself
 * (DELETED → update's, UNDEPLOYED → apply's, UNTRACKED → update --include-new's,
 * UNSCANNED → no verb's, since the scan could not look, ORPHANED / RELEASED →
 * cleanup_verdict's, OVERRIDDEN → apply's, the landing of the blob above it
 * clearing the copy, OBSTRUCTING → apply's, the landing beneath it replacing
 * the node) and is not drift-prone. DELETED earns that triviality upstream, four
 * times: classify_absent reads absence as a deletion only for a claim that asserts
 * its path, so an ancestor claim never arrives here; only over a record of the
 * claim's own profile that confirmed the content the view still holds — a directory
 * by its kind, a file by a base at the row's blob — so a path where dotta only
 * ever saw another kind of node, or another profile's, or bytes it never confirmed
 * or that Git has moved past since, never does either; only where a look was
 * taken, so a path whose absence the squatter above it caused is a displaced
 * DEPLOYED item instead (workspace_displaced_t); and only over a record no act
 * of dotta's own made untrue — the replace of dotta's node above a row retires
 * the record of every row beneath it, which no look wrote, nor any capture once
 * a row stood beneath the node (cmds/add.c add_refuse_ancestry; cmds/apply.c
 * apply_write_record), and a commit that changed the claim at a path whose node
 * was gone retires the record there, the reclaim (cmds/update.c
 * update_write_record, cmds/remove.c remove_write_record, cmds/revert.c
 * revert_write_record) — save where the world cut the writing run short: a replace
 * stopped between its unlink and its create (core/deploy.h, the Removals bullet),
 * or a run killed, or its record refused, before that phase. Every DELETED item
 * can therefore bear update's verb, save a claim returning with the bytes its
 * record confirmed, by a route no verb writes, to a node the user removed after
 * that record was last written (core/workspace.c classify_absent, stated). Callers
 * keep their state switch and read this table for the DEPLOYED arm alone.
 */
typedef enum {
    WORKSPACE_ROUTE_CLEAN,              /* No divergence, no reassignment */
    WORKSPACE_ROUTE_DISPLACED_TRACKED,  /* Beneath the user's squatter a tracked row claims (apply --force) */
    WORKSPACE_ROUTE_DISPLACED_DERIVED,  /* … an ancestor claim holds ('dotta update <dir>') */
    WORKSPACE_ROUTE_DISPLACED_STALE,    /* … dotta's own copy Git moved past, untouched (apply) */
    WORKSPACE_ROUTE_DISPLACED_CONFLICT, /* … that copy, edited since or never confirmed (apply --force) */
    WORKSPACE_ROUTE_UNVERIFIABLE,       /* A fault — dotta could not look */
    WORKSPACE_ROUTE_CONFLICT,           /* STALE, a reassignment or CLAIM_MOVED, beside CONTENT ∨ TYPE — both moved */
    WORKSPACE_ROUTE_STALE,              /* STALE ∨ CLAIM_MOVED alone — Git moved, disk did not */
    WORKSPACE_ROUTE_KIND,               /* TYPE alone no capture commits, a row a plan can hold */
    WORKSPACE_ROUTE_KIND_DERIVED,       /* … on a rung dotta only passes through — never planned */
    WORKSPACE_ROUTE_UNCONFIRMED,        /* CONTENT ∨ TYPE over no base of its profile's — neither verb's by default */
    WORKSPACE_ROUTE_CAPTURE,            /* Any other divergence — update's to commit */
    WORKSPACE_ROUTE_REASSIGNED          /* No divergence; the record names another profile */
} workspace_route_t;

/**
 * Decide which verb's work a deployed item is, from the item alone
 *
 * Pure in what the item holds: the class of the squatter it keeps above it, the
 * fault, divergence, kind and occupant the load wrote once, and the record at
 * its path — its base for the bytes and the profile it names — as the item holds
 * it, which an ownership event replaces (workspace_reassigned says what reading
 * the live record means). The route is asked over two records — the load's list
 * before its flush (core/workspace.c workspace_list), every screen after it —
 * and answers alike over both: the flush gives a base to no item carrying CONTENT
 * or TYPE, nor takes one from it, and moves no binding a rung reads — never an
 * owned record's, nor, beside either bit, that of a record holding a base
 * (core/workspace.c workspace_flush, workspace_learning). No syscall, no options;
 * the first rung that answers wins, Git's three moves asked in turn, the content's,
 * the profile's, a claim's:
 *
 *   displaced, TRACKED       DISPLACED_TRACKED — the user's squatter a tracked
 *                            row claims stands above the path, so nothing there
 *                            was looked at and the item carries no bit for the
 *                            arms below to rank: no verdict can outrank the fact
 *                            that voided every look (deploy's ANCESTOR rung and
 *                            cleanup_verdict's displaced arm rank it the same
 *                            way). apply --force replaces the squatter and writes
 *                            the row fresh beneath it.
 *   displaced, DERIVED       DISPLACED_DERIVED — the same, beneath the user's
 *                            squatter at a rung dotta only passes through, which
 *                            no plan holds: 'dotta update <dir>' re-derives the
 *                            way there.
 *   displaced, STALE         DISPLACED_STALE — the same, beneath dotta's own copy
 *                            Git moved past, untouched, at a row of either class:
 *                            apply replaces it unasked (a rung's promoted into
 *                            the plan, core/deploy.h deploy_plan_build) and writes
 *                            the row fresh beneath it.
 *   displaced, CONFLICT      DISPLACED_CONFLICT — the same, beneath that copy
 *                            edited since, or never confirmed: apply --force
 *                            replaces it. Each class is its squatter's own route
 *                            inherited (KIND, KIND_DERIVED, STALE, CONFLICT below).
 *                            RECORD stands on no deployed item (the reach rule,
 *                            workspace_displaced_t), so the four view classes
 *                            are the whole test.
 *   a fault                  UNVERIFIABLE — a look that failed outranks every
 *                            bit a look settled (the precedence cleanup_skip_reason
 *                            gives orphans): the path could not be read (EACCES,
 *                            ELOOP, EIO — both kinds), or its content could not
 *                            be loaded, decrypted, or compared. update's copy
 *                            would fail on the same errno; apply plans the row
 *                            and skips it rather than write what it cannot read,
 *                            and says so through the exit code — and an ENCRYPTION
 *                            bit beside it changes nothing the user can act on
 *                            while the path cannot be read. Which of the three
 *                            refusals it was, and what settles it, is the fault's
 *                            class (workspace_fault_t); the route asks it against
 *                            NONE alone — one verb, three words.
 *   STALE beside             CONFLICT — Git moved past what dotta last saw of the
 *     CONTENT ∨ TYPE         content, the bytes a base confirmed or the kind every
 *                            record names, and disk left it too: the edit is
 *                            real — of the bytes, or of the kind (TYPE beside
 *                            STALE, the frame across kinds) — but update will
 *                            not commit over a move Git made — its capture takes
 *                            the item whole, bytes and claims — and apply skips
 *                            the row rather than overwrite the edit without
 *                            --force, which replaces a directory only with all
 *                            it holds (core/deploy.c check_clearance). Neither
 *                            verb's by default; the user decides: apply --force
 *                            keeps Git's, update --force disk's where the capture
 *                            commits the node standing (workspace_capturable).
 *   STALE alone              STALE — Git moved past what dotta last saw of the
 *                            content, the bytes or the kind, and disk did not
 *                            follow: overwriting loses nothing, so it is apply's
 *                            to bring, whatever claims ride beside it — a claim
 *                            is never an edit (deploy_content_conflicts), and
 *                            apply converges every claim whoever moved it. So
 *                            does dotta's own directory where Git moved the path's
 *                            kind past it, whatever it holds: what of that apply
 *                            may remove is weighed where apply lands the row
 *                            (core/deploy.c check_clearance), which no load does
 *                            (stated), so one holding what apply may not remove
 *                            reads here all the same, and apply's skip says what
 *                            stands in the way.
 *   TYPE alone,              KIND — a kind mismatch Git did not move (no record,
 *     non-capturable         or one Git did not move past) that no capture
 *                            commits (workspace_capturable), on a row a plan
 *                            can hold: a tracked directory row's type change
 *                            (the walk's race guard refuses it — a symlink would
 *                            stat as its target and launder the target's attributes
 *                            into metadata), or a file row occupied by a directory,
 *                            FIFO, socket, or device. Resolution is explicit
 *                            and the user's: apply --force replaces what the
 *                            run converges — a directory only where all it holds
 *                            is dotta's, its walk stopping at what no landing
 *                            removes (core/deploy.c check_clearance) — and remove
 *                            untracks it.
 *   TYPE alone on a          KIND_DERIVED — the same mismatch on a directory
 *     derived rung           dotta only passes through: neither planned nor named,
 *                            so no flag lifts it and no decision pends. One verb
 *                            — the named re-derivation whose chain meets the
 *                            squatter retires the claim ('dotta update <dir>',
 *                            core/profiles.h profile_derive_ancestors). The two
 *                            arms partition what was one by the row's class: a
 *                            deployed item is a view row's (the join), so the
 *                            row is the subject and manifest_is_derived is the
 *                            whole test — the kind gating the read inside it, a
 *                            file row's tracked field being a don't-care.
 *   CONTENT ∨ TYPE over      CONFLICT — the path is this profile's now, and what
 *     another profile's      was edited is the copy dotta put there for another
 *     copy                   (workspace_reassigned): Git's side moved, by its
 *                            profile and not its version, and disk moved too.
 *                            The edit is of that copy and none of this profile's
 *                            file, as a deletion of it is none (core/workspace.c
 *                            classify_absent), until an apply has brought the
 *                            path — whether or not the two profiles hold one
 *                            text, STALE having answered above where they do
 *                            not. The profile alone is asked, as the deletion
 *                            asks it: a copy under another of this profile's
 *                            names is its own. A kind no capture commits has
 *                            answered at KIND, and the ways out are the conflict's,
 *                            above, either of which leaves the copy this profile's.
 *   CONTENT ∨ TYPE over      UNCONFIRMED — disk is not the row's, and dotta holds
 *     no base of this        no confirmation of this profile's file there. Where
 *     profile's              no base stands at all (workspace_base: no record,
 *                            or one that confirmed no bytes), the row's own branch,
 *                            where it could be asked, held disk's bytes nowhere
 *                            at the name — asked before the route is read, its
 *                            answer kept (core/workspace.c workspace_ask_bases),
 *                            a blob it held reading STALE above — so nothing
 *                            proves the user moved, nor that Git did. Where the
 *                            base is another profile's, of a file dotta never
 *                            put there, a load found the machine's own file as
 *                            that profile has it and none has as this one does:
 *                            the edit is the user's, and nothing proves it one
 *                            of this profile's file — the branch unasked, so an
 *                            older version of this profile's put there by hand
 *                            reads here too (stated). No default rests on what
 *                            is not known. A plain update skips it — its capture
 *                            would commit bytes nobody has shown are the user's
 *                            over the profile's — and apply skips it, as it skips
 *                            any edit, since they may be bytes Git lacks: apply
 *                            --force keeps Git's, update --force keeps disk's,
 *                            into the profile the row is from — and a new profile's
 *                            add keeps them in a profile of their own, the place
 *                            a machine new to dotta most often wants and the
 *                            one the screens name (cmds/status.c
 *                            status_print_workspace, cmds/apply.c
 *                            apply_print_deploy_skips). A kind a capture commits
 *                            (file ↔ symlink on a file row) reads here too, every
 *                            other kind having answered at KIND above, whose
 *                            remedies are its own; and so does a claim of Git's
 *                            riding beside the bytes, which never makes them
 *                            "changed in Git and on disk".
 *   CLAIM_MOVED beside       CONFLICT — a claim Git's to bring (divergence_type_t:
 *     CONTENT ∨ TYPE         moved past the record's, or naming an owner this host
 *                            cannot resolve) beside an edit a base of this
 *                            profile's proves the user's: update would commit
 *                            disk's claim over it, and apply would overwrite
 *                            the edit — neither verb's by default, as above.
 *                            TYPE never rides beside a claim bit — each analysis
 *                            asks the claim only of a look at the row's own kind
 *                            — so the mask is the content rung's, the two read
 *                            as one rule.
 *   CLAIM_MOVED alone        STALE — a claim Git's to bring that disk has not
 *                            followed, the content unmoved: apply's, whatever
 *                            claims of the user's ride beside it. A claim naming
 *                            an owner this host cannot resolve reads here too:
 *                            no run here brings it, and apply is the verb that
 *                            says why every time it is run.
 *   any other divergence     CAPTURE — the user's own, an edit a base of this
 *                            profile's proves or a claim Git did not move, over
 *                            another profile's copy too: update's to commit. A
 *                            file row's file ↔ symlink over a base Git did not
 *                            move stays here: the capture commits the new kind.
 *   none, record disagrees   REASSIGNED — a pending reassignment apply
 *                            acknowledges.
 *   none                     CLEAN.
 *
 * @param item Deployed workspace item (must not be NULL)
 * @return The first route that applies
 */
workspace_route_t workspace_item_route(const workspace_item_t *item);

/**
 * Clean: a deployed item the route calls clean — nothing to say of it
 *
 * DEPLOYED, its route CLEAN (workspace_item_route above): no squatter above it,
 * no look that failed, no bit, no pending reassignment. Its line says agreement:
 * [clean], or [ancestor] on a derived rung, which was compared with nothing
 * (workspace_item_line). An item predicate beside workspace_untouched and
 * workspace_capturable, placed after the route it reads. Not deploy's clean bucket
 * (core/deploy.h deploy_partition_t), which holds a pending reassignment too:
 * no landing's work there, where here nothing is left to say.
 *
 * Readers: core/workspace.c workspace_list (the diverged items are every other
 * active item) and cmds/status.c status_write (the clean rows --full writes after
 * the sections). A reader not on this list is a bug.
 */
static inline bool workspace_clean(const workspace_item_t *item) {
    return item->state == WORKSPACE_STATE_DEPLOYED &&
           workspace_item_route(item) == WORKSPACE_ROUTE_CLEAN;
}

/**
 * Workspace structure (opaque)
 *
 * Holds the view, the record and the divergence analysis over both.
 */
typedef struct workspace workspace_t;

/**
 * Workspace load options — the two analyses a caller may decline
 *
 * What every load does is workspace_load's own contract, stated there. These
 * two are optional because each asks, at a cost, what the join does not, for a
 * reader that may not exist:
 *
 * - analyze_orphans — every record whose path the view lacks, either kind, off
 *   the look the join took at it: presence, ownership, divergence, whether a
 *   landing needs its place — a row of the view beneath it, or a blob above it
 *   — and a file's departure, one ask per profile with present, owned file orphans,
 *   at the head the view read for an enabled profile and at one head read for a
 *   disabled one, and one walk of its history, each commit read once on the lines
 *   back to the commits that took the names, or to the head each record's history
 *   was read to: the head's tree alone where it holds every name, or where nothing
 *   was added since — and what is left in a directory, at one readdir per directory
 *   the ladder leaves a scope exit's. Read by core/cleanup.c cleanup_plan_build
 *   (the settle, apply's cleanup), core/deploy.c deploy_plan_build (the landing's
 *   orphans: the nodes it replaces, the copies it clears) and cmds/status.c
 *   status_partition (Orphaned paths, Released paths and Overridden copies).
 * - analyze_untracked — every regular file and symlink beneath a tracked directory
 *   that no enabled profile claims and dotta has no record of, at a readdir walk
 *   per tracked directory, and every place it could not look (UNSCANNED). Read
 *   by cmds/update.c update_partition (the new files, and the places listed by
 *   path) and cmds/status.c status_partition (New files, and Unverifiable).
 *   Declined for a second reason the orphan analysis has no equivalent of:
 *   auto_detect_new_files and --include-new are the user saying whether to look
 *   at all, so this one is a config read where the other is a per-command constant.
 *
 * A reader not named above is a bug. Declining an analysis declines its items;
 * it never asserts there are none — a load with the orphan analysis off reads
 * an empty orphan set because nobody asked, not because the machine is clean.
 *
 * Lifetime: read-only during workspace_load(), safe to stack-allocate.
 */
typedef struct {
    bool analyze_orphans;      /* The records the view lacks (a history walk per profile) */
    bool analyze_untracked;    /* New files under tracked directories (a readdir each) */
} workspace_options_t;

/**
 * Load workspace from repository
 *
 * Slices the view, loads the record and performs divergence analysis against
 * the filesystem, then writes what the analyses established into the record:
 * - The view: every enabled profile's tree and metadata at a revision of its
 *   branch, the branch's head kept beside them
 * - The record: the path_records in the store's dotta.db, read at the partition
 *   and written last, by the flush (below)
 * - The filesystem: one look per row, either kind, and one per record the view
 *   lacks — and none beneath a squatter that reaches the asker
 *   (workspace_displaced_t) — with dotta's own file or link above a row measured
 *   at its look, for the class every path beneath it reads
 * - The history: where a load finds a file's bytes none of its row's and no base
 *   stands, its row's own branch at the view's head, for whether it held them
 *   at the row's name — one capture a file and one walk a profile, past the head
 *   the record's history was read to; the answer kept either way, so a later
 *   load asks nothing while disk, the binding and the head stand
 *
 * The join is every load's and no caller's to decline: one walk over the view's
 * rows and the records it lacks, in path order. Both kinds of row, because a
 * kind nobody analyzed keeps the verdict the partition made its items with —
 * DEPLOYED, nothing wrong — which every reader of an item takes for a path looked
 * at and found clean: for apply that is adoption, taking ownership of paths it
 * never looked at (core/deploy.c deploy_plan_build, which files a clean item
 * among the adoptable). Every record too, whichever analysis reads its look:
 * declining one saves its own work, never a look. Path order, because a squatter
 * is noted by the look that finds it (workspace.c workspace_look) and every look
 * beneath it asks that fact before taking one: take a row beneath a squatter
 * before it and the row is looked at *through* the squatter — workspace_displaced_t
 * names what such a look answers — keeping no squatter above it to say so, so
 * its bits come back as the user's own work (workspace_item_route). The bytes'
 * answer the join notes owed over no base is the history's, asked once the walk
 * is done and before anything reads a verdict, and every load's too: one that
 * noted none asks nothing (workspace.c workspace_ask_bases).
 *
 * Additionally, where `analyze_untracked` asks for it: every regular file and
 * symlink beneath a tracked directory that no enabled profile claims and dotta
 * has no record of, offered to the profile whose tracked directory it lies in —
 * the nearest by the directory's own identity, the later-enabled where two stand
 * at one directory — under the name that profile's own claims give it and minus
 * what its ignore layers exclude — and nothing beneath a path the view holds a
 * blob at, where no apply could ever place it. A look that lists what it can
 * read and goes on with the siblings past the rest: what it could not list or
 * look at, and what Git's ignore rules could not judge, which it withholds, it
 * says at the path where it stopped (WORKSPACE_STATE_UNSCANNED) — and never a
 * look the join already says, at a path a claim names
 * (workspace_analyze_untracked). The record's half is a load fact, not an
 * analysis's: a path dotta remembers is no discovery on any surface, whichever
 * of the two the caller asked for — and so is the entry each row and each record
 * stands on, so a path the view claims or the record remembers under another
 * spelling is no discovery either (see Identity above).
 *
 * The workspace is scoped to the persistent enabled profile set — the view is
 * built over exactly those profiles, and a record under any other profile is an
 * orphan. This enforces the invariant that workspace loading uses the persistent
 * enabled set rather than any CLI filter (operations like `dotta status -p global`
 * still load the full workspace and apply the filter at display time via
 * scope_accepts_profile).
 *
 * The workspace keeps no copy of the profile set: the view itself is the run's,
 * built over the enabled set at dispatch and borrowed here, one tree walk per
 * enabled profile, once per command; and what needs the set's order reads it
 * from the view (manifest_profiles: the untracked scan's registration of its
 * roots), so the workspace borrows nothing a caller must keep alive beside it.
 *
 * The flush, the load's last step, once every verdict is in, writes what the
 * load owes the record: one write per owed item — its record whole, as the load
 * learned it (core/state.h state_write) — made of three things the load
 * established:
 *
 *   The observation — a path whose look found its row's own kind standing, either
 *   kind of row, where dotta holds no record of that node: presence of that kind,
 *   the node's first record (workspace_observation), its claim the one the look
 *   found, in a capture's words (core/metadata.h metadata_capture_ownership) —
 *   the row's in its place would say disk stood on it. Where no record stands
 *   it is the path's first write; where one of another kind stands — a node the
 *   look found gone — it is written whole over that record wherever no verdict
 *   reads it: under a directory row always, the directory analysis reading nothing
 *   of it where the directory stands; under a file row where the load learned
 *   the row's content, which leaves the record nothing to decide. A gone node's
 *   record the load measured a difference from, or could not read past, stays,
 *   whatever it confirmed: its kind is the base both sides of a conflict moved
 *   from (workspace_stale), or the next readable load's (core/workspace.c
 *   workspace_analyze_file), and the path is observed once a load finds disk
 *   the row's, or apply writes it. Never owned: a gone node's stamp vouches for
 *   a node dotta never wrote there, and apply adopts a file as it adopts one
 *   with no record. A node of another kind than the row's is no observation:
 *   the record would name the row's kind, and the absence rung reads that as
 *   the node dotta saw. Nor is a node whose owner or group this host has no name
 *   for: its claim cannot be spelled, so each load reads it whole and a gone
 *   node's record at its path stays (stated), the failed lookup asked once a
 *   flush per (label, owner, group), the capture's whole input. The record's
 *   one observation, the load's, because the analysis is where presence is
 *   established: every active path whose look found its row's own kind holds a
 *   record of that kind once the flush has run, but where a gone node's record
 *   is the verdict's base or this host has no name for the look's owner or group,
 *   and a path the run creates afterwards is an ownership event (workspace_anchor),
 *   not an observation.
 *
 *   The learning — what the analyses established that the record lacks, by axis
 *   (workspace_item_t's confirmation), onto the record the load read or the
 *   observation. The content of a file found equal to its row (the slow path's
 *   CMP_EQUAL), with the look's triple as its stat: persisting it beside the
 *   row's blob lets subsequent runs short-circuit via the fast-path stat AND —
 *   if Git advances blob_oid in the meantime — classify the file as stale directly
 *   from the fast path instead of re-hashing. The content of a file found to be
 *   a blob its row's own branch held at its name (the bases' ask, core/workspace.c
 *   workspace_ask_bases), with the triple of the read that found it: every later
 *   load reads it STALE off the record. And the bytes no base proves, kept with
 *   the view's head beside the same triple: every later load whose look stands
 *   on the triple, at a row of that binding whose branch stands at that head,
 *   reads them unconfirmed off the record, reading and asking nothing
 *   (workspace_unconfirmed), where a move of disk or the binding asks again,
 *   and one of the head only what the branch added. A learning of the content
 *   writes the row's binding with it, the blob a record carries being committed
 *   under its binding (core/state.h state_record_t): onto a record bound to the
 *   row, which keeps its own; onto one dotta never owned, which takes the row's;
 *   and onto the observation, over no record or one of another kind, the row's
 *   own binding. Where the load read no byte — the base fast path standing over
 *   the row's very blob, the row's directory standing — a record dotta never
 *   owned bound to another row is owed that binding all the same, noted with
 *   its own content, which the learning writes back beside it: the move alone,
 *   once (core/workspace.h workspace_unlearned). The one record of the row's
 *   kind a load finds the row's content standing on and notes none of it onto
 *   is one dotta owns bound to another row (core/workspace.c
 *   workspace_analyze_file), whose binding names who deployed what: its path
 *   takes the slow path on every load until an ownership event moves the record
 *   onto the standing one. And each claim axis a look of either kind found disk
 *   standing on that the record of the row's kind lacks — one Git moved, or any,
 *   where no record of the node stands (core/workspace.c workspace_analyze_claim)
 *   — in the row's words, whichever row's the record is, since a claim opens
 *   nothing: onto that record or the observation, never onto a gone node's. The
 *   record follows every agreement, so the user's next move on that axis reads
 *   as the user's.
 *
 *   The head — of an owned file orphan whose name deletions alone took from its
 *   profile (workspace_item_t's head): how far that history was read, onto the
 *   record the load read, beside its base and every other column as read
 *   (core/state.h state_record_t), so the next load reads on from there. Owed
 *   where the record holds another. An orphan whose answer turned owes nothing,
 *   and keeps the head it holds, still true of the history behind it: the next
 *   apply retires the record of a copy let go. So does one the ladder decides
 *   before its history is asked.
 *
 * Nothing is owed from beneath a squatter, because nothing there is looked at
 * (workspace_displaced_t): a confirmation taken through one would advance the
 * record's blob to the row's on the strength of the squatter's target, and the
 * three-way frame would then read the bytes dotta actually deployed as the user's
 * own edit once the squatter went — apply-side work turned into update-side work
 * by one squat — and an observation taken through dotta's own link above a row
 * would be read as the row's deletion once the landing replaced the link. Through
 * a symlinked ancestor the view requires nothing at and dotta keeps no record
 * of, the arrangement is the user's own, and so is the stat taken through it.
 *
 * No learning writes an owned record's binding, an ownership event's to change,
 * so a clean reassignment keeps reading as one until apply acknowledges it. The
 * writes here that change a record's binding are the observation over a gone
 * node's, whose binding named a node no longer standing, and the content learned
 * onto a record dotta never owned, whose binding names the row a load last learned
 * its content under (workspace_unlearned) — never a reassignment, which is an
 * owned record's, of the row's own node or of another still standing
 * (workspace_reassigned). Nor does any stamp deployed_at — the flush records
 * what the load saw, not deployments, and apply and the capturing verbs remain
 * its writers; the observation takes a gone node's stamp away with its record.
 *
 * Every write is decided from the load, so each lands only on the store the load
 * read. A run of apply holds its dispatch transaction, taken before the load
 * read anything, and the writes land in it. Where the caller holds none — status,
 * diff, update and a preview of apply — the flush takes the store's lock only
 * where the store still stands as the handle's admission left it (core/state.h
 * state_resume): the view was built from what the admission read, and the record
 * read after it, so the writes land on the store the load decided from, or not
 * at all — a commit since, a learning's as much as a move, refuses the flush
 * whole. So each write is blind and none can undo another writer's: a record
 * moved after it was read. A load that owes nothing, the common one, takes no
 * lock and writes nothing. The lock is a boundary of the row cache that reads
 * the enabled rows again (core/state.h state_begin), so a reader after the load
 * — cmds/status.c status_print_profiles — reads the rows that lock read.
 *
 * Each owed item's record is built before any statement, and published — the
 * item holds it, and owes nothing more — once the store holds it: after the flush's
 * own commit, or at its end where the writes are the caller's, whose failure
 * ends the run. A flush that fails publishes nothing: every item holds what the
 * load read, and owes what it owed.
 *
 * The failure goes with the transaction. A failure of the writes into the caller's
 * transaction is the caller's: the load returns it and lends no workspace, and
 * the run it poisons ends (cmds/apply.c cmd_apply). A flush that writes for itself
 * keeps every failure of its own — another process's commit since the load or
 * its lock held past the busy timeout, a write or a commit the store refuses —
 * rolls back what it wrote, and what the load owed, the next load owes again,
 * reading the record anew. So a read command renders what its load read whatever
 * the flush met, and every caller takes what the load returns as its own failure.
 *
 * @param repo Git repository (must not be NULL)
 * @param state State handle (must not be NULL, borrowed from caller, who keeps
 *              it open for as long as it reads the workspace); the flush writes
 *              through it, into the transaction it holds or one of its own
 * @param config Configuration (for ignore patterns, can be NULL)
 * @param content_cache Shared blob-content cache (must not be NULL; borrowed —
 *              it must outlive the workspace. Obtain from `ctx->run.content_cache`
 *              under a spec that declares crypto)
 * @param manifest The view over the enabled set (must not be NULL; borrowed —
 *                 it must outlive the workspace. The run's: `ctx->run.manifest`,
 *                 which its spec declares with `.manifest`, at the revisions
 *                 its line names; no command mutates Git or the enabled set between
 *                 the build and workspace_load, so it is current)
 * @param opts The two analyses this load may decline (must not be NULL)
 * @param arena The arena the workspace lives in, and everything it holds (the
 *              items, the record, the diverged items, the partition's arrays),
 *              beside the view's rows: nothing frees a workspace, which goes
 *              with it. In practice `ctx->arena` (must not be NULL).
 * @param out Workspace (must not be NULL; set only on success)
 * @return The partition's or the scan's failure, or that of a write into the
 *         caller's transaction, the caller's to end; NULL otherwise, a flush
 *         that writes for itself keeping its own
 */
error_t workspace_load(
    git_repository *repo,
    state_t *state,
    const struct config *config,
    content_cache_t *content_cache,
    const manifest_t *manifest,
    const workspace_options_t *opts,
    arena_t *arena,
    workspace_t **out
);

/**
 * The diverged items
 *
 * Every item the load's analyses left with something to say, derived once every
 * verdict is in (workspace.c workspace_list), then the scan's items — as a borrowed
 * slice. Pure value return — no allocation, no error path. Items are
 * arena-allocated, so the slice and the item addresses it carries are valid for
 * the workspace's lifetime.
 *
 * The scan's items follow every other item, an order a reader may keep:
 * cmds/update.c cmd_update leaves the new files out as its accepted items' suffix,
 * and update_print_skipped counts them off it.
 *
 * Every item it holds has something to say: a state but DEPLOYED, or a DEPLOYED
 * item workspace_clean does not call clean — a squatter above it, a divergence
 * bit, or a pending reassignment, which a clean row's sources and look derive
 * where its owned record, of the row's own kind, names another profile
 * (workspace_reassigned: a record of another kind is a node the clean row's look
 * found gone). A clean item is not among them, and is lent among the active items
 * all the same (workspace_active, and its kind's: workspace_directories,
 * workspace_files). So a load holding none is clean. cmds/status.c status_partition
 * files them, filtered or not, and status_print_summary reads the workspace's
 * line off what it filed, saying there which of them the line counts.
 *
 * @param ws Workspace (NULL returns an empty slice)
 * @return Borrowed slice over the diverged items
 */
workspace_items_t workspace_diverged(const workspace_t *ws);

/**
 * The active items: every row of the view, each as its item
 *
 * Every path an enabled profile claims, the winning profile's claim applied, as
 * the item the load made of it — the row, the record at its path, the look and
 * the verdict over it — the clean ones too: the directory items, then the file
 * items (workspace_directories, workspace_files), for a reader whose question
 * is about an active path whatever its kind. Pure value return — no allocation,
 * no error path.
 *
 * The whole enabled set, never a command's own filter: the workspace is loaded
 * over the persistent set for every command, and a -p or a pathspec narrows what
 * the caller does with these items, afterwards and on its own (core/scope.h).
 *
 * The items are the workspace's, made in its arena at workspace_load and never
 * moved, so the slice and every item in it are valid for the workspace's lifetime.
 *
 * @param ws Workspace (NULL returns an empty slice)
 * @return Borrowed slice over the active items
 */
workspace_items_t workspace_active(const workspace_t *ws);

/**
 * The file items: the active items the view's file rows make
 *
 * workspace_active's set and lifetime, one kind of it, in filesystem_path order.
 * Pure value return — no allocation, no error path.
 *
 * Iterate via:
 *   workspace_items_t files = workspace_files(ws);
 *   for (size_t i = 0; i < files.count; i++) {
 *       const workspace_item_t *item = files.entries[i];
 *       ...
 *   }
 *
 * @param ws Workspace (NULL returns an empty slice)
 * @return Borrowed slice over the file items
 */
workspace_items_t workspace_files(const workspace_t *ws);

/**
 * The directory items: the active items the view's directory rows make
 *
 * Mirror of workspace_files(ws) for directories, in filesystem_path order — both
 * classes, since both name a path that must exist. A consumer whose question is
 * about tracking the directory rather than about it existing tests the row's
 * class (item->row->tracked, core/manifest.h). Pure value return — no allocation,
 * no error path.
 *
 * @param ws Workspace (NULL returns an empty slice)
 * @return Borrowed slice over the directory items
 */
workspace_items_t workspace_directories(const workspace_t *ws);

/**
 * The orphans: every record whose path the view lacks, as the load analyzed it
 *
 * The orphan items, each with its look and the verdict the orphan analysis wrote
 * (workspace.c workspace_analyze_orphans), in the snapshot's strcmp order: the
 * analyzed prefix, which is every orphan or none — empty on a load that declined
 * the analysis, which declines its items (workspace_options_t). Beside the active
 * items (workspace_active), the other half of what the load lends by path
 * (workspace_find). Pure value return — no allocation, no error path.
 *
 * Readers: core/cleanup.c cleanup_plan_build and core/deploy.c deploy_plan_build,
 * each by an exhaustive switch over the state — the scope exit's states, the
 * landing's — so a state added later is a build error in both engines; and
 * cmds/apply.c cmd_apply, which hands each to the coverage of the paths its line
 * names whatever its state (core/scope.h scope_coverage_t), an orphan being a
 * managed path in every one. A reader not on this list is a bug.
 *
 * @param ws Workspace (NULL returns an empty slice)
 * @return Borrowed slice over the analyzed orphans
 */
workspace_items_t workspace_orphans(const workspace_t *ws);

/**
 * The buckets a classification of the workspace's items fills
 *
 * A producer that classifies items — each into the buckets of its answer that
 * hold it: one, several (update's partition lists an item as the run's work and
 * again by its fate), or none — adds each item to its buckets as it decides it,
 * a bucket named by the slice it will be: a field of the result the producer
 * returns, or a local. Once the last is added, the fill sets every bucket's slice
 * over its items, in the order they were added — a stable grouping, with no
 * comparator and no path order. So a classification spells its buckets once, as
 * its answer's own slices: no container per bucket, no cast, and the slice every
 * reader holds (workspace_items_t).
 *
 * What the producer owes the construction:
 *   - a slice is empty ({ 0 }) when first added to, and belongs to these buckets
 *     alone until the fill: no two share one
 *   - it stays at one address, and is neither changed nor read as an answer until
 *     the fill — a copy of the struct holding it, taken before, is not the one
 *     the fill writes
 *   - the fill comes once, after the last addition, and ends the construction
 *   - totality and uniqueness are the producer's: every addition is kept, and
 *     nothing checks that each item was classified, or classified once
 * The one misuse the buckets can see dies at a slice's first addition: a slice
 * that already holds items, which the fill would overwrite.
 *
 * Three lifetimes meet here: the slice, a value wherever its holder keeps it;
 * each bucket's array, the arena's the buckets were made in, grown as items are
 * added and never moved once filled; and the items, the workspace's — an arena
 * that outlives the workspace does not extend them.
 *
 * A pass that must read what it decided while it decides keeps an index of its
 * own beside the buckets (core/cleanup.c cleanup_preflight's prunable set;
 * core/deploy.c deploy_preflight's replaced nodes, whose fates the rows beneath
 * them read); a producer that builds a new element per decision keeps typed arrays
 * of it instead (core/deploy.h deploy_preflight_t's verdicts and skips, the
 * receipts).
 *
 * Readers: core/deploy.c deploy_plan_build (through deploy_classify) and
 * deploy_preflight (the copies its clearances vouch for), core/cleanup.c
 * cleanup_plan_build and cleanup_preflight, cmds/status.c status_partition,
 * cmds/update.c update_partition. A reader not on this list is a bug.
 */
typedef struct workspace_buckets workspace_buckets_t;

/**
 * Make the buckets of one classification
 *
 * Nothing is reserved: a bucket's array is made at its first addition and grows
 * as every array in an arena grows (base/arena.h arena_grow), each outgrown array
 * left to the arena.
 *
 * @param arena Arena the buckets and every bucket's array live in: the answer's
 *              own (must not be NULL)
 * @return The buckets; never NULL
 */
workspace_buckets_t *workspace_buckets_create(arena_t *arena);

/**
 * Add an item to a bucket, after every item added to it before
 *
 * @param buckets The classification's buckets (must not be NULL)
 * @param item    The item, borrowed (must not be NULL)
 * @param slice   The bucket, as the slice the fill sets (must not be NULL; empty
 *                the first time it is added to)
 */
void workspace_buckets_add(
    workspace_buckets_t *buckets, const workspace_item_t *item, workspace_items_t *slice
);

/**
 * Fill every bucket added to: its slice, over its items in the order added
 *
 * Once, after the last addition. A slice nothing was added to is none of the
 * buckets', and keeps its { 0 }: the empty slice.
 *
 * @param buckets The classification's buckets (must not be NULL)
 */
void workspace_buckets_fill(workspace_buckets_t *buckets);

/**
 * The managed item at a path, or NULL
 *
 * An active path's item, the clean ones too — the row, the record at its path,
 * the look and the verdict — else an orphan's, where the load analyzed the orphans:
 * the union of the two lenders' items (workspace_active, workspace_orphans).
 * Declining an analysis declines its items (workspace_options_t), and an orphan
 * no analysis reached carries the verdict the partition made it with, which a
 * reader would take for a copy to prune. Found by the path's spelling, the join's
 * own key (see Identity above). NULL where the load lends no item at the path:
 * no row and no record is spelled so, the orphans went unanalyzed, or the path
 * is an item of the scan's, which the diverged items alone lend
 * (workspace_diverged). Pure value return — no allocation, no error path; the
 * item is valid for the workspace's lifetime.
 *
 * For a reader walking the disk, which meets a path cold: core/deploy.c
 * vouch_clearance, whose clearance's walk meets every entry beneath a blob row's
 * path and asks whether a landing may remove it, and on whose word (core/deploy.h
 * deploy_clearance) — on a load that declined the orphan analysis an orphan reads
 * as a stranger's and stops the walk, the safe direction; core/deploy.c
 * holdable_directory, whose landing climb meets a present ancestor and asks whether
 * the view names a directory there. Each asks its own question of the item: an
 * orphan carries no row, and an active item never takes an orphan's state. A
 * reader holding an item — the active items, the diverged items, an engine's
 * bucket, a fate — asks nothing by path. A reader not on this list is a bug.
 *
 * @param ws Workspace (NULL returns NULL)
 * @param filesystem_path Path to look up (NULL returns NULL)
 * @return The item, borrowed for the workspace's lifetime, or NULL
 */
const workspace_item_t *workspace_find(
    const workspace_t *ws,
    const char *filesystem_path
);

/**
 * Does an active path lie strictly beneath `path`?
 *
 * Whether the view holds a row beneath the path, at any depth — every directory
 * above an active path is its ancestor, not its parent alone — on disk or not:
 * read off each kind's active items in their order, one lower bound per kind —
 * workspace_find's search, asked of the paths beneath a path rather than of the
 * path. The root included: every row but one at "/" lies beneath it. Pure value
 * return — no look, no allocation, no error path. A caller that holds no workspace
 * asks the view itself (core/manifest.h manifest_active_beneath): the same rows,
 * by the same relation.
 *
 * Readers: workspace.c workspace_analyze_orphans (a directory orphan the view
 * holds a row beneath is the ancestor of an enabled row, released whatever the
 * disk holds) and workspace_obstructs (dotta's file or link the view's rows beneath
 * need a directory in the place of). A reader not on this list is a bug.
 *
 * @param ws Workspace (NULL answers false)
 * @param path Directory to ask about, as a key spells one (NULL answers false)
 * @return true where an active path lies strictly beneath it
 */
bool workspace_active_beneath(const workspace_t *ws, const char *path);

/**
 * The orphans strictly beneath `path` — the block of the analyzed orphans its
 * key opens
 *
 * At any depth, in the orphans' order, which holds the ones beneath a path in
 * one block (base/path.h path_beneath_order), never "the orphans after it": strcmp
 * puts a sibling the path merely prefixes ("d-x", "d.conf") between the path
 * and them. Pure value return — no allocation, no error path; the analyzed orphans
 * alone (workspace_orphans), so a load that declined the analysis lends none.
 *
 * Readers: core/cleanup.c cleanup_emptied — a directory orphan the load did not
 * release holds the orphans beneath it and nothing else that stays, so a run
 * empties it where each of them goes (workspace.c workspace_analyze_orphans,
 * the release by what is left); workspace_displaced_orphans, the block beneath
 * an item's own note. A reader not on this list is a bug.
 *
 * @param ws Workspace (NULL returns an empty slice)
 * @param path Directory to ask about, as a key spells one (NULL returns an empty
 *        slice)
 * @return Borrowed sub-slice of the orphans, valid for the workspace's lifetime
 */
workspace_items_t workspace_orphans_beneath(const workspace_t *ws, const char *path);

/**
 * The orphans an item's own squatter displaces — the orphans beneath its path
 * (workspace_orphans_beneath), where the load noted a squatter there and they
 * keep it; else none
 *
 * All of the block or none, so its first orphan answers for it. Each orphan beneath
 * keeps the outermost note above it (workspace_item_t's squatter_above), every
 * class reaching an orphan; and the note at the item's own path was made by a
 * look that was taken, so no note above the item reached it. Where none stands
 * above it, this note is the outermost over the whole block; where one does, it
 * is a record's memory above a row — the one note the reach rule parts from a
 * row — and the outermost over the whole block instead. An orphan's own note is
 * always the first: a record's memory reaches an orphan too. Pure value return
 * — no allocation, no error path; the analyzed orphans alone, as that block is,
 * so a load that declined the analysis lends none.
 *
 * Readers: core/cleanup.c cleanup_plan_build — a note at an orphan's path lasts
 * only as long as the orphan's record, which the run reaches only with every
 * orphan the note displaces (core/cleanup.h cleanup_plan_t). A reader not on
 * this list is a bug.
 *
 * @param ws Workspace (NULL returns an empty slice)
 * @param item An item of the workspace's (NULL returns an empty slice)
 * @return Borrowed sub-slice of the orphans, valid for the workspace's lifetime
 */
workspace_items_t workspace_displaced_orphans(
    const workspace_t *ws,
    const workspace_item_t *item
);

/* The most tags one item's line carries — six, on a deployed item: [modified],
 * [stale], [mode], [ownership], [unencrypted] and [reassigned]. A kind that
 * changed, a look that failed and a look not taken end the measure, so the fault's
 * tag and [displaced] ride beside the last two alone, and [type] beside them
 * and [stale], where Git moved the kind too, and agreement's one tag — [clean],
 * or [ancestor] on a derived rung — stands alone (workspace_item_line, whose
 * Tag Priority this counts; a tag added there is counted here). Each takes a
 * slot of the line's tags and sixteen bytes of their string: its word, its brackets
 * and the space before it. */
#define WORKSPACE_ITEM_MAX_TAGS 6

/**
 * An item's line: what its arms decide, and how a list spells it
 *
 * A value workspace_item_line makes whole. Its values are what the arms decide:
 * the tags, the words a program keys on, and the reason an orphan goes as it
 * goes — each an arm's literal — and the profile named beside the item's own, a
 * record's or a view row's string borrowed for the workspace's life, whole where
 * the metadata's room cuts a long name. Their spelling is the screen's alone:
 * the tags each bracketed, a space between, spelled as each is added — the string
 * a list prints and its legend explains (base/output.h output_list_add,
 * output_list_legend) — their one colour, the path with a directory's slash,
 * and whose it is. Apply's receipt writes a fixed directory's two claim tags in
 * the same spelling by hand (cmds/apply.c apply_print_deploy_receipt).
 */
typedef struct {
    /* What the arms decide — the values a program reads (cmds/status.c status_write_item) */
    const char *tags[WORKSPACE_ITEM_MAX_TAGS];      /* Each its arm's literal, in Tag Priority */
    size_t tag_count;                               /* How many the arms wrote, one at least */
    const char *reason;                             /* Why an orphan goes as it goes, or NULL */
    const char *other;                              /* The profile named beside the item's, or NULL */

    /* Their spelling — what a list prints */
    char tag_string[WORKSPACE_ITEM_MAX_TAGS * 16];  /* The tags as a list shows them: "[modified] [stale]" */
    output_color_t color;                           /* The tags' one colour */
    char path[PATH_MAX + 1];                        /* Where it stands, a directory's with its slash */
    char metadata[256];                             /* Whose it is: "from p", "p → q", "in p", … */
} workspace_line_t;

/**
 * Make an item's line, from the item alone
 *
 * The one way an item is printed, so one item reads alike, in one colour, wherever
 * it is listed. Two phrases are its callers' to compose onto the metadata: the
 * blob standing over an overridden copy, which the item keeps (workspace_item_t's
 * blob_above) and status names whole, its path no room of the line's (cmds/status.c
 * status_print_workspace); and the claim that takes a deleted path's place, read
 * off the view — a question about the commit update is making, which no load
 * answers (cmds/update.c update_print_preview).
 *
 * Readers: cmds/status.c status_print_manifest and status_print_workspace, every
 * section's rows and the legends beneath them, and status_write_item, an item's
 * values alone — its tags, its reason and its other profile, never their spelling;
 * cmds/update.c update_print_preview and cmd_update's places not scanned;
 * cmds/apply.c apply_print_cleanup_preview, a released file's row, its path and
 * what let it go. A reader not on this list is a bug.
 *
 * Clean (DEPLOYED, and the route CLEAN — workspace_item_route): one tag, the
 * only one that renders agreement, and only status's full listing hands such an
 * item over (cmds/status.c status_print_manifest; every other caller renders
 * diverged items). "clean" on a row compared and found agreeing; "ancestor" on
 * a derived rung, which was compared with nothing (core/manifest.h
 * manifest_is_derived).
 *
 * Tag Priority (for DEPLOYED state with divergence):
 *   0. "displaced" - The path's one tag when a squatter stands above it
 *      (workspace_displaced_t): nothing there was looked at, so the item carries
 *      no path bit, and no tag read off a look — 1 to 3, the claim axes, 5 —
 *      can be its. What no look decides still rides: "unencrypted", the blob
 *      against the policy, and "reassigned", the record against the row. The
 *      ORPHANED arm carries "displaced" as a rider, ranked where cleanup_verdict
 *      ranks it — after [absent], before the bits — because a displaced orphan
 *      carries no bits at all and the bare arm would colour it as a prune
 *   1. "type" - Another kind than the row's stands, most severe. The claim is
 *      never asked of it — each analysis returns at another kind before the claim
 *      (core/workspace.c workspace_analyze_file, workspace_analyze_directory) —
 *      so "mode" and "ownership" never ride beside it
 *   2. "modified" - Disk's bytes are not the ones dotta last confirmed, nor the
 *      row's where it confirmed none: the route says whose — a capture, a conflict,
 *      unconfirmed (workspace_item_route)
 *   3. "stale" - Git's side differs from what dotta last saw or left, the bytes,
 *      the kind or a claim
 *   4. Secondary: "mode", "ownership" - the claim axes that differ, whoever moved
 *      them; "unencrypted" - the blob against the policy, beside "displaced" too
 *   5. "locked" / "unreadable" / "unverified" - The look that failed, worded by
 *      the item's fault (workspace_fault_t) so one path reads the same word
 *      wherever it is listed. What settles it is the block's to say, in its own
 *      words, not the row's
 *   6. "reassigned" - A pending reassignment (workspace_reassigned), last and
 *      beside any of the above: the record against the row, and the look only
 *      where the record is of another kind
 *
 * The orphans a measure may reach — ORPHANED, OVERRIDDEN and OBSTRUCTING — take
 * one ladder after their state's word: absence, [displaced], the failed look,
 * [modified], then the claim axes, with [relocated] beside them. Absence,
 * [displaced] and [relocated] reach an orphan alone, an overridden copy and a
 * node being looked at by construction, and the relocation read asked only of
 * an owned directory and of an owned file its history leaves dotta's to prune.
 * The kind is none of theirs: another node where dotta's stood is released before
 * any measure, its [type] beside [released].
 *
 * The colour, one a line. A deployed row's is ranked once its words are written,
 * the first rung that answers winning:
 *   RED       another kind stands: [type]
 *   MAGENTA   the blob's violation, [unencrypted] — any landing of it writes the
 *             plaintext, a cost the cyan of apply's work would hide — or a look
 *             that failed, its fault's word
 *   CYAN      apply's work at no cost to the user: the route STALE, Git's move
 *             disk has not followed, its claims riding or not, and REASSIGNED,
 *             which apply acknowledges in the record alone (workspace_item_route)
 *   YELLOW    every other: an edit, the user's own claim, bytes no base proves,
 *             and [displaced], whose squatter's own row carries the path's severity
 * Each rung reads what the words beside it were written from, and none reads
 * more than they say: a displaced item carries no path bit (workspace_displaced_t),
 * and a look that failed leaves none (divergence_type_t). Every other line takes
 * its state's colour: [undeployed] cyan, apply's at no cost, and magenta beside
 * [unencrypted]; [deleted] red; [new] cyan; [released], and a place the scan
 * could not look, magenta; [clean] green and [ancestor] dim; and an orphan's by
 * its ladder — absent cyan, [displaced] or a failed look magenta, an edit red,
 * a claim yellow, and nothing moved red, a removal coming: cleanup's prune, the
 * replace of a node by the landing beneath it, the clearance of a copy by the
 * landing above it.
 *
 * The function handles special cases:
 *   - ENCRYPTION is the one divergence a row carries where nothing was measured
 *     at its path: an UNDEPLOYED row — the copy is not on disk to have diverged
 *     from, but the blob apply is about to write violates the policy, and that
 *     is worth saying before it lands — and a displaced one, whose path no look
 *     reached and whose blob is Git's all the same
 *   - Two tags ride an UNDEPLOYED row off its record, no bit standing for either,
 *     each a reason its absence is no deletion of the row's (core/workspace.c
 *     classify_absent): "stale", where Git moved past what dotta last saw at
 *     the path (workspace_stale), apply-side work, and "reassigned", where the
 *     record dotta owns names another profile (workspace_reassigned). A DELETED
 *     row carries neither: its record is the row's own profile's, and confirmed
 *     the content the view holds
 *
 * The path is the item's filesystem path, a directory's with its trailing slash
 * (include/types.h path_kind_suffix): the kind the claim names, never the
 * occupant's, so a squatted directory keeps its slash and the tag names the
 * squatter.
 *
 * Metadata Format, and the value each phrase keeps:
 *   - "from {profile}" - Standard source profile
 *   - "{old} → {new}" - A pending reassignment (workspace_reassigned), on a
 *     deployed row and on an undeployed one: `other` is {old}, the record's
 *   - "in {profile}" - For the scan's items: a new file, and a place the scan
 *     could not look, whose one tag is the fault's word, beside the join's "from"
 *     line where both stand at one path
 *   - "deleted from {profile}" - An orphan its profile's history says update
 *     deleted (workspace_item_t's departure), whose prune is the one coming:
 *     `reason` is "deleted"
 *   - On a released item, what let it go wherever the item can say: "removed
 *     from {profile}", "not in {profile}'s history" or "{profile} has no branch"
 *     — the history's three answers that keep a file's copies, `reason` "removed",
 *     "not-in-history" or "no-branch" — else "from {profile}, never deployed",
 *     the ownership gate's, `reason` "never-deployed"; "from {profile}" on the
 *     entry's release and a directory's, by what it holds, which the item cannot
 *     tell apart and the legend names (cmds/status.c status_print_workspace) —
 *     and apply's preview says a released file's in the same words (cmds/apply.c
 *     apply_print_cleanup_preview)
 *   - "from {profile}" on an overridden copy: `other` is the profile of the blob
 *     standing over it (workspace_item_t's blob_above), whose phrase its caller
 *     composes, the blob's path beside it
 *
 * The metadata's room is 256 bytes: a profile name past about 120 characters is
 * cut on a reassignment's line, both names riding it, and past about 250 on any
 * other; `other` keeps it whole.
 *
 * A pure function of the item.
 *
 * @param item Workspace item (must not be NULL)
 * @return The item's line
 */
workspace_line_t workspace_item_line(const workspace_item_t *item);

/**
 * The record of a node seen or put under a row: its key, binding and kind, and
 * the claim it is handed — no content, never owned
 *
 * What dotta writes of a path where its row's own kind of node stands and dotta
 * holds no record of that node — none, or one of a node the look found gone:
 * the row it reconciles the path against, and nothing it did there. The claim
 * is the caller's, what dotta saw standing there or put there: the look's at a
 * first observation, in a capture's words (workspace_load), and at an ownership
 * event the node its write left, before the claims it landed are learned onto
 * it (workspace_anchor). An ownership event is this record with the row's content
 * — its blob, under the stat the event stands on — and the event's stamp; a
 * learning of the content adds the content alone (workspace_load). The key and
 * the binding are the row's strings, the view's own, borrowed for as long as
 * the view lives; the names are the caller's.
 *
 * Readers: core/workspace.c workspace_flush (a first observation, over no record
 * or one of another kind) and workspace_anchor (an ownership event's record). A
 * reader not on this list is a bug.
 */
static inline state_record_t workspace_observation(
    const manifest_row_t *row, mode_t mode, const char *owner, const char *group
) {
    return (state_record_t){
        .filesystem_path = row->filesystem_path,
        .storage_path = row->storage_path,
        .profile = row->profile,
        .kind = workspace_type_occupant(row->type),
        .mode = mode,
        .owner = owner,
        .group = group,
    };
}

/**
 * Anchor an active path: its ownership event, written as a fresh record the item
 * holds once the statement lands
 *
 * The event's record is the node its write left (workspace_observation) — the
 * row's, at the row's mode, which every event lands, and no owner, the claim
 * the run's own creation stands on — with the row's words learned on each claim
 * axis the event established, as a learning writes them (workspace_learn), the
 * row's blob under the stat the event stands on, and the event's stamp. So its
 * claim is the row's on each axis the event's write landed — the mode on every
 * event, the ownership where its write applied the row's pair (core/deploy.h
 * deploy_claims_landed) — and none on an ownership it did not land: the claim
 * the run's own creation stands on, save in a run that holds root, wherever the
 * node is not one its write gave an owner — a creation a refused syscall raised,
 * or another's directory a fix moved an owned record onto (stated). Built before
 * the statement, written over whatever stood (core/state.h state_write), and
 * pointed at by the item once the statement landed, so item->record reads the
 * post-write record. The record the item held before the event is never written:
 * a reader that took it earlier — apply's reassignment names — reads what the
 * load read, whenever it reads.
 *
 * The workspace-scope writer for ownership events — add and update build theirs
 * from their captures, what each committed, and write it through state_write
 * directly (the header's exception: add loads no workspace, and nothing reads
 * update's after its record write). Its callers, in cmds/apply.c, each holding
 * the item:
 *   - cmd_apply's adoption and acknowledgement loops, over the clean items (an
 *     ownership event on a file's first claim, and the acknowledgement of a clean
 *     row the record has yet to follow, a file's or a tracked directory's — the
 *     record's binding becomes the row's, whichever half of it moved: another
 *     profile's row, or another name of the same profile that the view gave the
 *     path to)
 *   - apply_write_record, the record phase (an ownership event after a write: a
 *     file deployed, a directory created — where nothing stood, in a squatter's
 *     place, or as the parent of a planned path — and a directory fixed in place
 *     whose owned record of its node names another row (workspace_unacknowledged),
 *     which follows the row as a clean one's does)
 * Learnings are not ownership events and do not come through here: they are the
 * load's (workspace_load), and workspace_learn's for a directory apply fixed.
 *
 * @param ws Workspace (must not be NULL, state must be open)
 * @param item The active item whose path is anchored (must not be NULL; a row's,
 *             with a non-zero blob for a file row), as the workspace lent it:
 *             the record is this item's from the write on, its strings borrowed
 *             from the item's row, the view's own, for the workspace's lifetime
 * @param stat The stat of the moment the row's content was established on disk,
 *             taken by the code that established it: the analysis's own for an
 *             adoption or acknowledgement, the one its comparison stood on
 *             (workspace_item_t's stat); the deploy receipt's triple for a file
 *             deployment — the executor's fstat of the bytes it wrote, distilled
 *             at the write (state_stat_from_write: authorship vouches for it,
 *             no closed second needed), UNSET for a symlink (created by path,
 *             no descriptor exists to describe it); UNSET for a directory, which
 *             confirms no content. Never a fresh lstat: a look taken here binds
 *             whatever stands at the path now to a verdict from earlier.
 * @param axes The claim axes the event established, by their divergence bits:
 *             deploy_claims_landed's for a write; the whole claim for an adoption
 *             or an acknowledgement, which stands on a clean look (an owner this
 *             host cannot resolve is never clean: core/workspace.c
 *             workspace_compare_ownership)
 * @param now Timestamp of the event (must be > 0: a record stamped 0 is one dotta
 *            never owned)
 * @return The write's failure, naming the path, or NULL on success
 */
error_t workspace_anchor(
    workspace_t *ws,
    const workspace_item_t *item,
    state_stat_t stat,
    divergence_type_t axes,
    time_t now
);

/**
 * Learn the claims a fix set: the path's record written as a fresh one the item
 * holds once the statement lands
 *
 * The record the item holds, with the row's claim on each axis named — the mode
 * (DIVERGENCE_MODE), the owner and group (DIVERGENCE_OWNERSHIP) — and its own
 * on the rest: what the flush learns of a claim a look found disk standing on,
 * made here by a fix. Built before the statement, written whole over the record
 * it replaces (core/state.h state_write), and pointed at by the item once the
 * statement landed; the record the item held before is never written. The axes
 * are the caller's, established where it stood: this writes what it is handed
 * and asks nothing again.
 *
 * Never an ownership event: the binding and the stamp are the record's own, so
 * a pending reassignment keeps reading as one, and a directory the user created
 * is never handed to the prune.
 *
 * One caller, holding the item: cmds/apply.c apply_write_record, apply's record
 * phase, for the claims a fix set on a tracked directory it converged in place
 * — never the content, which only a load's comparison proves.
 *
 * @param ws Workspace (must not be NULL, state must be open)
 * @param item The active item the fix converged (must not be NULL; a row's, whose
 *             record stands wherever axes is not NONE)
 * @param axes The claim axes the fix established, by their divergence bits (NONE
 *             writes nothing, and the item keeps its record)
 * @return The write's failure, naming the path, or NULL on success
 */
error_t workspace_learn(
    workspace_t *ws,
    const workspace_item_t *item,
    divergence_type_t axes
);

#endif /* DOTTA_WORKSPACE_H */
