/**
 * apply.c - Apply profiles to filesystem
 */

#include "cmds/apply.h"

#include <config.h>
#include <ctype.h>
#include <git2.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <string.h>

#include "base/arena.h"
#include "base/args.h"
#include "base/array.h"
#include "base/error.h"
#include "base/hashmap.h"
#include "base/output.h"
#include "base/path.h"
#include "base/refspec.h"
#include "cmds/completion.h"
#include "core/cleanup.h"
#include "core/deploy.h"
#include "core/manifest.h"
#include "core/profiles.h"
#include "core/scope.h"
#include "core/state.h"
#include "core/workspace.h"
#include "infra/input.h"
#include "sys/identity.h"
#include "utils/hooks.h"

#define LIST_LIMIT 20  /* Every capped list in this file trims here. */

/**
 * A failed read's word, by its fault (core/workspace.h workspace_fault_t) — apply's
 * own: "cannot verify" beside "modified locally", never the status tag
 *
 * One producer for every line that words a read that failed, so one path reads
 * the same way in both previews. Readers: apply_print_deploy_skips (an UNREADABLE
 * row), apply_print_cleanup_skips (an UNVERIFIED orphan), apply_consent_label
 * (a landing's orphan whose read failed). A reader not on this list is a bug.
 */
static const char *apply_fault_label(workspace_fault_t fault) {
    switch (fault) {
        case WORKSPACE_FAULT_LOCKED:     return "locked";
        case WORKSPACE_FAULT_UNREADABLE: return "unreadable";
        case WORKSPACE_FAULT_NONE:
        case WORKSPACE_FAULT_UNVERIFIED: return "cannot verify";
    }

    CHECK_ARG(false, "a fault no enumerator names");
}

/**
 * Why only --force removes a landing's orphan, in the words its siblings use
 *
 * Dotta's node above a row, or a copy a row's clearance met beneath it
 * (core/deploy.h deploy_clearance's NEEDS_FORCE): the failed read's word
 * (apply_fault_label), then the edit, and what is left is one whose record holds
 * no confirmation — the record's state, never its history: a release forgets a
 * confirmation with the record. Read by the two TYPE lines that name one
 * (apply_print_deploy_skips): the node's own, and a row's beside the copy it names.
 */
static const char *apply_consent_label(const workspace_item_t *orphan) {
    if (orphan->fault != WORKSPACE_FAULT_NONE) {
        return apply_fault_label(orphan->fault);
    }

    return (orphan->divergence & DIVERGENCE_CONTENT)
        ? "changed since deployment" : "not confirmed by dotta";
}

/**
 * A consent skip's label at its row's own path, in its route's word
 * (core/workspace.h workspace_route_t, the words on screen)
 *
 * One producer for the two reasons --force lifts there, so a kind and an edit
 * read alike wherever they route alike: deploy keeps the decision, the route
 * the characterization (workspace_item_route). What moved is the route's — both
 * sides, Git's alone, a kind no capture commits, bytes no base proves — and two
 * arms say more than their route: a conflict's, where Git's move is the path's
 * own profile, whatever else of the path moved with it (core/workspace.h
 * divergence_type_t), its row then naming both; and the capture's, by the bit,
 * the kind first: TYPE never rides beside CONTENT, each analysis ending its measure
 * at another kind. Readers: apply_print_deploy_skips' TYPE line at the row's
 * own path, and its CONTENT line. A reader not on this list is a bug.
 */
static const char *apply_route_label(const workspace_item_t *item) {
    switch (workspace_item_route(item)) {
        case WORKSPACE_ROUTE_CONFLICT:
            return workspace_reassigned(item->row, item->record, item->occupant)
                ? "changed on disk and reassigned" : "changed in Git and on disk";
        case WORKSPACE_ROUTE_STALE:
            /* A TYPE skip's alone: dotta's own directory, which Git retyped,
             * held back by a copy beneath it that only --force removes */
            return "changed in Git";
        case WORKSPACE_ROUTE_KIND:
            return "a different kind";
        case WORKSPACE_ROUTE_UNCONFIRMED:
            return "unconfirmed";
        case WORKSPACE_ROUTE_CAPTURE:
            return (item->divergence & DIVERGENCE_TYPE)
                ? "type changed locally" : "modified locally";
        case WORKSPACE_ROUTE_CLEAN:
        case WORKSPACE_ROUTE_DISPLACED_TRACKED:
        case WORKSPACE_ROUTE_DISPLACED_DERIVED:
        case WORKSPACE_ROUTE_DISPLACED_STALE:
        case WORKSPACE_ROUTE_DISPLACED_CONFLICT:
        case WORKSPACE_ROUTE_UNVERIFIABLE:
        case WORKSPACE_ROUTE_KIND_DERIVED:
        case WORKSPACE_ROUTE_MERGE:
        case WORKSPACE_ROUTE_REASSIGNED:
            break;
    }

    /* A failed look is UNREADABLE's skip, a derived rung is never planned, an
     * edit apply keeps waits on no consent, a clean or reassigned row is no work,
     * and a row beneath a squatter takes the squatter's ancestor (core/deploy.c
     * check_ancestry) */
    CHECK_ARG(
        false, "a consent skip at its row's own path routes where consent waits"
    );
}

/**
 * Print the view's health, as much of it as the line takes: what the view holds
 * and stands no row for, a section each — the claims this machine cannot place,
 * the names a profile holds for a path it also names otherwise, the claims a
 * profile's own claims leave no room — and the enabled profiles it found no branch
 * for
 *
 * Each subject is asked of what it carries, as any subject is (core/scope.h): a
 * claim of its names, each section saying which, and a profile with no branch
 * of itself alone. -e plays no part: it withholds what a run would do to a path
 * the line takes, where a section says what the line takes that no run lands.
 *
 * Sections in the shape this screen gives every other set of paths it will not
 * touch — the header, the paths, then the cost and the way out on their own lines
 * — rather than a warning and a hint, which is how this file speaks about a run
 * and not about a list of paths. The slices arrive grouped by profile, so each
 * listing reads by profile unsorted, and each caps where every list in this file
 * caps. The repairs name neither a profile nor a path: a line above names every
 * profile that carries one, so a filled name would read as the only one, and a
 * path holding a space would paste into a command it breaks.
 */
static void apply_print_health(output_t *out, const scope_t *scope, const manifest_t *view) {
    /* The claims the view could not place, each one the line takes: no row stands
     * for them, so they are in no bucket of the plan. Asked by its name alone,
     * the one key a claim with no place has (core/scope.h scope_accepts_path: a
     * name the caller does not have is NULL), so no filesystem path takes one. */
    manifest_unbound_t unbound = manifest_unbound(view);

    size_t unplaced = 0;
    for (size_t i = 0; i < unbound.count; i++) {
        const manifest_unbound_claim_t *claim = &unbound.entries[i];
        if (scope_accepts_path(scope, claim->profile, NULL, claim->storage_path, claim->kind)) {
            unplaced++;
        }
    }
    if (unplaced > 0) {
        output_section(out, OUTPUT_NORMAL, "Paths with no target");

        size_t shown = 0;
        for (size_t i = 0; i < unbound.count && shown < LIST_LIMIT; i++) {
            const manifest_unbound_claim_t *claim = &unbound.entries[i];
            if (!scope_accepts_path(
                scope, claim->profile, NULL, claim->storage_path, claim->kind
                )) {
                continue;
            }

            shown++;
            output_print(
                out, OUTPUT_NORMAL, "  {yellow}✗{reset} %s%s {dim}(from %s){reset}\n",
                claim->storage_path, path_kind_suffix(claim->kind), claim->profile
            );
        }
        if (unplaced > LIST_LIMIT) {
            output_print(out, OUTPUT_NORMAL, "  ... and %zu more\n", unplaced - LIST_LIMIT);
        }
        output_info(
            out, OUTPUT_NORMAL,
            "  Their profile has no target here, so nothing lands them"
        );
        output_info(
            out, OUTPUT_NORMAL,
            "  Set one with 'dotta profile enable <profile> --target <path>'"
        );
    }

    /* Its sibling: the paths a profile holds for a path it also names otherwise,
     * each one the line takes. These are in no bucket either: the group's kept
     * name is the one that can stand there, wherever no other claim stands over
     * it, and the rest are in the profile and in no row. Asked of both keys it
     * carries, as a managed path is: its own name, and the path every name of
     * its group resolves to. `--dry-run` is the safety on the way out: dropping
     * a directory name takes every claim beneath it, and the preview shows that
     * rather than asserting it. */
    manifest_unkept_t unkept = manifest_unkept(view);

    size_t unused = 0;
    for (size_t i = 0; i < unkept.count; i++) {
        const manifest_unkept_claim_t *claim = &unkept.entries[i];
        if (scope_accepts_path(
            scope, claim->profile, claim->filesystem_path, claim->storage_path, claim->kind
            )) {
            unused++;
        }
    }
    if (unused > 0) {
        output_section(out, OUTPUT_NORMAL, "Unused paths");

        size_t shown = 0;
        for (size_t i = 0; i < unkept.count && shown < LIST_LIMIT; i++) {
            const manifest_unkept_claim_t *claim = &unkept.entries[i];
            if (!scope_accepts_path(
                scope, claim->profile, claim->filesystem_path, claim->storage_path, claim->kind
                )) {
                continue;
            }

            shown++;
            output_print(
                out, OUTPUT_NORMAL, "  {yellow}✗{reset} %s%s {dim}(from %s){reset}\n",
                claim->storage_path, path_kind_suffix(claim->kind), claim->profile
            );
        }
        if (unused > LIST_LIMIT) {
            output_print(out, OUTPUT_NORMAL, "  ... and %zu more\n", unused - LIST_LIMIT);
        }
        output_info(
            out, OUTPUT_NORMAL,
            "  The same profile names each of these places otherwise; "
            "'dotta status -v' pairs them"
        );
        output_info(
            out, OUTPUT_NORMAL,
            "  Drop one with 'dotta remove --dry-run <profile> <path>'"
        );
    }

    /* The third: the claims a profile's own claims leave no room, each one the
     * line takes — in its tree, a directory claim a file of the same profile
     * stands at or above; on this machine, where two of its labels place one
     * chain, a claim beneath its own standing file, or its own file whose place
     * the claims beneath it take. No row stands for any of them, so no plan lands
     * one. Asked by its name alone, as a claim placed nowhere is: the claim carries
     * no place, so no filesystem path takes one, and status annotates its profile
     * on every run. Which verb keeps which turns on the pair's shape, which only
     * the pair shows: status -v pairs them, and its legend keys each remedy to
     * the shape, where one line here would have to be all three. */
    manifest_contradicted_t contradicted = manifest_contradicted(view);

    size_t voided = 0;
    for (size_t i = 0; i < contradicted.count; i++) {
        const manifest_contradicted_claim_t *claim = &contradicted.entries[i];
        if (scope_accepts_path(scope, claim->profile, NULL, claim->storage_path, claim->kind)) {
            voided++;
        }
    }
    if (voided > 0) {
        output_section(out, OUTPUT_NORMAL, "Contradicted paths");

        size_t shown = 0;
        for (size_t i = 0; i < contradicted.count && shown < LIST_LIMIT; i++) {
            const manifest_contradicted_claim_t *claim = &contradicted.entries[i];
            if (!scope_accepts_path(
                scope, claim->profile, NULL, claim->storage_path, claim->kind
                )) {
                continue;
            }

            shown++;
            output_print(
                out, OUTPUT_NORMAL, "  {yellow}✗{reset} %s%s {dim}(from %s){reset}\n",
                claim->storage_path, path_kind_suffix(claim->kind), claim->profile
            );
        }
        if (voided > LIST_LIMIT) {
            output_print(out, OUTPUT_NORMAL, "  ... and %zu more\n", voided - LIST_LIMIT);
        }
        output_info(
            out, OUTPUT_NORMAL,
            "  Another claim of the same profile leaves each no room, so nothing "
            "lands them"
        );
        output_info(
            out, OUTPUT_NORMAL,
            "  'dotta status -v' pairs each with its file or directory, and says how to "
            "keep one or the other"
        );
    }

    /* The fourth: an enabled profile the build found no branch for contributes
     * nothing, so what it deployed is an orphan no branch backs, which cleanup
     * releases — named here, where a release would otherwise read as having no
     * cause. A row is the profile, so the repairs name it as generically as the
     * three above. Asked by the profile filter alone, the scope's rule for a
     * subject that carries no path (core/scope.h scope_accepts_profile): a path
     * named on its own narrows no profile, and a -p — which never names one with
     * no branch — or a lone profile:path leaves each out. */
    manifest_missing_t missing = manifest_missing(view);

    size_t branchless = 0;
    for (size_t i = 0; i < missing.count; i++) {
        if (scope_accepts_profile(scope, missing.entries[i])) branchless++;
    }
    if (branchless > 0) {
        output_section(out, OUTPUT_NORMAL, "Profiles with no branch");

        size_t shown = 0;
        for (size_t i = 0; i < missing.count && shown < LIST_LIMIT; i++) {
            const char *profile = missing.entries[i];
            if (!scope_accepts_profile(scope, profile)) continue;

            shown++;
            output_print(out, OUTPUT_NORMAL, "  {yellow}✗{reset} %s\n", profile);
        }
        if (branchless > LIST_LIMIT) {
            output_print(out, OUTPUT_NORMAL, "  ... and %zu more\n", branchless - LIST_LIMIT);
        }
        output_info(
            out, OUTPUT_NORMAL,
            "  Enabled, but Git holds no branch for them, so they contribute nothing"
        );
        output_info(
            out, OUTPUT_NORMAL,
            "  Drop one with 'dotta profile disable <profile>', or bring its branch "
            "back with 'dotta sync <profile>' where the remote holds it"
        );
    }
}

/**
 * Print the deploy skips: what the run will not do, and why
 *
 * The skips are reported and the run goes on: the verdicts already exclude them,
 * so nothing downstream re-checks. One section for every skip, both kinds, a
 * directory row by its slash as status's lines name it (path_kind_suffix) and a
 * path a reason names in its parenthesis bare, in path order, the order preflight
 * decides them in — a skipped squatter precedes the rows beneath it, which is
 * the reading order — capped like every preview list (one skipped squatter takes
 * its whole subtree with it, so this one has a multiplier cleanup's uncapped
 * block does not). The header is the block's only prose, as it is in every block
 * on both sides: no one sentence covers both families here — the consent skips
 * --force lifts and the hard blocks it does not — and "not deployed" would say
 * the header again. Each row names its own reason, and the remedies close.
 *
 * Two line families. The landing and occupancy reasons keep their exact
 * parentheticals — facts about the path's surroundings, no profile — and a
 * clearance's stop is one of them, naming the entry its walk stopped at, at the
 * row's path or beneath it (core/deploy.h deploy_blocker_t): not dotta's to remove,
 * not writable, or not readable, by the bits there. The row-fact reasons read
 * the way cleanup's skip block three lines away reads: a short label, then the
 * profile whose claim goes undelivered — red where content or type moved away
 * from the row, yellow where dotta cannot vouch for what stands there. The two
 * reasons --force lifts read the row's route at its own path, a kind as an edit
 * (apply_route_label — one producer for the characterization; deploy keeps its
 * decision): modified locally, or type changed locally, where only disk moved
 * over a base, changed in Git and on disk where both sides did, changed on disk
 * and reassigned where Git's half is the path's own profile — the one row that
 * names two, from the profile whose copy was edited to the row's — unconfirmed
 * where no base of the row's profile proves the edit, a different kind where no
 * capture commits what stands, and changed in Git where Git alone moved and a
 * copy beneath the row holds it back. An UNREADABLE label reads the item's fault
 * the same way (apply_fault_label — locked, unreadable, or the plain "cannot
 * verify"). Every skip carries its row's item (deploy_skip_t), and at a row's
 * own path the three are path rungs, asked only where the ancestry did not answer,
 * so each reads a look at that path — a TYPE or a CONTENT one DEPLOYED, something
 * standing there and no path bit surviving absence, which makes the route read
 * total here. A TYPE whose clearance met a copy only --force removes names that
 * copy after the profile, and why (apply_consent_label).
 *
 * Dotta's node above rows the run keeps carries no row (core/deploy.h
 * deploy_skip_reason_t: its two reasons). Its PERMISSION reads the landing's
 * sentence, as a row's does; its TYPE says where it stands — in the way of the
 * paths beneath it — and why only --force replaces it, off its own measure
 * (apply_consent_label). The rows beneath a squatter follow it, each in its class
 * (core/deploy.c check_ancestry): beneath one the run skipped for --force (TYPE),
 * the displaced class's predicate, the squatter named by its path — not looked
 * at, beneath it (core/workspace.h workspace_displaced_t) — its own line above
 * saying why it stays and naming the remedy for both; beneath any other (ANCESTOR),
 * the landing's sentence, the squatter not a directory — the one line that names
 * it where the run gives the squatter no fate, out of its scope or a rung no
 * plan holds.
 *
 * The remedies close the block, indented under the rows the way every block closes:
 * each a way out one of its rows has, one line a family, printed once where a
 * row present has it and true of every row it names — gated by what is actually
 * present: the reasons, the routes the consent rows read, the class of a named
 * squatter the run gives no fate (the skip's ancestry), and the read a line names.
 * No line says "by hand" alone: an incapacity's row already names the path a
 * hand would open, as a refused prune's does (apply_print_cleanup_refused), so
 * the hand is named only beside a second way out the row does not name. A row
 * read at a commit names apply's own way at that commit, and no verb that commits
 * to the head the run did not read: at a head the run's view is every verb's,
 * at a commit only the line's. Beyond the verdicts the block asks three facts
 * of the run: whether it holds root (identity()->privileged), whether encryption
 * is on (config->encryption_enabled), and the commit each profile was read at
 * (revisions, cmds/apply.h cmd_apply_options_t). '-e' is how to ignore a skip,
 * not how to remedy one. The block sits between the deploy preview and cleanup's,
 * so each engine tells its story the same way — what it will do, then what it
 * will not and why. No total-count line: the exit error's message is the count's
 * one home.
 */
static void apply_print_deploy_skips(
    output_t *out, const config_t *config, const deploy_preflight_t *verdicts,
    const hashmap_t *revisions
) {
    if (verdicts->skipped.count == 0) return;

    /* The block opens at the level of its lowest row: a row the run could not
     * deliver is one the exit counts (core/deploy.h deploy_skip_needs_force),
     * told at every level, and a row --force would take is the report's */
    output_verbosity_t header_level = OUTPUT_NORMAL;
    for (size_t i = 0; i < verdicts->skipped.count; i++) {
        if (!deploy_skip_needs_force(verdicts->skipped.entries[i].reason)) {
            header_level = OUTPUT_QUIET;
            break;
        }
    }
    output_section(out, header_level, "Skipped paths");

    for (size_t i = 0; i < verdicts->skipped.count && i < LIST_LIMIT; i++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[i];
        const char *path = s->item->filesystem_path;

        /* The row's level, by the split the exit reads: one it counts names its
         * own path and cause, at every level */
        const output_verbosity_t row_level = deploy_skip_needs_force(s->reason)
            ? OUTPUT_NORMAL : OUTPUT_QUIET;

        switch (s->reason) {
            case DEPLOY_SKIP_PERMISSION: {
                if (s->blocker.path) {
                    /* A directory the clearance would empty, its bits refusing
                     * the removals in it */
                    output_print(
                        out, row_level, "  {red}✗{reset} %s%s (%s is not writable)\n",
                        path, path_kind_suffix(s->item->item_kind), s->blocker.path
                    );
                } else if (s->ancestor) {
                    /* The landing, by the bit that refused: its search where
                     * the row's own look was refused beneath it — the climb reached
                     * the landing, so nothing above it refused — else its write.
                     * The look is the load's, as a refused prune's sentence reads
                     * its own (apply_print_cleanup_refused): a chmod between
                     * the two words the other bit (stated) */
                    output_print(
                        out, row_level, "  {red}✗{reset} %s%s (%.*s %s)\n",
                        path, path_kind_suffix(s->item->item_kind), (int) s->ancestor, path,
                        s->item->occupant == FS_OCCUPANT_UNKNOWN
                            ? "is not searchable" : "is not writable"
                    );
                } else {
                    output_print(
                        out, row_level, "  {red}✗{reset} %s%s (ancestry cannot be reached)\n",
                        path, path_kind_suffix(s->item->item_kind)
                    );
                }
                break;
            }

            case DEPLOY_SKIP_FOREIGN: {
                /* Why the run may not hold the directory or the edit where it
                 * stands (core/deploy.c holdable) — a path rung's, so the look
                 * was at this very path: the run's own, whose bits refuse the
                 * read the fix opens it with, or another's, said by who holds
                 * it — by name where this host has one, by number where it does
                 * not. A screen names what it can. */
                if (identity_may_chmod(identity(), s->item->st.st_uid)) {
                    output_print(
                        out, row_level, "  {red}✗{reset} %s%s (not readable)\n",
                        path, path_kind_suffix(s->item->item_kind)
                    );
                    break;
                }

                const struct passwd *pwd = getpwuid(s->item->st.st_uid);
                if (pwd && pwd->pw_name) {
                    output_print(
                        out, row_level, "  {red}✗{reset} %s%s (owned by %s)\n",
                        path, path_kind_suffix(s->item->item_kind), pwd->pw_name
                    );
                } else {
                    output_print(
                        out, row_level, "  {red}✗{reset} %s%s (owned by uid %u)\n",
                        path, path_kind_suffix(s->item->item_kind), (unsigned) s->item->st.st_uid
                    );
                }
                break;
            }

            case DEPLOY_SKIP_ANCESTOR: {
                output_print(
                    out, row_level, "  {red}✗{reset} %s%s (%.*s is not a directory)\n",
                    path, path_kind_suffix(s->item->item_kind), (int) s->ancestor, path
                );
                break;
            }

            case DEPLOY_SKIP_OCCUPIED: {
                /* What the clearance met that no landing removes, named: an entry
                 * dotta keeps no record of a landing's (core/deploy.h
                 * deploy_blocker_t) */
                output_print(
                    out, row_level, "  {red}✗{reset} %s%s (%s is not dotta's to remove)\n",
                    path, path_kind_suffix(s->item->item_kind), s->blocker.path
                );
                break;
            }

            case DEPLOY_SKIP_TYPE: {
                output_colored(out, row_level, OUTPUT_COLOR_RED, "  ⚠");
                output_print(out, row_level, " %s%s ", path, path_kind_suffix(s->item->item_kind));
                if (!s->item->row) {
                    /* Dotta's node, which no row stands at: why its replace waits
                     * for --force */
                    output_colored(
                        out, row_level, OUTPUT_COLOR_RED,
                        "(in the way of the paths beneath it: %s, from ",
                        apply_consent_label(s->item)
                    );
                } else if (s->ancestor) {
                    /* Beneath a squatter the run skipped, its class taken: the
                     * displaced class's predicate, the squatter by its path,
                     * its own line above */
                    output_colored(
                        out, row_level, OUTPUT_COLOR_RED, "(not looked at, beneath %.*s from ",
                        (int) s->ancestor, path
                    );
                } else {
                    output_colored(
                        out, row_level, OUTPUT_COLOR_RED, "(%s from ", apply_route_label(s->item)
                    );
                    if (workspace_item_route(s->item) == WORKSPACE_ROUTE_CONFLICT &&
                        workspace_reassigned(s->item->row, s->item->record, s->item->occupant)) {
                        /* The reassignment the label says, from whose copy it
                         * is. Asked of a conflict alone: a kind no capture commits
                         * can stand over another profile's copy too, and its
                         * line names the row's profile alone */
                        output_print(out, row_level, "{cyan}%s{reset}", s->item->record->profile);
                        output_colored(out, row_level, OUTPUT_COLOR_RED, " to ");
                    }
                }
                output_print(out, row_level, "{cyan}%s{reset}", s->item->profile);
                if (s->blocker.item) {
                    /* And the copy beneath the row its clearance met that only
                     * --force removes, and why, as the node's line says it */
                    output_colored(
                        out, row_level, OUTPUT_COLOR_RED, "; %s: %s", s->blocker.path,
                        apply_consent_label(s->blocker.item)
                    );
                }
                output_colored(out, row_level, OUTPUT_COLOR_RED, ")\n");
                break;
            }

            case DEPLOY_SKIP_CONTENT: {
                output_colored(out, row_level, OUTPUT_COLOR_RED, "  ✗");
                output_print(out, row_level, " %s%s ", path, path_kind_suffix(s->item->item_kind));
                output_colored(
                    out, row_level, OUTPUT_COLOR_RED, "(%s from ", apply_route_label(s->item)
                );
                if (workspace_reassigned(s->item->row, s->item->record, s->item->occupant)) {
                    /* The same: other bytes over another profile's copy are always
                     * that conflict */
                    output_print(out, row_level, "{cyan}%s{reset}", s->item->record->profile);
                    output_colored(out, row_level, OUTPUT_COLOR_RED, " to ");
                }
                output_print(out, row_level, "{cyan}%s{reset}", s->item->profile);
                output_colored(out, row_level, OUTPUT_COLOR_RED, ")\n");
                break;
            }

            case DEPLOY_SKIP_UNREADABLE: {
                if (s->blocker.path) {
                    /* What the clearance could not read, at the row's path or
                     * beneath it, worded by the bits there (core/deploy.h
                     * deploy_blocker_t's fault) */
                    output_colored(out, row_level, OUTPUT_COLOR_YELLOW, "  ?");
                    output_print(
                        out, row_level, " %s%s ", path, path_kind_suffix(s->item->item_kind)
                    );
                    output_colored(
                        out, row_level, OUTPUT_COLOR_YELLOW, "(%s %s)\n", s->blocker.path,
                        s->blocker.fault == WORKSPACE_FAULT_UNREADABLE
                            ? "cannot be read" : "could not be verified"
                    );
                    break;
                }

                /* The failed look's word (apply_fault_label) — a path rung's,
                 * so the look was at this very path */
                output_colored(out, row_level, OUTPUT_COLOR_YELLOW, "  ?");
                output_print(out, row_level, " %s%s ", path, path_kind_suffix(s->item->item_kind));
                output_colored(
                    out, row_level, OUTPUT_COLOR_YELLOW, "(%s from ",
                    apply_fault_label(s->item->fault)
                );
                output_print(out, row_level, "{cyan}%s{reset}", s->item->profile);
                output_colored(out, row_level, OUTPUT_COLOR_YELLOW, ")\n");
                break;
            }

            case DEPLOY_SKIP_OWNERSHIP: {
                /* A directory on the row's way that only root can create as claimed
                 * (core/deploy.c check_ancestry), named: its own line says whose
                 * pair, and the row's own claim is not the cause */
                if (s->ancestor) {
                    output_print(
                        out, row_level, "  {red}✗{reset} %s%s (%.*s needs root to create)\n",
                        path, path_kind_suffix(s->item->item_kind), (int) s->ancestor, path
                    );
                    break;
                }

                /* The claim as chown(1) spells it: owner, owner:group, or :group */
                const char *owner = s->item->row->owner ? s->item->row->owner : "";
                const char *group = s->item->row->group ? s->item->row->group : "";

                output_print(
                    out, row_level, "  {red}✗{reset} %s%s (%s%s%s needs root to set)\n",
                    path, path_kind_suffix(s->item->item_kind), owner, *group ? ":" : "", group
                );
                break;
            }

            case DEPLOY_SKIP_NONE:
                /* A row is in skipped because a reason names it */
                CHECK_ARG(false, "a skipped row has its reason");
        }
    }

    if (verdicts->skipped.count > LIST_LIMIT) {
        output_print(
            out, header_level, "  ... and %zu more\n", verdicts->skipped.count - LIST_LIMIT
        );
    }

    /* The smallest answer first, where a side settles a row of the block
     * (core/workspace.h workspace_item_t's merge): every line below gives up
     * one of the two whole, and this only what both changed. By the path the
     * run read, in the consent line's two loops */
    size_t m = 0;
    for (; m < verdicts->skipped.count; m++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[m];

        if (s->reason == DEPLOY_SKIP_CONTENT && s->item->merge == CMP_MERGE_CONFLICT &&
            hashmap_get(revisions, s->item->profile)) {
            output_info(
                out, OUTPUT_NORMAL,
                "  Use 'dotta apply --conflicts <side> <profile>:<path>@<commit>' to keep "
                "ours or theirs where both changed"
            );
            break;
        }
    }
    for (size_t i = 0; m == verdicts->skipped.count && i < verdicts->skipped.count; i++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[i];

        if (s->reason == DEPLOY_SKIP_CONTENT && s->item->merge == CMP_MERGE_CONFLICT) {
            output_info(
                out, OUTPUT_NORMAL,
                "  Use 'dotta apply --conflicts <side> <path>' to keep ours or theirs "
                "where both changed"
            );
            break;
        }
    }

    /* The consent line, where any skip is --force's to lift (the class the exit
     * contract reads, deploy_skip_needs_force): Git's direction, taught at a
     * path — a bare --force lifts every consent skip of the run, the edited copies
     * other machines' deletions left among them — and naming its cost the way
     * cleanup's does: --force keeps Git's and discards what stands there. It
     * reads the path where the run read it: at its commit where any such row's
     * profile was read at one, the form true of a row at its head too, whose
     * commit is HEAD; else at the path, its loop guarded by that scan */
    size_t r = 0;
    for (; r < verdicts->skipped.count; r++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[r];

        if (deploy_skip_needs_force(s->reason) && hashmap_get(revisions, s->item->profile)) {
            output_info(
                out, OUTPUT_NORMAL,
                "  Use 'dotta apply --force <profile>:<path>@<commit>' to overwrite or "
                "replace one (discards what stands there)"
            );
            break;
        }
    }
    for (size_t i = 0; r == verdicts->skipped.count && i < verdicts->skipped.count; i++) {
        if (deploy_skip_needs_force(verdicts->skipped.entries[i].reason)) {
            output_info(
                out, OUTPUT_NORMAL,
                "  Use 'dotta apply --force <path>' to overwrite or replace one "
                "(discards what stands there)"
            );
            break;
        }
    }

    /* Disk's direction, where a consent skip at a row's own path has a verb that
     * keeps what disk holds, a kind's as an edit's, at a node a capture commits
     * (core/workspace.h workspace_capturable) — none for a kind no capture commits,
     * whether Git moved too (CONFLICT) or not (KIND), none where Git alone moved
     * (STALE), where keeping disk is no capture, none beneath a squatter, whose
     * own line carries the remedy, none at dotta's node, which no row routes,
     * and none at a row read at a commit: update commits disk's bytes to the
     * head's claim, which the run did not read, so the commit still differs from
     * disk after it — status offers it there, over the head. One line closes
     * the family, its verb true of every row it names: update --force's where
     * any is both sides' (workspace_item_route), which commits what disk holds
     * over a conflict, a plain update skipping it (cmds/update.c update_partition),
     * and the capture's rows as a plain update does; else update's, where each
     * is the user's own over a base (the route's CAPTURE: an edit, or a link
     * where the row holds a file or the reverse, which the capture commits as
     * the new kind), its loop guarded by that scan as the sudo line's is by the
     * identity */
    size_t c = 0;
    for (; c < verdicts->skipped.count; c++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[c];

        if (deploy_skip_needs_force(s->reason) && s->item->row &&
            !hashmap_get(revisions, s->item->profile) &&
            workspace_item_route(s->item) == WORKSPACE_ROUTE_CONFLICT &&
            workspace_capturable(s->item)) {
            output_info(
                out, OUTPUT_NORMAL,
                "  To keep what is on disk instead: 'dotta update --force <path>'"
            );
            break;
        }
    }
    for (size_t i = 0; c == verdicts->skipped.count && i < verdicts->skipped.count; i++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[i];

        if (deploy_skip_needs_force(s->reason) && s->item->row &&
            !hashmap_get(revisions, s->item->profile) &&
            workspace_item_route(s->item) == WORKSPACE_ROUTE_CAPTURE) {
            output_info(
                out, OUTPUT_NORMAL,
                "  To keep what is on disk instead: 'dotta update <path>'"
            );
            break;
        }
    }

    /* Bytes no base proves, on a line of their own, the place a machine new to
     * dotta most often wants its own files: 'dotta add <new profile> <path>'
     * keeps them in a profile created and enabled above the others, the one they
     * are from keeping its version — true of every such row (update --force takes
     * them too, into the row's own profile for every machine) */
    for (size_t i = 0; i < verdicts->skipped.count; i++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[i];

        if (deploy_skip_needs_force(s->reason) && s->item->row &&
            workspace_item_route(s->item) == WORKSPACE_ROUTE_UNCONFIRMED &&
            workspace_capturable(s->item)) {
            output_info(
                out, OUTPUT_NORMAL,
                "  To keep what is on disk in a profile of its own: "
                "'dotta add <new profile> <path>'"
            );
            break;
        }
    }

    /* A named squatter's second way out, by its class (the skip's ancestry),
     * which says whose node stands there and who moved it: a wider scope plans
     * a tracked row's squatter, the user's node or dotta's own copy, and dotta's
     * own copy at a rung, the view having moved past it (promoted, core/deploy.c
     * deploy_plan_build), whatever that run then asks — --force for the user's
     * node or an edited copy, nothing of an untouched one — so the line names
     * no row: the class says whose node stands, never whether its row is tracked.
     * A squatter nothing claims carries no class: its row names it, and the hand
     * is all there is; a run that names no squatter, a conflict-only one, is
     * told of no hand */
    for (size_t i = 0; i < verdicts->skipped.count; i++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[i];

        if (s->ancestry == WORKSPACE_DISPLACED_TRACKED ||
            s->ancestry == WORKSPACE_DISPLACED_STALE ||
            s->ancestry == WORKSPACE_DISPLACED_CONFLICT) {
            output_info(
                out, OUTPUT_NORMAL,
                "  Fix the path by hand, or widen the scope to include it"
            );
            break;
        }
    }

    /* The user's own node at a rung, which is never planned, so no scope and no
     * flag helps: its way out is the named re-derivation, which retires a claim
     * the disk contradicts and leaves the arrangement the user's — none beneath
     * a row read at a commit: the re-derivation reads the head's chain, the
     * commit's claim stands after it, and with no second way out the line goes
     * whole, the row naming its squatter already */
    for (size_t i = 0; i < verdicts->skipped.count; i++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[i];

        if (s->ancestry == WORKSPACE_DISPLACED_DERIVED &&
            !hashmap_get(revisions, s->item->profile)) {
            output_info(
                out, OUTPUT_NORMAL,
                "  Fix the path by hand, or 'dotta update <dir>' to re-derive the way there"
            );
            break;
        }
    }

    /* The refusals the run's identity met — a landing whose bits deny the invoker,
     * a directory or an edit it does not own or may not read, a pair it cannot
     * set, a look that met EACCES on the path itself or on the node or copy a
     * TYPE line names, and a clearance's stop the bits refused — close by naming
     * sudo, and only for a run that holds none: the line offers root and promises
     * nothing, a policy may deny root a landing or a read as well. It spells no
     * command: the user typed one, and what sudo does to their environment on
     * the way is sudo's to document, not dotta's */
    for (size_t i = 0; !identity()->privileged && i < verdicts->skipped.count; i++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[i];

        /* A read a line names, refused by the bits: an UNREADABLE row's own look
         * or its clearance's stop — never both: a walk runs over a directory
         * the row's look found, and a look that failed leaves no clearance to
         * stop — or a TYPE line's, at the node or at the copy its clearance met */
        if (s->reason == DEPLOY_SKIP_PERMISSION || s->reason == DEPLOY_SKIP_FOREIGN ||
            s->reason == DEPLOY_SKIP_OWNERSHIP ||
            ((s->reason == DEPLOY_SKIP_UNREADABLE || s->reason == DEPLOY_SKIP_TYPE) &&
            (s->item->fault == WORKSPACE_FAULT_UNREADABLE ||
            s->blocker.fault == WORKSPACE_FAULT_UNREADABLE ||
            (s->blocker.item && s->blocker.item->fault == WORKSPACE_FAULT_UNREADABLE)))) {
            output_info(out, OUTPUT_NORMAL, "  Run under sudo to deploy them");
            break;
        }
    }

    /* The key's refusal — the row's own look's, or the node's or the copy's a
     * TYPE line names — closes the same way, naming the verb that lifts it, which
     * says the rest when it is run, and the switch before it where the
     * configuration has encryption off; the two refusals are told apart by the
     * field the label above reads */
    for (size_t i = 0; i < verdicts->skipped.count; i++) {
        const deploy_skip_t *s = &verdicts->skipped.entries[i];

        /* A read a line names, locked: the row's own look, or a TYPE line's at
         * the node or the copy — never a stop's, whose fault is the bits' */
        if ((s->reason == DEPLOY_SKIP_UNREADABLE || s->reason == DEPLOY_SKIP_TYPE) &&
            (s->item->fault == WORKSPACE_FAULT_LOCKED ||
            (s->blocker.item && s->blocker.item->fault == WORKSPACE_FAULT_LOCKED))) {
            output_info(
                out, OUTPUT_NORMAL, config->encryption_enabled
                    ? "  Run 'dotta key set' to deploy them"
                    : "  Set encryption.enabled = true, then run 'dotta key set' to "
                "deploy them"
            );
            break;
        }
    }

    /* Last, UNREADABLE's closing, a clearance's stop's among them, its line naming
     * the path it could not read: an unreadable-only run is offered neither a
     * flag that will not lift it nor a by-hand fix for a path dotta could not
     * even read — an unreadable path is not "in the way", and a fix-or-widen
     * instruction would misname a refusal to judge what could not be seen — because
     * dotta never writes on a guess */
    for (size_t i = 0; i < verdicts->skipped.count; i++) {
        if (verdicts->skipped.entries[i].reason == DEPLOY_SKIP_UNREADABLE) {
            output_info(
                out, OUTPUT_NORMAL,
                "  These paths could not be read; dotta never writes on a guess"
            );
            break;
        }
    }
}

/**
 * Print one side of an ownership a landing changes, as chown(1) spells it — owner,
 * or owner:group — each by name, or by number where this host has none for it
 *
 * @param gid The group, or (gid_t) -1 where the landing leaves it: on neither side
 */
static void apply_print_ownership(output_t *out, uid_t uid, gid_t gid) {
    const struct passwd *pwd = getpwuid(uid);
    if (pwd) {
        output_print(out, OUTPUT_VERBOSE, "%s", pwd->pw_name);
    } else {
        output_print(out, OUTPUT_VERBOSE, "%u", (unsigned) uid);
    }
    if (gid == (gid_t) -1) return;

    const struct group *grp = getgrgid(gid);
    if (grp) {
        output_print(out, OUTPUT_VERBOSE, ":%s", grp->gr_name);
    } else {
        output_print(out, OUTPUT_VERBOSE, ":%u", (unsigned) gid);
    }
}

/**
 * Print the claims a landing changes at its path, each from what stood there to
 * what the landing sets — " (mode 0600 → 0644, ownership root → alice)" — and
 * nothing where it changes none
 *
 * What differs is the item's word, off the load's look, and what is set the
 * verdict's, which leaves an owner this host cannot resolve and an axis that
 * stays with an edit (core/deploy.h deploy_verdict_t's claims). Never the item's
 * record, which the record phase has replaced by the time the receipt prints.
 */
static void apply_print_claims(output_t *out, const deploy_verdict_t *v) {
    const struct stat *st = &v->item->st;
    const divergence_type_t changed = v->item->divergence & v->claims;

    if (changed == DIVERGENCE_NONE) return;

    output_print(out, OUTPUT_VERBOSE, " (");
    if (changed & DIVERGENCE_MODE) {
        output_print(
            out, OUTPUT_VERBOSE, "mode %04o → %04o", st->st_mode & 0777, v->item->row->mode
        );
    }
    if (changed == (DIVERGENCE_MODE | DIVERGENCE_OWNERSHIP)) {
        output_print(out, OUTPUT_VERBOSE, ", ");
    }
    if (changed & DIVERGENCE_OWNERSHIP) {
        output_print(out, OUTPUT_VERBOSE, "ownership ");
        apply_print_ownership(out, st->st_uid, v->gid == (gid_t) -1 ? v->gid : st->st_gid);
        output_print(out, OUTPUT_VERBOSE, " → ");
        apply_print_ownership(out, v->uid, v->gid);
    }
    output_print(out, OUTPUT_VERBOSE, ")");
}

/**
 * Print the side a landing settled a conflict for — " — ours kept where both
 * changed" — and nothing where it settled none
 */
static void apply_print_side(output_t *out, const deploy_verdict_t *v) {
    if (v->side == MERGE_SIDE_NONE) return;

    output_print(
        out, OUTPUT_VERBOSE, " — %s kept where both changed",
        v->side == MERGE_SIDE_OURS ? "ours" : "theirs"
    );
}

/**
 * Print the deployment preview
 *
 * What deploy will do, read off the verdicts: every number is a verdict count,
 * and the preview, the question where one is owed (apply_ask) and the receipt
 * are sentences about the same work — "will be deployed" / "deploy N files" /
 * "Deployed" — differing only in tense. In a dry run this is the whole of deploy's
 * output: the verdicts are the run's decisions, and nothing else is asked or done.
 *
 * Each row's verb is its verdict's (deploy_convergence): created where nothing
 * stood, fixed where what stood stays and its claim alone is set, merged where
 * an edit stays and Git's change is written into it or a side settles the two,
 * replaced where what stood gave way — a file's created and replaced said as
 * one, deployed: the row's content is written. A directory's replace is the one
 * destructive deploy verb, counted on its own line and coloured the way cleanup
 * colours a removal, the squatters whose bytes Git may lack counted beneath it:
 * the user's node, or dotta's own off its base, by the item's conflict bits
 * (deploy_content_conflicts) — reachable only under --force, dotta's copy as it
 * confirmed it being replaced unasked. The files' destructive half is counted
 * the same way: a file written whole overwrites local content iff something stands
 * at its path (deploy_occupant_present — a row planned absent beneath a replaced
 * squatter is a write into an empty tree, its item a look nobody took) and its
 * item carries the conflict bits (deploy_content_conflicts, CONTENT | TYPE) —
 * reachable in one only under --force, or where theirs leaves nothing of an edit,
 * so the yellow line is the counterweight of a run that asks nothing. At verbose
 * the paths are listed under their count, capped the way every preview list is
 * — one list, the glyph carrying the overwrite split: a yellow bullet on exactly
 * the rows the yellow line counted, cyan on the rest (apply_print_paths's idiom
 * — the glyph says which count the path belongs to), and the replaced directories'
 * list the discard split alike. The ancestors the run may create on the way are
 * not here: they are the mechanics of landing a planned path, and the receipt
 * names the ones it created.
 *
 * Dotta's nodes the run replaces (deploy_preflight_t's replaces) are the third
 * destructive count, after the directories', named by their state's word as status
 * lists them — obstructing files, a link among them: each removed on the way to
 * the first row beneath it that lands, a directory put in its place, yellow as
 * a replaced directory is. The copies the file rows' landings clear
 * (deploy_preflight_t's clears) are the fourth — overridden copies, either kind:
 * each removed with its row, yellow too, and listed in the order the run removes
 * them, each row's deepest first. For each, one the landing's table answers
 * --force's for (core/deploy.h deploy_clearance) — one dotta never confirmed,
 * or one changed since — is removed under --force alone, so the line beneath
 * counts those — the forced run's counterweight, as the files' overwrites are —
 * and the glyph carries the same split at verbose. Every node replaced has a
 * deployable row beneath it, and every copy cleared its row above, so neither
 * stands in an otherwise empty preview.
 *
 * The warnings close the preview. A warning is an anomaly preflight met while
 * deciding — an ownership it could not resolve — on a row the run will deploy:
 * a caveat on the promise, not a skip, so it prints under the promise and ahead
 * of the skips. Only a row the run touches contributes one (deploy.h's warnings),
 * and an ancestor is decided only above a deployable row, so the loop sits past
 * the early return and an empty preview never has a warning to lose. Of a row
 * the run can set nothing of (DEPLOY_CONVERGE_NONE) it is the one line: no count
 * holds the row, and no section opens where the verdicts hold such rows alone.
 *
 * Empty verdicts have nothing to say, and say nothing.
 */
static void apply_print_deploy_preview(
    output_t *out,
    const deploy_preflight_t *verdicts
) {
    const deploy_verdicts_t *files = &verdicts->files;
    const deploy_verdicts_t *dirs = &verdicts->directories;
    const workspace_items_t *nodes = &verdicts->replaces;
    const workspace_items_t *copies = &verdicts->clears;

    size_t deployed_files = 0; size_t merged_files = 0; size_t fixed_files = 0;

    for (size_t i = 0; i < files->count; i++) {
        switch (deploy_convergence(&files->entries[i])) {
            case DEPLOY_CONVERGE_NONE:    break;
            case DEPLOY_CONVERGE_CREATE:
            case DEPLOY_CONVERGE_REPLACE: deployed_files++; break;
            case DEPLOY_CONVERGE_MERGE:   merged_files++; break;
            case DEPLOY_CONVERGE_FIX:     fixed_files++; break;
        }
    }

    size_t created_dirs = 0; size_t fixed_dirs = 0; size_t replaced_dirs = 0;

    for (size_t i = 0; i < dirs->count; i++) {
        switch (deploy_convergence(&dirs->entries[i])) {
            case DEPLOY_CONVERGE_NONE:
            case DEPLOY_CONVERGE_MERGE:   break;
            case DEPLOY_CONVERGE_CREATE:  created_dirs++; break;
            case DEPLOY_CONVERGE_FIX:     fixed_dirs++; break;
            case DEPLOY_CONVERGE_REPLACE: replaced_dirs++; break;
        }
    }

    if (files->count + dirs->count == 0) return;

    if (deployed_files + merged_files + fixed_files + created_dirs + fixed_dirs +
        replaced_dirs > 0) {
        output_section(out, OUTPUT_NORMAL, "Deployment");
    } else {
        /* No row the run changes, so no section: the caveats below stand alone */
        output_gap(out, OUTPUT_NORMAL);
    }

    if (deployed_files > 0) {
        output_print(
            out, OUTPUT_NORMAL, "  {green}%zu{reset} file%s will be deployed\n",
            deployed_files, deployed_files == 1 ? "" : "s"
        );

        size_t overwrites = 0; size_t changes = 0;
        for (size_t i = 0; i < files->count; i++) {
            const deploy_verdict_t *v = &files->entries[i];

            if (v->content != DEPLOY_CONTENT_ROW) continue;

            if (deploy_occupant_present(v->occupant) && deploy_content_conflicts(v->item)) {
                overwrites++;
            }
            if (v->item->divergence & v->claims) changes++;
        }
        if (overwrites > 0) {
            output_print(
                out, OUTPUT_NORMAL, "  {yellow}%zu{reset} of them overwrite%s local changes\n",
                overwrites, overwrites == 1 ? "s" : ""
            );
        }
        if (changes > 0) {
            /* A claim is never an edit (core/deploy.h deploy_content_conflicts),
             * so one the user moved goes back with no skip and no question: this
             * count is where a plain run says it */
            output_print(
                out, OUTPUT_NORMAL, "  {cyan}%zu{reset} of them change%s mode or ownership\n",
                changes, changes == 1 ? "s" : ""
            );
        }

        size_t shown = 0;
        for (size_t i = 0; i < files->count && shown < LIST_LIMIT; i++) {
            const deploy_verdict_t *v = &files->entries[i];

            if (v->content != DEPLOY_CONTENT_ROW) continue;

            shown++;
            /* The glyph carries the overwrite split: yellow on exactly the rows
             * the yellow line counted, cyan on the rest. */
            output_print(
                out, OUTPUT_VERBOSE,
                deploy_occupant_present(v->occupant) && deploy_content_conflicts(v->item)
                    ? "    {yellow}•{reset} %s" : "    {cyan}•{reset} %s",
                v->item->filesystem_path
            );
            apply_print_claims(out, v);
            output_endline(out, OUTPUT_VERBOSE);
        }
        if (deployed_files > LIST_LIMIT) {
            output_print(
                out, OUTPUT_VERBOSE, "    ... and %zu more\n", deployed_files - LIST_LIMIT
            );
        }
    }

    if (merged_files > 0) {
        output_print(
            out, OUTPUT_NORMAL, "  {green}%zu{reset} file%s will be merged with %s local changes\n",
            merged_files, merged_files == 1 ? "" : "s", merged_files == 1 ? "its" : "their"
        );

        size_t ours = 0; size_t theirs = 0; size_t changes = 0;
        for (size_t i = 0; i < files->count; i++) {
            const deploy_verdict_t *v = &files->entries[i];

            if (deploy_convergence(v) != DEPLOY_CONVERGE_MERGE) continue;

            if (v->side == MERGE_SIDE_OURS) ours++;
            if (v->side == MERGE_SIDE_THEIRS) theirs++;
            if (v->item->divergence & v->claims) changes++;
        }
        if (ours > 0) {
            output_print(
                out, OUTPUT_NORMAL,
                "  {cyan}%zu{reset} of them keep%s the local side where both changed\n",
                ours, ours == 1 ? "s" : ""
            );
        }
        if (theirs > 0) {
            /* Yellow, as an overwrite's: what was local there goes */
            output_print(
                out, OUTPUT_NORMAL,
                "  {yellow}%zu{reset} of them keep%s Git's side where both changed\n",
                theirs, theirs == 1 ? "s" : ""
            );
        }
        if (changes > 0) {
            output_print(
                out, OUTPUT_NORMAL, "  {cyan}%zu{reset} of them change%s mode or ownership\n",
                changes, changes == 1 ? "s" : ""
            );
        }

        size_t shown = 0;
        for (size_t i = 0; i < files->count && shown < LIST_LIMIT; i++) {
            const deploy_verdict_t *v = &files->entries[i];

            if (deploy_convergence(v) != DEPLOY_CONVERGE_MERGE) continue;

            shown++;
            /* The glyph carries the split by side, as the files' does the overwrite one */
            output_print(
                out, OUTPUT_VERBOSE, v->side == MERGE_SIDE_THEIRS
                    ? "    {yellow}•{reset} %s" : "    {cyan}•{reset} %s",
                v->item->filesystem_path
            );
            apply_print_claims(out, v);
            apply_print_side(out, v);
            output_endline(out, OUTPUT_VERBOSE);
        }
        if (merged_files > LIST_LIMIT) {
            output_print(
                out, OUTPUT_VERBOSE, "    ... and %zu more\n", merged_files - LIST_LIMIT
            );
        }
    }

    if (fixed_files > 0) {
        output_print(
            out, OUTPUT_NORMAL, "  {green}%zu{reset} file%s will be fixed\n",
            fixed_files, fixed_files == 1 ? "" : "s"
        );

        size_t shown = 0;
        for (size_t i = 0; i < files->count && shown < LIST_LIMIT; i++) {

            if (deploy_convergence(&files->entries[i]) != DEPLOY_CONVERGE_FIX) {
                continue;
            }

            shown++;
            output_print(
                out, OUTPUT_VERBOSE, "    {cyan}•{reset} %s",
                files->entries[i].item->filesystem_path
            );
            apply_print_claims(out, &files->entries[i]);
            output_endline(out, OUTPUT_VERBOSE);
        }
        if (fixed_files > LIST_LIMIT) {
            output_print(
                out, OUTPUT_VERBOSE, "    ... and %zu more\n", fixed_files - LIST_LIMIT
            );
        }
    }

    if (created_dirs > 0) {
        output_print(
            out, OUTPUT_NORMAL, "  {green}%zu{reset} tracked director%s will be created\n",
            created_dirs, created_dirs == 1 ? "y" : "ies"
        );

        size_t shown = 0;
        for (size_t i = 0; i < dirs->count && shown < LIST_LIMIT; i++) {

            if (deploy_convergence(&dirs->entries[i]) != DEPLOY_CONVERGE_CREATE) {
                continue;
            }

            shown++;
            output_print(
                out, OUTPUT_VERBOSE, "    {cyan}•{reset} %s\n",
                dirs->entries[i].item->filesystem_path
            );
        }
        if (created_dirs > LIST_LIMIT) {
            output_print(
                out, OUTPUT_VERBOSE, "    ... and %zu more\n", created_dirs - LIST_LIMIT
            );
        }
    }

    if (fixed_dirs > 0) {
        output_print(
            out, OUTPUT_NORMAL, "  {green}%zu{reset} tracked director%s will be fixed\n",
            fixed_dirs, fixed_dirs == 1 ? "y" : "ies"
        );

        size_t shown = 0;
        for (size_t i = 0; i < dirs->count && shown < LIST_LIMIT; i++) {

            if (deploy_convergence(&dirs->entries[i]) != DEPLOY_CONVERGE_FIX) {
                continue;
            }

            shown++;
            output_print(
                out, OUTPUT_VERBOSE, "    {cyan}•{reset} %s",
                dirs->entries[i].item->filesystem_path
            );
            apply_print_claims(out, &dirs->entries[i]);
            output_endline(out, OUTPUT_VERBOSE);
        }
        if (fixed_dirs > LIST_LIMIT) {
            output_print(
                out, OUTPUT_VERBOSE, "    ... and %zu more\n", fixed_dirs - LIST_LIMIT
            );
        }
    }

    if (replaced_dirs > 0) {
        output_print(
            out, OUTPUT_NORMAL, "  {yellow}%zu{reset} director%s will be replaced\n",
            replaced_dirs, replaced_dirs == 1 ? "y" : "ies"
        );

        size_t discards = 0;
        for (size_t i = 0; i < dirs->count; i++) {
            if (deploy_convergence(&dirs->entries[i]) == DEPLOY_CONVERGE_REPLACE &&
                deploy_content_conflicts(dirs->entries[i].item)) {
                discards++;
            }
        }
        if (discards > 0) {
            output_print(
                out, OUTPUT_NORMAL, "  {yellow}%zu{reset} of them discard%s local changes\n",
                discards, discards == 1 ? "s" : ""
            );
        }

        size_t shown = 0;
        for (size_t i = 0; i < dirs->count && shown < LIST_LIMIT; i++) {

            if (deploy_convergence(&dirs->entries[i]) != DEPLOY_CONVERGE_REPLACE) {
                continue;
            }

            shown++;
            /* The glyph carries the discard split, as the files' does the overwrite one */
            output_print(
                out, OUTPUT_VERBOSE,
                deploy_content_conflicts(dirs->entries[i].item)
                    ? "    {yellow}•{reset} %s\n" : "    {cyan}•{reset} %s\n",
                dirs->entries[i].item->filesystem_path
            );
        }
        if (replaced_dirs > LIST_LIMIT) {
            output_print(
                out, OUTPUT_VERBOSE, "    ... and %zu more\n", replaced_dirs - LIST_LIMIT
            );
        }
    }

    if (nodes->count > 0) {
        output_print(
            out, OUTPUT_NORMAL, "  {yellow}%zu{reset} obstructing file%s will be replaced by %s\n",
            nodes->count, nodes->count == 1 ? "" : "s",
            nodes->count == 1 ? "a directory" : "directories"
        );

        size_t discards = 0;
        for (size_t i = 0; i < nodes->count; i++) {
            if (deploy_clearance(nodes->entries[i]) == DEPLOY_CLEARANCE_NEEDS_FORCE) {
                discards++;
            }
        }
        if (discards > 0) {
            output_print(
                out, OUTPUT_NORMAL, "  {yellow}%zu{reset} of them discard%s local changes\n",
                discards, discards == 1 ? "s" : ""
            );
        }

        for (size_t i = 0; i < nodes->count && i < LIST_LIMIT; i++) {
            /* The glyph carries the discard split, as the files' does the overwrite one */
            output_print(
                out, OUTPUT_VERBOSE,
                deploy_clearance(nodes->entries[i]) == DEPLOY_CLEARANCE_NEEDS_FORCE
                    ? "    {yellow}•{reset} %s\n" : "    {cyan}•{reset} %s\n",
                nodes->entries[i]->filesystem_path
            );
        }
        if (nodes->count > LIST_LIMIT) {
            output_print(out, OUTPUT_VERBOSE, "    ... and %zu more\n", nodes->count - LIST_LIMIT);
        }
    }

    if (copies->count > 0) {
        output_print(
            out, OUTPUT_NORMAL, "  {yellow}%zu{reset} overridden cop%s will be cleared\n",
            copies->count, copies->count == 1 ? "y" : "ies"
        );

        size_t discards = 0;
        for (size_t i = 0; i < copies->count; i++) {
            if (deploy_clearance(copies->entries[i]) == DEPLOY_CLEARANCE_NEEDS_FORCE) {
                discards++;
            }
        }
        if (discards > 0) {
            output_print(
                out, OUTPUT_NORMAL, "  {yellow}%zu{reset} of them discard%s local changes\n",
                discards, discards == 1 ? "s" : ""
            );
        }

        for (size_t i = 0; i < copies->count && i < LIST_LIMIT; i++) {
            /* The glyph carries the discard split, as the nodes' does */
            output_print(
                out, OUTPUT_VERBOSE,
                deploy_clearance(copies->entries[i]) == DEPLOY_CLEARANCE_NEEDS_FORCE
                    ? "    {yellow}•{reset} %s%s\n" : "    {cyan}•{reset} %s%s\n",
                copies->entries[i]->filesystem_path,
                path_kind_suffix(copies->entries[i]->item_kind)
            );
        }
        if (copies->count > LIST_LIMIT) {
            output_print(out, OUTPUT_VERBOSE, "    ... and %zu more\n", copies->count - LIST_LIMIT);
        }
    }

    /* The caveats on the promise. Past the early return by the invariant above:
     * only a row the run touches contributes one, and an ancestor is decided
     * only above a deployable row. */
    for (size_t i = 0; i < verdicts->warnings.count; i++) {
        output_warning(out, OUTPUT_NORMAL, "%s", verdicts->warnings.entries[i]);
    }
}

/**
 * A profile reassignment the run acknowledges: its item, and whose it was
 *
 * The item carries the path, its kind (the slash after a directory path) and
 * the new owner, the row's profile. The one fact it cannot carry is the old owner:
 * the run's ownership events (the adoption and acknowledgement loops' re-stamp,
 * a deployment's) replace the record the item holds, so the writer that names
 * the reassignment reads it off the record the load read, before its write. That
 * record is never written, and its strings outlive the write (core/workspace.h
 * workspace_item_t); the item is the workspace's.
 */
typedef struct {
    const workspace_item_t *item;  /* The workspace's; the new owner is its profile */
    const char *from;              /* The record's profile, read before the write re-stamps it */
} reassignment_t;

/**
 * Print the profile reassignments the run acknowledges
 *
 * One moment's list, each item one whose owning profile changed: the clean ones,
 * named by the adoption and acknowledgement loops over the plan's clean buckets,
 * both kinds, and acknowledged by their re-stamp — said where they are written;
 * or the pending ones, named off the verdicts and acknowledged by the record
 * phase behind their deployment, creation, replacement or convergence — said
 * with the preview.
 */
static void apply_print_reassignments(
    output_t *out, const reassignment_t *reassignments, size_t count
) {
    if (count == 0) return;

    output_section(out, OUTPUT_NORMAL, "Profile reassignments");
    for (size_t i = 0; i < count; i++) {
        const workspace_item_t *item = reassignments[i].item;

        output_print(
            out, OUTPUT_NORMAL,
            "  {yellow}→{reset} %s%s: {cyan}%s{reset} → {cyan}%s{reset}\n",
            item->filesystem_path, path_kind_suffix(item->item_kind),
            reassignments[i].from, item->profile
        );
    }
    output_info(
        out, OUTPUT_NORMAL,
        "  These paths will now be managed by a different profile"
    );
}

/**
 * Report the work the plans withheld, by why, and count it
 *
 * -e (files, the plan's directories, orphans), --skip-existing (files) and
 * --keep-orphans (orphans) all mean "in scope, needed work, deliberately not
 * done" — the user's own flags, decided at plan time, which is what "withheld"
 * names against preflight's "skipped". The orphans are both plans': the scope
 * exit's, and the landing's — dotta's nodes above rows, the copies beneath blob
 * rows — which deploy's plan spares (core/deploy.h deploy_ceded_t); and with
 * one, the row in its way, which lands only with every removal its way needs,
 * one line of their own whichever flag spared it. The line's own narrowing
 * withholds too: an orphan in scope whose fate waits on a path the run does not
 * reach — a landing's, which goes only with the landing of the row in its way
 * (deploy_ceded_t's unreached), and one whose own note displaces orphans the
 * run does not reach, which goes only with them (core/cleanup.h cleanup_plan_t's
 * displacing). The three flags take three lines, the rows a spared orphan keeps
 * a fourth, the narrowing's two orphans a fifth and a sixth, each by what it
 * waits on, and -e's splits its count at verbose: each row by the act its plan
 * holds it for, the orphans apart, and the landing's apart from them by what
 * they stand in the way of.
 *
 * Every bucket the two plans hold for work the run leaves is one of these — each
 * partition's excluded, skipped_existing and skipped_kept, deploy's ceded orphans,
 * cleanup's excluded, kept and displacing — so whatever of its scope's work a
 * run leaves is said here, but the copies beneath a row it withholds, which stand
 * with that row in no bucket of their own.
 *
 * Printed once, above the nothing-to-do exit — so a run that does nothing else
 * still says what it withheld — and therefore also above the confirmation prompt,
 * where a user weighing the rest of the run should already know what is missing
 * from it. Per-item traces stay at plan time, beside the decision that produced
 * them.
 *
 * The block that names each withheld bucket is the one place that counts them:
 * the nothing-to-do exit reads the count it returns (cmd_apply), so the closer
 * and the lines above it can never be two sums of one set.
 *
 * @param deploy_plan Deployment plan (must not be NULL)
 * @param cleanup_plan Cleanup plan, whose `excluded`, `kept` and `displacing`
 *        buckets carry the orphans an -e pattern spared, the ones --keep-orphans
 *        kept and the ones waiting on orphans the run does not reach (must not
 *        be NULL)
 * @return The paths the plans withheld, every bucket's, said or not (--quiet
 *         says none)
 */
static size_t apply_print_withheld(
    output_t *out,
    const deploy_plan_t *deploy_plan,
    const cleanup_plan_t *cleanup_plan
) {
    /* -e reaches rows and orphans alike, so its summary counts "paths". The verbose
     * breakdown names each row by the act its plan holds it for, a file's
     * deployment or a directory's convergence, missing or diverged alike, and
     * counts the orphans apart under no act: an orphan's is its verdict's — a
     * prune, a release, a reclaim — which a spared orphan never gets. The landing's
     * count apart again, by what they stand in the way of rather than an act —
     * a deployment, of the paths beneath dotta's node or of the file above a
     * copy: each goes only with the landing of the row in its way, and -e spares
     * one whether a row reaches it or not (core/deploy.h deploy_ceded_t). */
    size_t excluded =
        deploy_plan->files.excluded.count + deploy_plan->directories.excluded.count +
        cleanup_plan->excluded.count + deploy_plan->ceded.excluded.count;

    if (excluded > 0) {
        if (output_is_verbose(out)) {
            output_print(
                out, OUTPUT_VERBOSE, "Skipped %zu path%s (--exclude):\n",
                excluded, excluded == 1 ? "" : "s"
            );
            if (deploy_plan->files.excluded.count > 0) {
                output_print(
                    out, OUTPUT_VERBOSE, "  • %zu file%s not deployed\n",
                    deploy_plan->files.excluded.count,
                    deploy_plan->files.excluded.count == 1 ? "" : "s"
                );
            }
            if (deploy_plan->directories.excluded.count > 0) {
                output_print(
                    out, OUTPUT_VERBOSE, "  • %zu director%s not converged\n",
                    deploy_plan->directories.excluded.count,
                    deploy_plan->directories.excluded.count == 1 ? "y" : "ies"
                );
            }
            if (cleanup_plan->excluded.count > 0) {
                output_print(
                    out, OUTPUT_VERBOSE, "  • %zu orphaned path%s\n",
                    cleanup_plan->excluded.count,
                    cleanup_plan->excluded.count == 1 ? "" : "s"
                );
            }
            if (deploy_plan->ceded.excluded.count > 0) {
                output_print(
                    out, OUTPUT_VERBOSE, "  • %zu orphaned path%s in the way of a deployment\n",
                    deploy_plan->ceded.excluded.count,
                    deploy_plan->ceded.excluded.count == 1 ? "" : "s"
                );
            }
        } else {
            output_print(
                out, OUTPUT_NORMAL, "Skipped {cyan}%zu{reset} path%s (--exclude)\n",
                excluded, excluded == 1 ? "" : "s"
            );
        }
    }

    /* --skip-existing reaches files only (see deploy_partition_t), so one line
     * says it at every verbosity. */
    size_t existing = deploy_plan->files.skipped_existing.count;
    if (existing > 0) {
        output_print(
            out, OUTPUT_NORMAL,
            "Skipped {cyan}%zu{reset} existing file%s (--skip-existing)\n",
            existing, existing == 1 ? "" : "s"
        );
    }

    /* --keep-orphans reaches orphans only, both kinds and both plans', and keeps
     * each before any verdict is taken, so no act names what it was spared — a
     * prune, a release, a reclaim, a node's replace, a copy's clearing — and
     * one line says it at every verbosity. */
    size_t kept = cleanup_plan->kept.count + deploy_plan->ceded.kept.count;
    if (kept > 0) {
        output_print(
            out, OUTPUT_NORMAL,
            "Skipped {cyan}%zu{reset} orphaned path%s (--keep-orphans)\n",
            kept, kept == 1 ? "" : "s"
        );
    }

    /* The rows a landing's orphan either flag spared stands in the way of — dotta's
     * node above them, a copy beneath a blob row: a row lands only with every
     * removal its way needs (core/deploy.h deploy_partition_t), so they stay
     * with it, and one line says so at every verbosity, after the flags' own. */
    size_t skipped_kept = deploy_plan->files.skipped_kept.count +
        deploy_plan->directories.skipped_kept.count;
    if (skipped_kept > 0) {
        output_print(
            out, OUTPUT_NORMAL,
            "Skipped {cyan}%zu{reset} path%s (an orphan in their way stays)\n",
            skipped_kept, skipped_kept == 1 ? "" : "s"
        );
    }

    /* A landing's orphan in scope whose row the line's narrowing leaves out: it
     * goes only with that row's landing (core/deploy.h deploy_ceded_t), so it
     * waits for a run that lands the row, and one line says so at every verbosity.
     * Never a plain run's, which plans every row. */
    size_t unreached = deploy_plan->ceded.unreached.count;
    if (unreached > 0) {
        output_print(
            out, OUTPUT_NORMAL,
            "Skipped {cyan}%zu{reset} orphaned path%s (in the way of a deployment outside "
            "this run)\n",
            unreached, unreached == 1 ? "" : "s"
        );
    }

    /* An orphan whose own note displaces orphans the line's narrowing leaves
     * out: it goes only with them, so no later load looks through its node at
     * them (core/cleanup.h cleanup_plan_t), and it waits for a run that reaches
     * them all, one line saying so at every verbosity. Never a plain run's, which
     * reaches every orphan. */
    size_t displacing = cleanup_plan->displacing.count;
    if (displacing > 0) {
        output_print(
            out, OUTPUT_NORMAL,
            "Skipped {cyan}%zu{reset} orphaned path%s (above an orphan outside this run)\n",
            displacing, displacing == 1 ? "" : "s"
        );
    }

    return excluded + existing + kept + skipped_kept + unreached + displacing;
}

/**
 * Print deploy's receipt
 *
 * The deploy layer only collects outcomes; this function and the summary's
 * (apply_print_deploy_summary) handle all presentation — the run's receipt here,
 * per-item sections at verbose and the failures at every level, and the counts
 * there. Each row's verb is its verdict's, as the preview reads it
 * (apply_print_deploy_preview), so the receipt restates the preview by
 * construction, adding nothing of its own.
 *
 * Categories (each semantically distinct), the sections' and the counts' alike:
 * - deployed / merged / fixed: the plan's files, written whole, made one with
 *   the edit that stood there, or their claim alone set on the file that stood
 *   (green)
 * - created / fixed / replaced: the plan's directories, by the same verdict —
 *   one line each, so the squatter a replace cleared is named at every verbosity
 *   (green; the replaced count yellow, as cleanup colours a removal). Created
 *   and fixed count tracked rows alone, and say so; a replace can count a rung
 *   promoted over dotta's own copy (core/deploy.h deploy_plan_build), and says
 *   "directories"
 * - replaced obstructing files and cleared overridden copies, in their states'
 *   words as status lists them: the receipt's replaced and cleared, each read
 *   off its own list as the preview reads the preflight's — dotta's nodes the
 *   run's acts replaced with directories on their way, what the preview promised
 *   of them (deploy_preflight_t's replaces) less a replace that stopped, which
 *   the failed rows beneath it name; and the copies the file rows' landings
 *   cleared, what the preview promised of them (deploy_preflight_t's clears)
 *   less the ones a refused removal left, which its row's failure names. Yellow,
 *   a removal; the directory each node left is a parent no row claims, so the
 *   listing names the node alone
 * - ancestors: Directories the run created on the way to a planned path, outside
 *   the plan — either class, since a claimed rung is created at its claim whether
 *   the profile tracks it or only passes through it. Verbose only — the preview
 *   never counted them, and the summary says what the preview said; the verbose
 *   listing accounts for every owned record the run wrote
 *
 * A claim the run changed at a path is said as the preview said it
 * (apply_print_claims). A path the run created, or wrote where its claim stood
 * already, says that claim as the row carries it: (mode: 0000) is the claim
 * honoured, not an anomaly; the ownership is spelled as chown(1) spells it —
 * owner, owner:group, or :group — since a half the claim does not name is not
 * unknown, the owner being the invoker's and the group no change; and a symlink,
 * whose row records no mode by design, says so instead. An owner this host cannot
 * resolve is none the path stands at (core/deploy.h deploy_verdict_t's claims),
 * so the row names none.
 *
 * Work the run skipped is not here: the plan decided it, apply_print_withheld
 * reports it, and it must be said even on runs that never execute. A failure IS
 * here — one line per row that did not land, its cause beside it (the receipt's
 * failed bucket), at every verbosity, after what did land and above the run's
 * summary: a receipt that omits what went wrong is not a receipt, and no run-level
 * error will name it (cleanup's receipt ends on its failures the same way). So
 * is a directory the run held at a working mode and could not narrow back (the
 * receipt's held), after the failed rows: the mode it was left at, the one it
 * owed, and the refusal that kept it wide. No total-count line: the exit error's
 * message is the count's one home, as for the skip block.
 *
 * Adoption (ownership stamping for pre-existing matching files) is an apply-level
 * concern and its summary is printed by cmd_apply directly.
 */
static void apply_print_deploy_receipt(
    output_t *out,
    const deploy_receipt_t *receipt
) {
    /* Verbose mode: show individual items per outcome, a section a verb, each
     * opened by its first row */
    size_t deployed_files = 0;
    for (size_t i = 0; i < receipt->deployed.count; i++) {
        const deploy_verdict_t *v = receipt->deployed.entries[i].verdict;
        const manifest_row_t *file = v->item->row;

        if (v->content != DEPLOY_CONTENT_ROW) continue;
        if (deployed_files++ == 0) {
            output_section(out, OUTPUT_VERBOSE, "Deployed files");
        }

        if (v->item->divergence & v->claims) {
            output_print(
                out, OUTPUT_VERBOSE, "  {green}✓{reset} %s",
                file->filesystem_path
            );
            apply_print_claims(out, v);
            output_endline(out, OUTPUT_VERBOSE);
            continue;
        }

        if (file->type == PATH_TYPE_SYMLINK) {
            output_print(
                out, OUTPUT_VERBOSE, "  {green}✓{reset} %s (symlink",
                file->filesystem_path
            );
            if ((v->claims & DIVERGENCE_OWNERSHIP) && (file->owner || file->group)) {
                output_print(
                    out, OUTPUT_VERBOSE, ", owner: %s%s%s",
                    file->owner ? file->owner : "", file->group ? ":" : "",
                    file->group ? file->group : ""
                );
            }
            output_print(out, OUTPUT_VERBOSE, ")\n");
            continue;
        }

        output_print(
            out, OUTPUT_VERBOSE, "  {green}✓{reset} %s (mode: %04o",
            file->filesystem_path, file->mode
        );
        if ((v->claims & DIVERGENCE_OWNERSHIP) && (file->owner || file->group)) {
            output_print(
                out, OUTPUT_VERBOSE, ", owner: %s%s%s",
                file->owner ? file->owner : "", file->group ? ":" : "",
                file->group ? file->group : ""
            );
        }
        output_print(out, OUTPUT_VERBOSE, ")\n");
    }

    size_t merged_files = 0;
    for (size_t i = 0; i < receipt->deployed.count; i++) {
        const deploy_verdict_t *v = receipt->deployed.entries[i].verdict;

        if (deploy_convergence(v) != DEPLOY_CONVERGE_MERGE) continue;
        if (merged_files++ == 0) {
            output_section(out, OUTPUT_VERBOSE, "Merged files");
        }

        output_print(
            out, OUTPUT_VERBOSE, "  {green}✓{reset} %s",
            v->item->filesystem_path
        );
        apply_print_claims(out, v);
        apply_print_side(out, v);
        output_endline(out, OUTPUT_VERBOSE);
    }

    size_t fixed_files = 0;
    for (size_t i = 0; i < receipt->deployed.count; i++) {
        const deploy_verdict_t *v = receipt->deployed.entries[i].verdict;

        if (deploy_convergence(v) != DEPLOY_CONVERGE_FIX) continue;
        if (fixed_files++ == 0) {
            output_section(out, OUTPUT_VERBOSE, "Fixed files");
        }

        output_print(
            out, OUTPUT_VERBOSE, "  {green}✓{reset} %s",
            v->item->filesystem_path
        );
        apply_print_claims(out, v);
        output_endline(out, OUTPUT_VERBOSE);
    }

    size_t created_dirs = 0;
    for (size_t i = 0; i < receipt->converged.count; i++) {
        const deploy_verdict_t *v = receipt->converged.entries[i].verdict;
        const manifest_row_t *dir = v->item->row;

        if (deploy_convergence(v) != DEPLOY_CONVERGE_CREATE) continue;
        if (created_dirs++ == 0) {
            output_section(out, OUTPUT_VERBOSE, "Created tracked directories");
        }

        output_print(
            out, OUTPUT_VERBOSE, "  {green}✓{reset} %s (mode: %04o",
            dir->filesystem_path, dir->mode
        );
        if ((v->claims & DIVERGENCE_OWNERSHIP) && (dir->owner || dir->group)) {
            output_print(
                out, OUTPUT_VERBOSE, ", owner: %s%s%s",
                dir->owner ? dir->owner : "", dir->group ? ":" : "",
                dir->group ? dir->group : ""
            );
        }
        output_print(out, OUTPUT_VERBOSE, ")\n");
    }

    size_t fixed_dirs = 0;
    for (size_t i = 0; i < receipt->converged.count; i++) {
        const deploy_verdict_t *v = receipt->converged.entries[i].verdict;

        if (deploy_convergence(v) != DEPLOY_CONVERGE_FIX) continue;
        if (fixed_dirs++ == 0) {
            output_section(out, OUTPUT_VERBOSE, "Fixed tracked directories");
        }

        output_print(
            out, OUTPUT_VERBOSE, "  {green}✓{reset} %s",
            v->item->filesystem_path
        );
        apply_print_claims(out, v);
        output_endline(out, OUTPUT_VERBOSE);
    }

    size_t replaced_dirs = 0;
    for (size_t i = 0; i < receipt->converged.count; i++) {
        const deploy_verdict_t *v = receipt->converged.entries[i].verdict;
        const manifest_row_t *dir = v->item->row;

        if (deploy_convergence(v) != DEPLOY_CONVERGE_REPLACE) continue;
        if (replaced_dirs++ == 0) {
            output_section(out, OUTPUT_VERBOSE, "Replaced directories");
        }

        output_print(
            out, OUTPUT_VERBOSE, "  {green}✓{reset} %s (mode: %04o",
            dir->filesystem_path, dir->mode
        );
        if ((v->claims & DIVERGENCE_OWNERSHIP) && (dir->owner || dir->group)) {
            output_print(
                out, OUTPUT_VERBOSE, ", owner: %s%s%s",
                dir->owner ? dir->owner : "", dir->group ? ":" : "",
                dir->group ? dir->group : ""
            );
        }
        output_print(out, OUTPUT_VERBOSE, ")\n");
    }

    if (receipt->replaced.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Replaced obstructing files");
        for (size_t i = 0; i < receipt->replaced.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {green}✓{reset} %s\n",
                receipt->replaced.entries[i]->filesystem_path
            );
        }
    }

    if (receipt->cleared.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Cleared overridden copies");
        for (size_t i = 0; i < receipt->cleared.count; i++) {
            const workspace_item_t *copy = receipt->cleared.entries[i];

            output_print(
                out, OUTPUT_VERBOSE, "  {green}✓{reset} %s%s\n", copy->filesystem_path,
                path_kind_suffix(copy->item_kind)
            );
        }
    }

    if (receipt->ancestors.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Created ancestors (outside the plan)");
        for (size_t i = 0; i < receipt->ancestors.count; i++) {
            const deploy_verdict_t *v = receipt->ancestors.entries[i].verdict;
            const manifest_row_t *dir = v->item->row;

            output_print(
                out, OUTPUT_VERBOSE, "  {green}✓{reset} %s (mode: %04o",
                dir->filesystem_path, dir->mode
            );
            if ((v->claims & DIVERGENCE_OWNERSHIP) && (dir->owner || dir->group)) {
                output_print(
                    out, OUTPUT_VERBOSE, ", owner: %s%s%s",
                    dir->owner ? dir->owner : "", dir->group ? ":" : "",
                    dir->group ? dir->group : ""
                );
            }
            output_print(out, OUTPUT_VERBOSE, ")\n");
        }
    }

    /* The rows that did not land — both kinds, verdict order, a directory by
     * its slash, each with its cause. At every verbosity, and after what landed
     * (the header carries the rationale); capped the way the skip block is. The
     * cause is the chain's root, where the refusal speaks verbatim — EISDIR,
     * ENOSPC, a blob that would not load; each wrap above it names the row, in
     * its storage spelling or its filesystem one, and the line already names it. */
    if (receipt->failed.count > 0) {
        output_section(out, OUTPUT_QUIET, "Failed deployments");
        for (size_t i = 0; i < receipt->failed.count && i < LIST_LIMIT; i++) {
            const deploy_outcome_t *o = &receipt->failed.entries[i];

            output_print(
                out, OUTPUT_QUIET, "  {red}✗{reset} %s%s (%s)\n",
                o->verdict->item->filesystem_path,
                path_kind_suffix(o->verdict->item->item_kind),
                error_message(error_root(o->error))
            );
        }
        if (receipt->failed.count > LIST_LIMIT) {
            output_print(
                out, OUTPUT_QUIET, "  ... and %zu more\n", receipt->failed.count - LIST_LIMIT
            );
        }
    }

    /* The directories the run held at a working mode and could not narrow back
     * — each wider than the mode it owed, or out of reach: the mode it was left
     * at, the one it owed, and the refusal that kept it wide, as the failed rows
     * give theirs. At every verbosity and last: what the run widened and could
     * not undo is not a receipt's to omit. The sections above still say what
     * landed, and the run records it all the same. */
    if (receipt->held.count > 0) {
        output_section(out, OUTPUT_QUIET, "Directories left wide");
        for (size_t i = 0; i < receipt->held.count && i < LIST_LIMIT; i++) {
            const deploy_hold_t *hold = &receipt->held.entries[i];

            output_print(
                out, OUTPUT_QUIET, "  {red}✗{reset} %s (mode %04o, not %04o: %s)\n",
                hold->item->filesystem_path, deploy_working_mode(hold->mode), hold->mode,
                error_message(error_root(hold->error))
            );
        }
        if (receipt->held.count > LIST_LIMIT) {
            output_print(
                out, OUTPUT_QUIET, "  ... and %zu more\n", receipt->held.count - LIST_LIMIT
            );
        }
    }
}

/**
 * Print deploy's lines of the run's summary: each act the run carried out, counted
 * — or, where it changed no row the plan held and failed at none, that nothing
 * was deployed
 *
 * A line per category of the receipt (apply_print_deploy_receipt) that holds
 * any, in the order its sections print, each an act the run did, in the summary's
 * one block whichever prints first. At every level: the verbose sections, and
 * the failures at every level, stand above it, so the run ends on its counts
 * however much it listed. The rows the plan held are the verdicts and the skips
 * (core/deploy.h deploy_preflight_t), so nothing was deployed where each was
 * skipped or had nothing of it to set (DEPLOY_CONVERGE_NONE), and what printed
 * above names it, the skip block or its warning. A plan that held no row — a
 * run of cleanup's alone — says nothing here, and neither does one whose rows
 * failed, which the receipt names.
 *
 * @param out Output context (must not be NULL)
 * @param verdicts Preflight's decisions (must not be NULL)
 * @param receipt What the run carried out: the empty one where it carried out
 *                nothing (must not be NULL)
 */
static void apply_print_deploy_summary(
    output_t *out,
    const deploy_preflight_t *verdicts,
    const deploy_receipt_t *receipt
) {
    /* The verbs, folded off the carried-out fates as the preview folds them off
     * the verdicts (apply_print_deploy_preview) */
    size_t deployed_files = 0; size_t merged_files = 0; size_t fixed_files = 0;

    for (size_t i = 0; i < receipt->deployed.count; i++) {
        switch (deploy_convergence(receipt->deployed.entries[i].verdict)) {
            case DEPLOY_CONVERGE_NONE:    break;
            case DEPLOY_CONVERGE_CREATE:
            case DEPLOY_CONVERGE_REPLACE: deployed_files++; break;
            case DEPLOY_CONVERGE_MERGE:   merged_files++; break;
            case DEPLOY_CONVERGE_FIX:     fixed_files++; break;
        }
    }

    size_t created_dirs = 0; size_t fixed_dirs = 0; size_t replaced_dirs = 0;

    for (size_t i = 0; i < receipt->converged.count; i++) {
        switch (deploy_convergence(receipt->converged.entries[i].verdict)) {
            case DEPLOY_CONVERGE_NONE:
            case DEPLOY_CONVERGE_MERGE:   break;
            case DEPLOY_CONVERGE_CREATE:  created_dirs++; break;
            case DEPLOY_CONVERGE_FIX:     fixed_dirs++; break;
            case DEPLOY_CONVERGE_REPLACE: replaced_dirs++; break;
        }
    }

    if (verdicts->files.count + verdicts->directories.count + verdicts->skipped.count > 0 &&
        deployed_files + merged_files + fixed_files + created_dirs + fixed_dirs +
        replaced_dirs == 0 && receipt->failed.count == 0) {
        output_summary(out, OUTPUT_NORMAL, "Nothing was deployed");
        return;
    }

    if (deployed_files > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Deployed {green}%zu{reset} file%s",
            deployed_files, deployed_files == 1 ? "" : "s"
        );
    }

    if (merged_files > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Merged {green}%zu{reset} file%s",
            merged_files, merged_files == 1 ? "" : "s"
        );
    }

    if (fixed_files > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Fixed {green}%zu{reset} file%s",
            fixed_files, fixed_files == 1 ? "" : "s"
        );
    }

    if (created_dirs > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Created {green}%zu{reset} tracked director%s",
            created_dirs, created_dirs == 1 ? "y" : "ies"
        );
    }

    if (fixed_dirs > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Fixed {green}%zu{reset} tracked director%s",
            fixed_dirs, fixed_dirs == 1 ? "y" : "ies"
        );
    }

    if (replaced_dirs > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Replaced {yellow}%zu{reset} director%s",
            replaced_dirs, replaced_dirs == 1 ? "y" : "ies"
        );
    }

    if (receipt->replaced.count > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Replaced {yellow}%zu{reset} obstructing file%s with %s",
            receipt->replaced.count, receipt->replaced.count == 1 ? "" : "s",
            receipt->replaced.count == 1 ? "a directory" : "directories"
        );
    }

    if (receipt->cleared.count > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Cleared {yellow}%zu{reset} overridden cop%s",
            receipt->cleared.count, receipt->cleared.count == 1 ? "y" : "ies"
        );
    }
}

/**
 * Print cleanup's receipt
 *
 * The run's receipt: per-item sections at verbose and the failures at every level,
 * its counts the summary's (apply_print_cleanup_summary). Every number is a bucket
 * size, read off two objects because the run's story is held by two: the verdicts
 * hold what cleanup decided and never acted on — released, skipped or refused
 * at preflight, gone at load — and the receipt what execute found and did — pruned,
 * gone by the time it looked, refused, failed (cleanup_receipt_t). Each read
 * names its source; this adds nothing of its own.
 *
 * A receipt reports effects. That is why this one re-tells a fate deploy's does
 * not: a deploy skip has no effect at all — nothing written, no record moved —
 * and the preview is its one home, where a cleanup release is an effect (the
 * record retires) and belongs here too. A release and a reclaim are the record's
 * alone — each retires a record and touches nothing on disk — so each is told
 * only where the record phase landed it (recorded, apply_write_record): a store
 * that refused the phase took every retire back, and the next run that lands
 * one tells it. Every other fate names an act on disk, which stands either way.
 * A second telling says the same thing in the same order as the first, so the
 * sections (kind-major) and the summary's counts (fate-major) both take the
 * preview's order — pruned, released, skipped, then what was already gone — and
 * the sections close on the failures: one section at every verbosity, both kinds
 * in act order, each row with its cause, the shape of deploy's "Failed
 * deployments". Where a section has more than one source — the skipped files
 * and directories (skipped for a reason or refused at preflight, and a directory
 * refused at removal), the reclaimed paths (gone at load, gone by the time the
 * run looked) — the verdicts' rows print first, so a run that had both names
 * each once.
 */
static void apply_print_cleanup_receipt(
    output_t *out,
    const cleanup_preflight_t *verdicts,
    const cleanup_receipt_t *receipt,
    bool recorded
) {
    /* Verbose mode: show individual items per outcome */
    if (receipt->pruned_files.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Pruned orphaned files");
        for (size_t i = 0; i < receipt->pruned_files.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {green}[pruned]{reset} %s\n",
                receipt->pruned_files.entries[i].item->filesystem_path
            );
        }
    }

    if (recorded && verdicts->released_files.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Released files");
        for (size_t i = 0; i < verdicts->released_files.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {cyan}[released]{reset} %s\n",
                verdicts->released_files.entries[i]->filesystem_path
            );
        }
    }

    /* Each skipped file's reason was named by the preview — the skipped-files
     * block for the item's own, the needing-root block for the run's — and both
     * always print; the receipt only confirms the skip. */
    if (verdicts->skipped_files.count + verdicts->refused_files.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Skipped orphaned files");
        for (size_t i = 0; i < verdicts->skipped_files.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {yellow}[skipped]{reset} %s\n",
                verdicts->skipped_files.entries[i]->filesystem_path
            );
        }
        for (size_t i = 0; i < verdicts->refused_files.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {yellow}[skipped]{reset} %s\n",
                verdicts->refused_files.entries[i]->filesystem_path
            );
        }
    }

    if (recorded && verdicts->absent_files.count + receipt->reclaimed_files.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Reclaimed orphaned files");
        for (size_t i = 0; i < verdicts->absent_files.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {cyan}[reclaimed]{reset} %s\n",
                verdicts->absent_files.entries[i]->filesystem_path
            );
        }
        for (size_t i = 0; i < receipt->reclaimed_files.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {cyan}[reclaimed]{reset} %s\n",
                receipt->reclaimed_files.entries[i].item->filesystem_path
            );
        }
    }

    if (receipt->pruned_dirs.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Pruned orphaned directories");
        for (size_t i = 0; i < receipt->pruned_dirs.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {green}[pruned]{reset} %s\n",
                receipt->pruned_dirs.entries[i].item->filesystem_path
            );
        }
    }

    if (recorded && verdicts->released_dirs.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Released directories");
        for (size_t i = 0; i < verdicts->released_dirs.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {cyan}[released]{reset} %s\n",
                verdicts->released_dirs.entries[i]->filesystem_path
            );
        }
    }

    if (verdicts->skipped_dirs.count + verdicts->refused_dirs.count +
        receipt->skipped_dirs.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Skipped orphaned directories");
        for (size_t i = 0; i < verdicts->skipped_dirs.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {yellow}[skipped]{reset} %s\n",
                verdicts->skipped_dirs.entries[i]->filesystem_path
            );
        }
        for (size_t i = 0; i < verdicts->refused_dirs.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {yellow}[skipped]{reset} %s\n",
                verdicts->refused_dirs.entries[i]->filesystem_path
            );
        }
        for (size_t i = 0; i < receipt->skipped_dirs.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {yellow}[skipped]{reset} %s\n",
                receipt->skipped_dirs.entries[i].item->filesystem_path
            );
        }
    }

    if (recorded && verdicts->absent_dirs.count + receipt->reclaimed_dirs.count > 0) {
        output_section(out, OUTPUT_VERBOSE, "Reclaimed orphaned directories");
        for (size_t i = 0; i < verdicts->absent_dirs.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {cyan}[reclaimed]{reset} %s\n",
                verdicts->absent_dirs.entries[i]->filesystem_path
            );
        }
        for (size_t i = 0; i < receipt->reclaimed_dirs.count; i++) {
            output_print(
                out, OUTPUT_VERBOSE, "  {cyan}[reclaimed]{reset} %s\n",
                receipt->reclaimed_dirs.entries[i].item->filesystem_path
            );
        }
    }

    /* The items the run could not remove — both kinds, act order, a directory
     * by its slash, each with its cause. At every verbosity, and after what went
     * (the header carries the rationale); capped the way deploy's failed section
     * is. The cause is the chain's root, where the refusal speaks verbatim —
     * EROFS, an immutable flag's EPERM, EBUSY — read as deploy's failed rows
     * read theirs. */
    if (receipt->failed.count > 0) {
        output_section(out, OUTPUT_QUIET, "Failed prunes");
        for (size_t i = 0; i < receipt->failed.count && i < LIST_LIMIT; i++) {
            const cleanup_outcome_t *o = &receipt->failed.entries[i];

            output_print(
                out, OUTPUT_QUIET, "  {red}✗{reset} %s%s (%s)\n",
                o->item->filesystem_path, path_kind_suffix(o->item->item_kind),
                error_message(error_root(o->error))
            );
        }
        if (receipt->failed.count > LIST_LIMIT) {
            output_print(
                out, OUTPUT_QUIET, "  ... and %zu more\n", receipt->failed.count - LIST_LIMIT
            );
        }
    }
}

/**
 * Print cleanup's lines of the run's summary: what it did, and what it did not
 * do, counted
 *
 * The receipt's fates (apply_print_cleanup_receipt), a line each that holds any,
 * in the preview's order — pruned, released, skipped, then what was already gone
 * — each read off the object that holds it, in the summary's one block: deploy's
 * lines above it, where it has any. The acts the run did carry their mark, and
 * what it did not do is said plainly; a release and a reclaim, the record's alone,
 * only where the record phase landed them, as the receipt tells them. At every
 * level: the verbose sections, and the failures at every level, stand above it.
 *
 * @param out Output context (must not be NULL)
 * @param verdicts Preflight's decisions (must not be NULL)
 * @param receipt What execute found and did: the empty one where nothing ran
 *                (must not be NULL)
 * @param recorded Whether the record phase landed (apply_write_record): a store
 *                 that refused it took every release and reclaim back
 */
static void apply_print_cleanup_summary(
    output_t *out,
    const cleanup_preflight_t *verdicts,
    const cleanup_receipt_t *receipt,
    bool recorded
) {
    if (receipt->pruned_files.count > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Pruned {yellow}%zu{reset} orphaned file%s",
            receipt->pruned_files.count,
            receipt->pruned_files.count == 1 ? "" : "s"
        );
    }

    if (receipt->pruned_dirs.count > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Pruned {yellow}%zu{reset} orphaned director%s",
            receipt->pruned_dirs.count,
            receipt->pruned_dirs.count == 1 ? "y" : "ies"
        );
    }

    if (recorded && verdicts->released_files.count > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Released {cyan}%zu{reset} file%s from management",
            verdicts->released_files.count,
            verdicts->released_files.count == 1 ? "" : "s"
        );
    }

    if (recorded && verdicts->released_dirs.count > 0) {
        output_success(
            out, OUTPUT_NORMAL, "Released {cyan}%zu{reset} director%s from management",
            verdicts->released_dirs.count,
            verdicts->released_dirs.count == 1 ? "y" : "ies"
        );
    }

    /* No reason here: the preview's skipped-files block named these files, their
     * reasons and the --force override, its refused-prunes block the ones the
     * parent refuses and the sudo line, and both always print — including on
     * the run that reports this line. */
    size_t skipped_files = verdicts->skipped_files.count + verdicts->refused_files.count;

    if (skipped_files > 0) {
        output_summary(
            out, OUTPUT_NORMAL, "Skipped {yellow}%zu{reset} orphaned file%s",
            skipped_files, skipped_files == 1 ? "" : "s"
        );
    }

    /* Nor here: a directory is skipped because something the run skips is still
     * in it, because the workspace could not verify it, because its home moved,
     * because its parent refuses the run, or because its turn found it retyped,
     * unreachable or not empty. Nor a pointer at --verbose, which names them as
     * it names every count's paths. */
    size_t skipped_dirs = verdicts->skipped_dirs.count + verdicts->refused_dirs.count +
        receipt->skipped_dirs.count;

    if (skipped_dirs > 0) {
        output_summary(
            out, OUTPUT_NORMAL, "Skipped {yellow}%zu{reset} orphaned director%s",
            skipped_dirs, skipped_dirs == 1 ? "y" : "ies"
        );
    }

    /* Orphans already gone from the filesystem when the run loaded, and the ones
     * gone by the time the run looked. Reported separately from "Pruned" — no
     * removal happened or was needed — and named for the paths, not for the record
     * rows that retire behind them: what the user has here is a path that is
     * already gone. */
    size_t reclaimed = verdicts->absent_files.count + verdicts->absent_dirs.count +
        receipt->reclaimed_files.count + receipt->reclaimed_dirs.count;

    if (recorded && reclaimed > 0) {
        output_success(
            out, OUTPUT_NORMAL,
            "Reclaimed {cyan}%zu{reset} orphaned path%s (already gone)",
            reclaimed, reclaimed == 1 ? "" : "s"
        );
    }
}

/**
 * List the paths behind a preview count, capped
 *
 * One shape for every preview list, so a long directory list is trimmed and counted
 * the way a long file list is rather than vanishing whole. The glyph says which
 * count the path belongs to: a cyan bullet for what the run acts on, a yellow
 * slash for what it deliberately leaves.
 */
static void apply_print_paths(
    output_t *out,
    workspace_items_t items,
    output_color_t color,
    const char *glyph
) {
    for (size_t i = 0; i < items.count && i < LIST_LIMIT; i++) {
        output_colored(out, OUTPUT_VERBOSE, color, "    %s", glyph);
        output_print(out, OUTPUT_VERBOSE, " %s\n", items.entries[i]->filesystem_path);
    }

    if (items.count > LIST_LIMIT) {
        output_print(
            out, OUTPUT_VERBOSE, "    ... and %zu more\n", items.count - LIST_LIMIT
        );
    }
}

/**
 * Print the cleanup preview: what cleanup will do, read off its verdicts
 *
 * The preview, the prompt below it and the outcome after it are three sentences
 * about the same work, in the same words: a preview line and its outcome line
 * name one verdict with one verb ("will be pruned" / "Pruned"), differing only
 * in tense. Equal counts for a run the world did not move under: a path gone,
 * or a directory refilled, between the prompt and the removal moves one item
 * from the promise here to the receipt's own buckets (reclaimed, skipped), and
 * the receipt says so from its side (apply_print_cleanup_receipt).
 *
 * The summaries only count the files the run will not prune; three blocks name
 * them, with different messaging. The released ones close this preview: a release
 * is a promise of an effect — the record retires — and nothing is asked about
 * it, so the block is the preview's to make. The skipped ones are two buckets
 * under one count — the skip is the fate, and the record stays either way — named
 * apart by what stands in their way: the item's own reason and the one lever
 * that overrides it (apply_print_cleanup_skips), or the parent that refuses the
 * run and the command that holds root (apply_print_cleanup_refused).
 */
static void apply_print_cleanup_preview(
    output_t *out,
    const cleanup_preflight_t *verdicts
) {
    size_t skipped_files = verdicts->skipped_files.count + verdicts->refused_files.count;
    size_t skipped_dirs = verdicts->skipped_dirs.count + verdicts->refused_dirs.count;

    /* Every planned item lands in exactly one bucket, so these are the
     * present-orphan counts and the state-only count. */
    size_t present_files = verdicts->prunable_files.count + skipped_files +
        verdicts->released_files.count;
    size_t present_dirs = verdicts->prunable_dirs.count + skipped_dirs +
        verdicts->released_dirs.count;

    /* A plan with no work — no orphans in scope, or every one spared or kept —
     * has nothing to say, and says nothing. The sum is the plan's work, by the
     * partition above (cleanup_preflight_t's two equations), so only such a plan
     * returns here. */
    if (present_files + present_dirs + verdicts->absent_files.count +
        verdicts->absent_dirs.count == 0) {
        return;
    }

    if (present_files + verdicts->absent_files.count > 0) {
        output_section(out, OUTPUT_NORMAL, "Orphaned files");

        /* The prunable summary splits by what took each claim — a naming, not a
         * verdict: every line is cleanup's one prunable bucket, named together
         * in the list below, and the split only names the cause, asked in this
         * order. A relocated copy's claim moved with its target or home
         * (core/workspace.h workspace_relocation_t against NONE, the one presence
         * question every screen asks), standing at its new path or not, which
         * "(no longer active)" would hide: a BOUND one by its own verdict, a
         * SHARED one under --force. A deleted one's profile's history says update
         * or revert deleted it (workspace_item_t's departure), as status's line
         * says it (core/workspace.c workspace_item_line) — a relocation first
         * where its claim stands elsewhere all the same, the view reading its
         * profile at a commit that holds the name. The rest are no longer active:
         * a profile disabled, and under --force a copy whose history would not
         * read. */
        size_t moved = 0;
        size_t deleted = 0;
        for (size_t i = 0; i < verdicts->prunable_files.count; i++) {
            const workspace_item_t *item = verdicts->prunable_files.entries[i];

            if (item->relocation != WORKSPACE_RELOCATION_NONE) {
                moved++;
            } else if (item->departure && item->departure->kind == PROFILE_DEPARTURE_DELETED) {
                deleted++;
            }
        }

        if (verdicts->prunable_files.count - moved - deleted > 0) {
            output_print(
                out, OUTPUT_NORMAL,
                "  {yellow}%zu{reset} file%s will be pruned (no longer active)\n",
                verdicts->prunable_files.count - moved - deleted,
                verdicts->prunable_files.count - moved - deleted == 1 ? "" : "s"
            );
        }

        if (deleted > 0) {
            output_print(
                out, OUTPUT_NORMAL,
                "  {yellow}%zu{reset} file%s will be pruned (deleted from their profiles)\n",
                deleted, deleted == 1 ? "" : "s"
            );
        }

        if (moved > 0) {
            output_print(
                out, OUTPUT_NORMAL,
                "  {yellow}%zu{reset} file%s will be pruned "
                "(relocated: the claim moved with its target or home)\n",
                moved, moved == 1 ? "" : "s"
            );
        }

        /* What a forced prune takes that Git may lack, whatever took the claim:
         * asked of the copy and never of its skip reason (cleanup_skip_reason),
         * where a moved home outranks an edit, and a moved claim is a reason
         * and no edit */
        size_t discards = 0;
        for (size_t i = 0; i < verdicts->prunable_files.count; i++) {
            if (!workspace_untouched(verdicts->prunable_files.entries[i])) {
                discards++;
            }
        }
        if (discards > 0) {
            output_print(
                out, OUTPUT_NORMAL,
                "  {yellow}%zu{reset} of them discard%s local changes\n",
                discards, discards == 1 ? "s" : ""
            );
        }

        /* Every list follows the count that promises it, so a name is never read
         * against the wrong fate. One list here, under the prune lines it spans:
         * the released and skipped files are named in blocks of their own below
         * — the released ones closing this preview, the skipped ones with their
         * reasons in the block after it — so their counts stand alone. */
        apply_print_paths(out, verdicts->prunable_files, OUTPUT_COLOR_CYAN, "•");

        if (verdicts->released_files.count > 0) {
            output_print(
                out, OUTPUT_NORMAL,
                "  {cyan}%zu{reset} file%s will be released from management\n",
                verdicts->released_files.count,
                verdicts->released_files.count == 1 ? "" : "s"
            );
        }

        if (skipped_files > 0) {
            output_print(
                out, OUTPUT_NORMAL,
                "  {yellow}%zu{reset} file%s will be skipped\n",
                skipped_files,
                skipped_files == 1 ? "" : "s"
            );
        }

        /* A state effect with no filesystem effect: the path was already gone
         * when the run loaded, so only the record retires. Said in the block's
         * own noun and gated into it, because a run whose orphans are all absent
         * still has this to say. It breaks the block's future tense on purpose
         * — every other line promises an action, this one reports there is none. */
        if (verdicts->absent_files.count > 0) {
            output_print(
                out, OUTPUT_NORMAL,
                "  {cyan}%zu{reset} file%s already gone (nothing to remove)\n",
                verdicts->absent_files.count,
                verdicts->absent_files.count == 1 ? " is" : "s are"
            );
        }
    }

    if (present_dirs + verdicts->absent_dirs.count > 0) {
        output_section(out, OUTPUT_NORMAL, "Orphaned directories");

        if (verdicts->prunable_dirs.count > 0) {
            output_print(
                out, OUTPUT_NORMAL, "  {cyan}%zu{reset} director%s will be pruned\n",
                verdicts->prunable_dirs.count,
                verdicts->prunable_dirs.count == 1 ? "y" : "ies"
            );
        }

        apply_print_paths(out, verdicts->prunable_dirs, OUTPUT_COLOR_CYAN, "•");

        /* All three fates are named here, each list under its own count, because
         * a directory gets no block of its own: nothing is asked of the user
         * about a released one (the arrow says "left alone"), and a directory
         * left behind is not the event a file left behind is — whether the
         * workspace released it or it holds something this run will never remove
         * (cleanup.h's classes). A skipped directory holds something the run
         * skips, could not be verified (status tags it [unverified]), sits under
         * a moved home ([relocated] — the skip --force lifts), or sits under a
         * parent that refuses the run (the needing-root block names it); the
         * slash says "left alone this run" for each. */
        if (verdicts->released_dirs.count > 0) {
            output_print(
                out, OUTPUT_NORMAL,
                "  {cyan}%zu{reset} director%s will be released from management\n",
                verdicts->released_dirs.count,
                verdicts->released_dirs.count == 1 ? "y" : "ies"
            );
        }

        apply_print_paths(out, verdicts->released_dirs, OUTPUT_COLOR_CYAN, "→");

        if (skipped_dirs > 0) {
            output_print(
                out, OUTPUT_NORMAL, "  {yellow}%zu{reset} director%s will be skipped\n",
                skipped_dirs, skipped_dirs == 1 ? "y" : "ies"
            );
        }

        apply_print_paths(out, verdicts->skipped_dirs, OUTPUT_COLOR_YELLOW, "⊘");
        apply_print_paths(out, verdicts->refused_dirs, OUTPUT_COLOR_YELLOW, "⊘");

        if (verdicts->absent_dirs.count > 0) {
            output_print(
                out, OUTPUT_NORMAL,
                "  {cyan}%zu{reset} director%s already gone (nothing to remove)\n",
                verdicts->absent_dirs.count,
                verdicts->absent_dirs.count == 1 ? "y is" : "ies are"
            );
        }
    }

    /* Released files are informational: nothing is asked of the user, and --force
     * does not change their fate (see cleanup.h). So the block closes with the
     * consequence, indented under the rows the way "Profile reassignments" closes
     * — not a remedy, which stands off — and that closing line carries the half
     * the header cannot: pruned removes and released keeps, and only the line
     * under the rows says which. A release has five causes — the workspace's
     * four (state RELEASED): a file's history keeps it, dotta never deployed
     * it, another kind of path stands there, or the record is a stale key of a
     * path a row stands on under another spelling; and a squatter above the path,
     * whose orphan the load never looked at (core/cleanup.c cleanup_verdict's
     * displaced arm) — and each row says its cause where its item can, as status's
     * line for it does, being that line's (core/workspace.c workspace_item_line):
     * the first two named, whose alone for the rest, cleanup having no per-row
     * reason for a release the way cleanup_skip_reason answers for a skip. Hence
     * the closer's one thing true of all five: nothing on disk was touched. A
     * second half saying what dotta stops doing ("no longer managed by dotta")
     * was false of the fourth, which is about a file this same run may adopt
     * eleven lines above, and the header says the rest. */
    if (verdicts->released_files.count > 0) {
        output_section(out, OUTPUT_NORMAL, "Released files");

        for (size_t i = 0; i < verdicts->released_files.count; i++) {
            const workspace_line_t line = workspace_item_line(verdicts->released_files.entries[i]);

            output_print(
                out, OUTPUT_NORMAL, "  {cyan}→{reset} %s {dim}(%s){reset}\n",
                line.path, line.metadata
            );
        }

        output_info(out, OUTPUT_NORMAL, "  Nothing on disk was touched");
    }
}

/**
 * Print the cleanup skips: the orphaned files the run will not prune, and why
 *
 * Each is named with its reason, then the ways out its rows have, closed as the
 * deploy block closes its own (apply_print_deploy_skips): the line the deploy-side
 * conflict block also ends with — --force overrides every skip here, at the commit
 * an orphan's profile was read at where the line names one (revisions) — and,
 * where a row names a read that failed, what lifts the read — sudo where the
 * bits refused it, for a run that holds none, and the key where none opened it,
 * the switch first where encryption is off (config->encryption_enabled). The
 * header names the fate in the receipt's own words for this bucket — the two
 * blocks that map one-to-one onto a receipt section, this and "Released files",
 * name it identically there and here — which also keeps it clear of the deploy
 * block's "Skipped paths" above, whose rows carry the same shape. The labels
 * name the reasons, because no one reason covers the block — a skipped relocation
 * is byte-clean and an unverifiable copy may be — and the --force line names
 * the cost the same way: what stands there, whatever its state. The ways to keep
 * a skipped file are the inverse of the command that orphaned it (profile enable,
 * add) or a move aside, and every line names the profile; they are not spelled out.
 *
 * The previews end with it and the refusals (apply_print_cleanup_refused), so
 * that guidance is what the user is looking at when the confirmation prompt
 * arrives.
 */
static void apply_print_cleanup_skips(
    output_t *out, const config_t *config, const cleanup_preflight_t *verdicts,
    const hashmap_t *revisions
) {
    if (verdicts->skipped_files.count == 0) return;

    output_section(out, OUTPUT_NORMAL, "Skipped orphaned files");

    for (size_t i = 0; i < verdicts->skipped_files.count; i++) {
        const workspace_item_t *item = verdicts->skipped_files.entries[i];

        /* How the reason reads on screen. The reason itself is cleanup's
         * (cleanup_skip_reason); this only names it — red where the file's own
         * content has moved away from what dotta deployed, yellow where dotta
         * simply cannot vouch for it or deliberately skips it. */
        const char *glyph = NULL;
        const char *label = NULL;
        output_color_t color = OUTPUT_COLOR_YELLOW;

        switch (cleanup_skip_reason(item)) {
            case CLEANUP_SKIP_MODIFIED:
                glyph = "✗";
                label = "modified";
                color = OUTPUT_COLOR_RED;
                break;
            case CLEANUP_SKIP_RELOCATED:
                /* The skip is the SHARED class alone (core/cleanup.h), and of
                 * the two namespaces in it only home/ ever relocates — so the
                 * word is true by construction and not by a label test here. */
                glyph = "⚠";
                label = "home changed";
                break;
            case CLEANUP_SKIP_CLAIM_CHANGED:
                /* The reason covers either claim axis, so the label names the
                 * ones that moved, in the tags' words (core/workspace.h
                 * divergence_type_t). */
                glyph = "⚠";
                label = (item->divergence & DIVERGENCE_MODE) &&
                    (item->divergence & DIVERGENCE_OWNERSHIP)
                      ? "mode and ownership changed"
                      : (item->divergence & DIVERGENCE_MODE) ? "mode changed"
                      : "ownership changed";
                break;
            case CLEANUP_SKIP_UNVERIFIED:
                /* The failed look's word, the deploy block's UNREADABLE row's
                 * (apply_fault_label) */
                glyph = "?";
                label = apply_fault_label(item->fault);
                break;
            case CLEANUP_SKIP_NONE:
                /* A file is in skipped_files because a reason names it */
                CHECK_ARG(false, "a skipped file has its reason");
        }

        output_colored(out, OUTPUT_NORMAL, color, "  %s", glyph);
        output_print(out, OUTPUT_NORMAL, " %s ", item->filesystem_path);
        output_colored(out, OUTPUT_NORMAL, color, "(%s from ", label);
        output_print(out, OUTPUT_NORMAL, "{cyan}%s{reset}", item->profile);
        output_colored(out, OUTPUT_NORMAL, color, ")\n");
    }

    /* The --force line, which every skip here is the flag's to lift, reading
     * the path where the run read it: at its commit where any orphan's profile,
     * its record's, was read at one — the head may claim what the commit left
     * out, and the plain form would deploy over the copy it promised to prune;
     * else at the path, where that scan ran out */
    size_t r = 0;
    for (; r < verdicts->skipped_files.count; r++) {
        if (hashmap_get(revisions, verdicts->skipped_files.entries[r]->profile)) {
            output_info(
                out, OUTPUT_NORMAL,
                "  Use 'dotta apply --force <profile>:<path>@<commit>' to prune one anyway "
                "(discards what stands there)"
            );
            break;
        }
    }
    if (r == verdicts->skipped_files.count) {
        output_info(
            out, OUTPUT_NORMAL,
            "  Use 'dotta apply --force <path>' to prune one anyway (discards what "
            "stands there)"
        );
    }

    /* A row's fault is the read its label names: a fault ranks first
     * (cleanup_skip_reason), so a skipped file that carries one is labelled by
     * it (apply_fault_label) */
    for (size_t i = 0; !identity()->privileged && i < verdicts->skipped_files.count; i++) {
        if (verdicts->skipped_files.entries[i]->fault == WORKSPACE_FAULT_UNREADABLE) {
            output_info(out, OUTPUT_NORMAL, "  Run under sudo to prune them");
            break;
        }
    }
    for (size_t i = 0; i < verdicts->skipped_files.count; i++) {
        if (verdicts->skipped_files.entries[i]->fault == WORKSPACE_FAULT_LOCKED) {
            output_info(
                out, OUTPUT_NORMAL, config->encryption_enabled
                    ? "  Run 'dotta key set' to prune them"
                    : "  Set encryption.enabled = true, then run 'dotta key set' to "
                "prune them"
            );
            break;
        }
    }
}

/**
 * Print the cleanup refusals: what the run cannot prune, and the way out offered
 *
 * Both kinds in one section — files, then the directories deepest first, each
 * by its slash — each row naming the parent whose bits deny the run, verbatim,
 * in the words deploy's PERMISSION row uses for the same fact ("… is not writable";
 * "ancestry cannot be reached" where the workspace's own lstat was denied on
 * the way — the occupant says so, and the parent the probe asked need not be
 * the rung that refused), and the one closer: sudo, named for a run that holds
 * none the way apply_print_deploy_skips names it — asked of the identity, never
 * handed in. Capped like deploy's block — one root-owned parent can refuse a
 * whole subtree — where cleanup's skipped-files block is not (every row there
 * carries a reason of its own). Neither a --force line nor a by-hand one: root
 * is not a flag, and the row already names the directory a hand would have to open.
 *
 * Last of the previews, after the skips it is the sibling of: a refusal is a
 * skip by fate — the count lines above say "skipped", the record stays, the receipt
 * confirms it under that word — and this block is where its reason lives, the
 * run's rather than the item's (cleanup_preflight_t). Under a run that holds
 * root it holds only what the bits deny root as well (a MAC policy, an NFS export
 * that squashes root), and the closer, which names root, is withheld from it.
 * So the header names the fate, the bucket's own word and the twin of the receipt's
 * "Failed prunes", which is true whoever holds the run; root is the closer's alone.
 */
static void apply_print_cleanup_refused(
    output_t *out,
    const cleanup_preflight_t *verdicts
) {
    const workspace_items_t kinds[] = { verdicts->refused_files, verdicts->refused_dirs };
    size_t total = kinds[0].count + kinds[1].count;

    if (total == 0) return;

    output_section(out, OUTPUT_NORMAL, "Refused prunes");

    size_t shown = 0;
    for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
        for (size_t i = 0; i < kinds[k].count && shown < LIST_LIMIT; i++, shown++) {
            const workspace_item_t *item = kinds[k].entries[i];
            const char *path = item->filesystem_path;

            if (item->occupant == FS_OCCUPANT_UNKNOWN) {
                output_print(
                    out, OUTPUT_NORMAL, "  {red}✗{reset} %s%s (ancestry cannot be reached)\n",
                    path, path_kind_suffix(item->item_kind)
                );
            } else {
                output_print(
                    out, OUTPUT_NORMAL, "  {red}✗{reset} %s%s (%.*s is not writable)\n", path,
                    path_kind_suffix(item->item_kind), (int) path_parent_len(path), path
                );
            }
        }
    }
    if (total > LIST_LIMIT) {
        output_print(out, OUTPUT_NORMAL, "  ... and %zu more\n", total - LIST_LIMIT);
    }

    if (!identity()->privileged) {
        output_info(out, OUTPUT_NORMAL, "  Run under sudo to prune them");
    }
}

/**
 * What apply hands its hooks: every path the decided run changes on disk, once
 *
 * Every row the run lands — a directory it creates, converges or puts where a
 * squatter stood, a file or a link it writes, a file it merges with its edit or
 * whose claim alone it sets — and the claimed directories it creates on their
 * way; every orphan it removes — dotta's node above rows, replaced by their
 * directory, its copies beneath a blob row, cleared, and the prunes. Built before
 * the pre-hook and handed unchanged to the post-hook, as remove's is (cmds/remove.c
 * remove_hook_paths), so a run that fails part-way hands paths it did not change.
 *
 * A copy a clearance's walk met twice, its directory changing under it, is handed
 * twice (core/deploy.h deploy_preflight_t). A conflict settled for ours is handed
 * though it may change nothing of the file, which only the act can say
 * (core/deploy.c deploy_merge). A row the run can set nothing of is not
 * (DEPLOY_CONVERGE_NONE). And on no list is what the run changes and no verdict
 * names: a parent no row claims, created on the way (core/deploy.c
 * create_ancestor), the OS metadata a removed directory held (sys/filesystem.h
 * fs_remove_empty_dir), and a claimed directory the run opened for a write beneath
 * it and the release could not narrow back (core/deploy.h deploy_receipt_t's held).
 *
 * @param arena The list's arena (must not be NULL)
 * @param deploy_verdicts The run's deploy preflight (must not be NULL)
 * @param cleanup_verdicts The run's cleanup preflight (must not be NULL)
 * @return The paths, copies in `arena`
 */
static string_array_t apply_hook_paths(
    arena_t *arena,
    const deploy_preflight_t *deploy_verdicts,
    const cleanup_preflight_t *cleanup_verdicts
) {
    /* Each path once with no seen-set, by construction: the view holds one row
     * a path, the ancestors among them the directory rows the run does not
     * converge, and an orphan stands where no row does, one record a path and
     * one state an item — replaced, cleared or pruned; the list keeps copies,
     * the shape the hook contract's char *const * takes as it stands */
    string_array_t paths;
    string_array_init(&paths, arena, 0);

    /* The rows the run lands, and the claimed directories it creates on their way */
    const deploy_verdicts_t *rows[] = {
        &deploy_verdicts->directories,
        &deploy_verdicts->files,
        &deploy_verdicts->ancestors,
    };
    for (size_t b = 0; b < sizeof(rows) / sizeof(rows[0]); b++) {
        for (size_t i = 0; i < rows[b]->count; i++) {
            if (deploy_convergence(&rows[b]->entries[i]) == DEPLOY_CONVERGE_NONE) continue;

            string_array_push(&paths, rows[b]->entries[i].item->filesystem_path);
        }
    }

    /* The orphans it removes: dotta's nodes and copies in the landings' way,
     * then the prunes */
    const workspace_items_t *orphans[] = {
        &deploy_verdicts->replaces,
        &deploy_verdicts->clears,
        &cleanup_verdicts->prunable_files,
        &cleanup_verdicts->prunable_dirs,
    };
    for (size_t b = 0; b < sizeof(orphans) / sizeof(orphans[0]); b++) {
        for (size_t i = 0; i < orphans[b]->count; i++) {
            string_array_push(&paths, orphans[b]->entries[i]->filesystem_path);
        }
    }

    return paths;
}

/**
 * Ask whether to make the run — or answer yes where no question is owed: --force,
 * which answers in advance; a configuration that asks none; a run that removes
 * nothing
 *
 * A run removes what its previews say is replaced, cleared or pruned. What it
 * takes unforced, landing and removing alike, holds no change Git lacks as the
 * load found it — but for an edit it merges, whose every change is in the file
 * it writes, save what a side the line names gives up, that flag a consent as
 * --force is — so the question is for the path that goes, and a landing leaves
 * its path standing. It names the run whole, its landings too, since a no leaves
 * all of it undone.
 */
static output_answer_t apply_ask(
    const dotta_ctx_t *ctx,
    const cmd_apply_options_t *opts,
    const deploy_preflight_t *deploy_verdicts,
    const cleanup_preflight_t *cleanup_verdicts
) {
    if (opts->force || !ctx->config->confirm_destructive) {
        return OUTPUT_ANSWER_YES;
    }

    const deploy_verdicts_t *files = &deploy_verdicts->files;
    size_t deploy_count = 0; size_t merge_count = 0; size_t fix_count = 0;

    for (size_t i = 0; i < files->count; i++) {
        switch (deploy_convergence(&files->entries[i])) {
            case DEPLOY_CONVERGE_NONE:    break;
            case DEPLOY_CONVERGE_CREATE:
            case DEPLOY_CONVERGE_REPLACE: deploy_count++; break;
            case DEPLOY_CONVERGE_MERGE:   merge_count++; break;
            case DEPLOY_CONVERGE_FIX:     fix_count++; break;
        }
    }

    /* A directory's replace takes the file or link that stood in its place, as
     * the replace of dotta's node above rows does. Which of the two it is turns
     * on a claim no screen shows, so both ask */
    const deploy_verdicts_t *dirs = &deploy_verdicts->directories;
    size_t converge_count = 0; size_t replace_dir_count = 0;

    for (size_t i = 0; i < dirs->count; i++) {
        switch (deploy_convergence(&dirs->entries[i])) {
            case DEPLOY_CONVERGE_NONE:
            case DEPLOY_CONVERGE_MERGE:   break;
            case DEPLOY_CONVERGE_CREATE:
            case DEPLOY_CONVERGE_FIX:     converge_count++; break;
            case DEPLOY_CONVERGE_REPLACE: replace_dir_count++; break;
        }
    }

    const size_t replace_file_count = deploy_verdicts->replaces.count;
    const size_t clear_count = deploy_verdicts->clears.count;
    const size_t prune_file_count = cleanup_verdicts->prunable_files.count;
    const size_t prune_dir_count = cleanup_verdicts->prunable_dirs.count;

    if (replace_dir_count + replace_file_count + clear_count + prune_file_count +
        prune_dir_count == 0) {
        return OUTPUT_ANSWER_YES;
    }

    /* The prompt from the non-zero parts, in the previews' order — "Deploy 2
     * files, converge 1 directory and prune 3 orphaned files?" */
    string_array_t parts;
    string_array_init(&parts, ctx->arena, 0);

    if (deploy_count > 0) {
        string_array_pushf(
            &parts, "deploy %zu file%s",
            deploy_count, deploy_count == 1 ? "" : "s"
        );
    }
    if (merge_count > 0) {
        string_array_pushf(
            &parts, "merge %zu file%s",
            merge_count, merge_count == 1 ? "" : "s"
        );
    }
    if (fix_count > 0) {
        string_array_pushf(
            &parts, "fix %zu file%s",
            fix_count, fix_count == 1 ? "" : "s"
        );
    }
    if (converge_count > 0) {
        string_array_pushf(
            &parts, "converge %zu director%s",
            converge_count, converge_count == 1 ? "y" : "ies"
        );
    }
    if (replace_dir_count > 0) {
        string_array_pushf(
            &parts, "replace %zu director%s",
            replace_dir_count, replace_dir_count == 1 ? "y" : "ies"
        );
    }
    if (replace_file_count > 0) {
        string_array_pushf(
            &parts, "replace %zu obstructing file%s",
            replace_file_count, replace_file_count == 1 ? "" : "s"
        );
    }
    if (clear_count > 0) {
        string_array_pushf(
            &parts, "clear %zu overridden cop%s",
            clear_count, clear_count == 1 ? "y" : "ies"
        );
    }
    if (prune_file_count > 0) {
        string_array_pushf(
            &parts, "prune %zu orphaned file%s",
            prune_file_count, prune_file_count == 1 ? "" : "s"
        );
    }
    if (prune_dir_count > 0) {
        /* One verb over both prunes, "prune 2 orphaned files and 2 orphaned
         * directories": the last part, so nothing follows to strand it */
        string_array_pushf(
            &parts, "%s%zu orphaned director%s", prune_file_count > 0 ? "" : "prune ",
            prune_dir_count, prune_dir_count == 1 ? "y" : "ies"
        );
    }

    const char *prompt = parts.entries[0];
    for (size_t i = 1; i < parts.count; i++) {
        prompt = arena_str_format(
            ctx->arena, "%s%s%s",
            prompt, i + 1 < parts.count ? ", " : " and ", parts.entries[i]
        );
    }

    return output_ask(
        ctx->out, false, "%c%s?",
        toupper((unsigned char) prompt[0]), prompt + 1
    );
}

/**
 * Write the record of what the run did, whole or not at all
 *
 * The run's second transaction (taken back past cmd_apply's early exit) holds
 * these writes alone, and this phase ends it — committed by state_save, or rolled
 * back here — so the post-apply hook meets the database the run leaves, and not
 * a lock nothing will use again. The orphans' records retire — cleanup's, dotta's
 * nodes the run replaced, with the record of every row beneath them, and the
 * copies its landings cleared — then each path the run wrote is recorded, and
 * every write lands or none does.
 *
 * A refused statement ends the phase at the first one. The phase's writes are
 * one transaction and a database that refuses one write may have ended it — SQLite
 * rolls back under a whole class of errors — so every write past an unexamined
 * refusal is a coin flip between "in the transaction" and "committed on its own".
 * The first refusal is the phase's failure, and a refused save is too: nothing
 * this phase wrote stands, and what the record held before the run is what it
 * still holds.
 *
 * Non-fatal to the command, as add's record phase is (cmds/add.c add_write_record):
 * the run's writes on disk stand either way, the receipt and the exit code say
 * what landed there, and the next apply reads it back — a deployed file clean
 * and adopted, a merged one the user's edit, Git's change found in it, or the
 * same conflict where it was settled for ours, a pruned orphan's record reclaimed
 * and a cleared copy's alike, a released one released again, a fixed claim learned
 * by the flush — all but a directory the run created, which the next load observes,
 * where it can name its owner and group, and never owns (capture is a directory's
 * ownership event, and a look never is), and a node the run replaced, whose record
 * the next load releases, another kind standing there, while a row beneath it
 * the run did not land keeps the record written through the node and reads
 * [deleted] where that record names its profile and confirmed the content the
 * row holds, as a kill before the phase leaves it. The caller renders the fate.
 *
 * @param ctx Dispatch context (must not be NULL; writes the state it holds, in
 *            the run's transaction)
 * @param ws Workspace (must not be NULL): the items every fate carries are its own
 * @param cleanup_verdicts Cleanup's verdicts (must not be NULL)
 * @param cleanup_receipt Cleanup's receipt (must not be NULL)
 * @param deploy_receipt Deploy's receipt (must not be NULL; the empty receipt
 *        where the run deployed nothing)
 * @param now Timestamp of the run's ownership events (must be > 0)
 * @param acknowledged The pending reassignments the record acknowledged (must
 *                     not be NULL) — zero where the phase fails, since nothing
 *                     it wrote stands
 * @return Error or NULL on success (non-fatal: the caller warns)
 */
static error_t apply_write_record(
    const dotta_ctx_t *ctx,
    workspace_t *ws,
    const cleanup_preflight_t *cleanup_verdicts,
    const cleanup_receipt_t *cleanup_receipt,
    const deploy_receipt_t *deploy_receipt,
    time_t now,
    size_t *acknowledged
) {
    CHECK_NULL(ctx);
    CHECK_NULL(ws);
    CHECK_NULL(cleanup_verdicts);
    CHECK_NULL(cleanup_receipt);
    CHECK_NULL(deploy_receipt);
    CHECK_NULL(acknowledged);

    state_t *state = ctx->run.state;   /* Borrowed from dispatcher (WRITE) */
    error_t err = NULL;

    *acknowledged = 0;

    /* The orphans first. Which outcomes settle is cleanup's rule, read off its
     * receipt and its verdicts (cleanup.h); the act is apply's, and it is one
     * verb for every outcome: the record retires, and the path is forgotten
     * (core/state.h state_retire). Neither kind, nor the reason the record ended,
     * nor what stands at the path decides anything here. The flow for an orphan:
     * the path leaves the view (profile disabled, branch moved, target changed)
     * → the workspace reads its record as an orphan and asks its profile's history
     * why → the verdict → here → record retired, completing the cycle. Without
     * it, orphaned records accumulate forever in the path_records table.
     *
     * What the run found gone: pruned, or gone by the time it looked — the
     * receipt's. */
    const cleanup_outcomes_t *gone[] = {
        &cleanup_receipt->pruned_files,
        &cleanup_receipt->reclaimed_files,
        &cleanup_receipt->pruned_dirs,
        &cleanup_receipt->reclaimed_dirs,
    };
    for (size_t b = 0; b < sizeof(gone) / sizeof(gone[0]); b++) {
        for (size_t i = 0; i < gone[b]->count; i++) {
            err = state_retire(state, gone[b]->entries[i].item->filesystem_path);
            if (err) goto cleanup;
        }
    }

    /* The verdicts' own: neither needed an effect — what was gone before the
     * run began, and what the run let go. The receipt's printer told them. */
    const workspace_items_t *decided[] = {
        &cleanup_verdicts->absent_files,
        &cleanup_verdicts->absent_dirs,
        &cleanup_verdicts->released_files,
        &cleanup_verdicts->released_dirs,
    };
    for (size_t b = 0; b < sizeof(decided) / sizeof(decided[0]); b++) {
        for (size_t i = 0; i < decided[b]->count; i++) {
            err = state_retire(state, decided[b]->entries[i]->filesystem_path);
            if (err) goto cleanup;
        }
    }

    /* Dotta's nodes the way replaced (core/deploy.h deploy_receipt_t's replaced):
     * each retires as an orphan's record does — no row stands at a node's path,
     * so nothing anchors over it — and with it the record of every row beneath
     * it. Nothing beneath a node is looked at, recorded or captured
     * (core/workspace.h workspace_displaced_t), so such a record was written
     * before it was one — by the capture through dotta's link that made the first
     * row beneath it, or before the link stood there at all — and describes nothing
     * the directory in its place holds. Retired ahead of the anchors below: a
     * row the run landed there is recorded by its own write, and one it did not
     * — withheld, skipped, failed, out of scope — reads [undeployed] at the next
     * load, never a deletion for update to commit (core/workspace.h
     * workspace_route_t's DELETED). An orphan beneath a node is cleanup's, released
     * where the run reaches it and read absent where it does not, a reclaim. A
     * run killed between a replace and this phase leaves the node's record over
     * the directory, read [released] [type] and retired by the next apply, and
     * a row's beneath it, read [deleted] where the row did not land and the record
     * names its profile and confirmed the row's content (stated). */
    workspace_items_t active = workspace_active(ws);

    for (size_t r = 0; r < deploy_receipt->replaced.count; r++) {
        const char *node = deploy_receipt->replaced.entries[r]->filesystem_path;
        const size_t len = strlen(node);

        err = state_retire(state, node);
        if (err) goto cleanup;

        for (size_t i = 0; i < active.count; i++) {
            const workspace_item_t *item = active.entries[i];

            if (item->record && path_beneath(item->filesystem_path, node, len)) {
                err = state_retire(state, item->filesystem_path);
                if (err) goto cleanup;
            }
        }
    }

    /* The copies the clearances took (deploy_receipt_t's cleared): each retires
     * as a node's record does, and alone — no row stands beneath a standing blob,
     * so none was written beneath a copy. A run killed after a copy's removal
     * and before this phase leaves its record, which the next load reads absent
     * and reclaims. */
    for (size_t i = 0; i < deploy_receipt->cleared.count; i++) {
        err = state_retire(state, deploy_receipt->cleared.entries[i]->filesystem_path);
        if (err) goto cleanup;
    }

    /* Then what the run wrote, path by path — for a file, the blob dotta just
     * wrote, the ownership timestamp, and the stat triple the fast path reads
     * on later runs: the authoritative "dotta confirmed disk == this blob" /
     * "dotta put this there" account. Whatever cleanup did: its failure does
     * not invalidate what landed, and a record that lost what landed would read
     * a deployed file as one dotta never wrote.
     *
     * The receipt is the whole of it, and the ownership rule is read off each
     * carried-out fate, never off a bucket topology — each event's claim the
     * axes that stand as the row's (core/deploy.h deploy_verdict_t's claims):
     *   deployed                  files and links — an ownership event carrying
     *                             the stat behind the content the act left, the
     *                             receipt's triple: a write's own, distilled by
     *                             the executor from the fstat of the bytes it
     *                             put there (state_stat_from_write — authorship
     *                             needs no closed second), or, where the row's
     *                             content stood and the claim alone was set,
     *                             the load's, which makes the event the adoption
     *                             of the file that stood. A symlink's is UNSET:
     *                             a link is created by path, no descriptor exists
     *                             to describe it, and readlink is its whole
     *                             re-verification
     *   deployed, an edit merged  an ownership event of the row's version, which
     *                             the file took in, but for what a side kept of
     *                             the edit over it: the blob beside its length
     *                             alone, the file holding the edit too
     *                             (core/state.h state_stat_from_length), and
     *                             the row's claim whole
     *   deployed, an edit kept    a learning of the claims Git moved, never an
     *                             ownership event: the act took no version in,
     *                             so the base, its stat and the stamp stay the
     *                             record's own, and with them the claim the edit
     *                             moved, still read against what it moved from
     *   converged, created        a directory whose content is the row's
     *   (a create or a replace)   (core/deploy.h deploy_content_t) — dotta created
     *                             it, where nothing stood or in a squatter's
     *                             place — an ownership event; a directory has
     *                             no blob and no stat
     *   converged in place        dotta did not create it, and it was present at
     *   (what stood stays)        load, so the flush has already observed any
     *                             that had no record, or one of another kind of
     *                             node, in that record's place, and learned each
     *                             claim disk already stood on — save where this
     *                             host could not name its owner or group, where
     *                             a fix learns nothing and the next load observes
     *                             it: a learning of the claims the fix set that
     *                             the record still lacks, never an ownership
     *                             event — anchoring it as owned would set
     *                             deployed_at on a directory the user created
     *                             and hand it to the prune on the next scope
     *                             exit — with one exception: a record dotta owns
     *                             of the directory's node whose binding names
     *                             another row — another profile's, a pending
     *                             reassignment, or another name of this one's —
     *                             must not outlive the run that converged the
     *                             directory, so it takes the one ownership event
     *                             that moves it onto the row, by the
     *                             acknowledgement loops' own test (core/workspace.h
     *                             workspace_unacknowledged)
     *   ancestors                 claimed parents created on the way, either
     *                             class — dotta created them too, an ownership
     *                             event
     * Every other active directory present on disk was present at load too, and
     * has its record from the flush by the same argument, where this host can
     * name its owner and group; the load established presence at the boundary,
     * and nothing here walks the disk to establish it again. A hold the release
     * could not let go takes no write of its own: the writes above leave the
     * record of a directory the run created or fixed at the row's mode, the mode
     * its hold owed, and a landing's as the load left it, while disk stands at
     * the working mode (core/deploy.h deploy_working_mode, stated).
     *
     * A deployed file — or a converged directory — whose verdict reads a pending
     * reassignment, as the preview named it, has its record replaced by one under
     * the row's profile, by the write that records it, so each is counted before
     * its write, and a write that lands nothing counts nothing: a deployment
     * the receipt names failed has no write here at all. The clean ones the
     * adoption and acknowledgement loops re-stamped were said where they were
     * written. Ancestors' ownership events stay uncounted: they are outside the
     * plan, so no writer named them for the preview, and an acknowledgement that
     * rides one heals the record silently. */
    for (size_t i = 0; i < deploy_receipt->deployed.count; i++) {
        const deploy_outcome_t *o = &deploy_receipt->deployed.entries[i];
        const workspace_item_t *item = o->verdict->item;

        /* Counted before the write below replaces the item's record, which the
         * reassignment is read from, against the verdict's occupant, as the preview
         * named it; a refusal ends the phase, and the count with it */
        if (workspace_reassigned(item->row, item->record, o->verdict->occupant)) {
            (*acknowledged)++;
        }

        switch (o->verdict->content) {
            case DEPLOY_CONTENT_ROW:
                err = workspace_anchor(ws, item, o->stat, o->verdict->claims, now);
                break;

            case DEPLOY_CONTENT_DISK:
                /* An edit stays, and each claim Git moved is learned, not those
                 * the verdict holds alone, as a directory's fix learns below:
                 * one settled for ours is none of them, and left unlearned it
                 * is the same conflict at the next load. The row's content is
                 * adopted with the claim set on it */
                if (deploy_content_conflicts(item)) {
                    err = workspace_learn(
                        ws, item, workspace_claims_moved(item->row, item->record)
                    );
                } else {
                    err = workspace_anchor(ws, item, o->stat, o->verdict->claims, now);
                }
                break;

            case DEPLOY_CONTENT_MERGE:
                /* Both axes, never the verdict's: one it leaves with the edit
                 * is one Git did not move, the record's word there the row's
                 * already, or one settled for ours over the row's. Named by none,
                 * an owner or a group the row claims would read as Git's to bring
                 * at the next load, and a second plain apply would undo the
                 * user's */
                err = workspace_anchor(
                    ws, item, o->stat, DIVERGENCE_MODE | DIVERGENCE_OWNERSHIP, now
                );
                break;
        }
        if (err) goto cleanup;
    }

    for (size_t i = 0; i < deploy_receipt->converged.count; i++) {
        const deploy_verdict_t *v = deploy_receipt->converged.entries[i].verdict;
        const workspace_item_t *item = v->item;

        /* Counted before either write: each replaces the record the reassignment
         * is read from — an ownership event, and a learning — against the verdict's
         * occupant, as the files' are. */
        if (workspace_reassigned(item->row, item->record, v->occupant)) {
            (*acknowledged)++;
        }

        /* A fix learns, save where its record has yet to follow the row: one
         * dotta owns of the directory's node, bound to another row — another
         * profile's or another name of this one's — which the ownership event
         * below moves onto it, by the acknowledgement loops' own test
         * (core/workspace.h workspace_unacknowledged). The count above is the
         * binding's profile half, the one the screens name. */
        if (v->content == DEPLOY_CONTENT_DISK &&
            !workspace_unacknowledged(item->row, item->record)) {
            /* A fix: the claims it set that the record still lacks (the flush
             * has learned each axis disk already stood on). No owner where the
             * claim names one this host cannot resolve: preflight warned of it
             * and the fix left the owner as the load found it, so the record
             * keeps its own there, and the claim stays Git's to bring. */
            err = workspace_learn(
                ws, item, workspace_claims_moved(item->row, item->record) & v->claims
            );
            if (err) goto cleanup;
            continue;
        }

        err = workspace_anchor(ws, item, STATE_STAT_UNSET, v->claims, now);
        if (err) goto cleanup;
    }

    for (size_t i = 0; i < deploy_receipt->ancestors.count; i++) {
        const deploy_verdict_t *v = deploy_receipt->ancestors.entries[i].verdict;

        err = workspace_anchor(ws, v->item, STATE_STAT_UNSET, v->claims, now);
        if (err) goto cleanup;
    }

    /* The transaction is this phase's to close. The tail is the label's — a refused
     * save falls into the same settle a refused statement does. */
    err = state_save(state);

cleanup:
    /* The phase finishes its own transaction, because the caller runs the
     * post-apply hook next. state_rollback is a no-op once state_save has
     * committed, and is also the one call that clears the handle's flag after
     * SQLite rolled the transaction back itself. And it is what makes the count
     * true on both ends: a refusal took every write this phase made, the
     * reassignments' among them. */
    state_rollback(state);
    if (err) *acknowledged = 0;

    return err;
}

/**
 * Apply command implementation
 */
error_t cmd_apply(const dotta_ctx_t *ctx, const cmd_apply_options_t *opts) {
    CHECK_NULL(ctx);
    CHECK_NULL(opts);

    git_repository *repo = ctx->run.repo;
    state_t *state = ctx->run.state;   /* Borrowed from dispatcher (WRITE) */
    content_cache_t *content_cache = ctx->run.content_cache;
    const manifest_t *manifest = ctx->run.manifest; /* The view at dispatch */
    const config_t *config = ctx->config;
    output_t *out = ctx->out;

    /* Build operation scope
     *
     *   scope_profiles — operation face (the verbose listing, hook context).
     *
     *   scope_filters_profiles / scope_filters_paths / scope_path_count — the
     *                    build's shape, for the verbose path count and the
     *                    nothing-to-do exit.
     *   the coverage   — each path argument answered alone over the managed
     *                    paths and the claims no row stands for, the profiles
     *                    its word names read beside it (scope_coverage_t).
     *
     * The per-iteration predicates are the two planners' (deploy_plan_build,
     * cleanup_plan_build) and the health's (apply_print_health), which asks them
     * of what no row stands for: apply reads the scope through these and applies
     * no gate of its own.
     *
     * scope_build borrows the enabled set off the run's view — lenient on empty,
     * a valid convergence target: every record becomes an orphan and apply cleans
     * them up, the "disable the last profile, then apply" workflow — checks every
     * profile the line names against it, and compiles the paths — those named
     * on their own, and each profile:path profile's — and the excludes. */
    scope_inputs_t scope_inputs = {
        .profiles         = opts->profiles,
        .profile_count    = opts->profile_count,
        .paths            = opts->paths,
        .path_count       = opts->path_count,
        .refspecs         = opts->refspecs,
        .refspec_count    = opts->refspec_count,
        .exclude_patterns = opts->exclude_patterns,
        .exclude_count    = opts->exclude_count,
    };
    scope_t *scope = NULL;
    error_t err = scope_build(repo, manifest, &scope_inputs, ctx->arena, &scope);
    if (err) return err;

    output_print(
        out, OUTPUT_VERBOSE, "Using %zu profile%s:\n",
        scope_profiles(scope)->count,
        scope_profiles(scope)->count == 1 ? "" : "s"
    );
    for (size_t i = 0; i < scope_profiles(scope)->count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  {cyan}•{reset} %s\n",
            scope_profiles(scope)->entries[i]
        );
    }

    if (scope_filters_paths(scope)) {
        size_t filter_count = scope_path_count(scope);
        output_gap(out, OUTPUT_VERBOSE);
        output_print(
            out, OUTPUT_VERBOSE, "Path filter: %zu path%s specified\n",
            filter_count, filter_count == 1 ? "" : "s"
        );
    }

    /* Load workspace (partitions the view's rows, runs divergence analysis, and
     * writes what it owes the record)
     *
     * After workspace_load returns, every active path is an item, the clean ones
     * too — the whole enabled set, over the run's view; the plan below applies
     * the scope.
     *
     * The load writes what it owes the record before it returns — its observations,
     * a directory's or a file's in the place of a record whose node the look
     * found gone among them, its confirmations, a blob a row's own branch held
     * at its name among them, and the bytes it keeps unconfirmed (core/workspace.h
     * workspace_load) — so each stands before the plan below, and a landing that
     * replaces a copy of such a blob replaces a node dotta keeps a record of,
     * save one whose owner or group this host has no name for, which no observation
     * spells. A run's writes land in its dispatch transaction, the state handle
     * passed here, which the checkpoint below commits with the rest of the present,
     * and each owed item holds the record its write made. A clean item may hold
     * a record of another kind all the same, where this host has no name for
     * its node's owner or group, which no observation spells, so the loops below
     * ask the kind (core/workspace.h workspace_unacknowledged): the acknowledgement
     * owns no directory the user created where dotta's file was, and a fix learns
     * nothing onto a gone node's record. A preview holds no transaction, so the
     * load takes and commits a scoped one of its own once it owes anything, exactly
     * as it does for status, diff and update (state_locked, in core/state.h),
     * and one refused publishes nothing: every item holds what the load read.
     *
     * The failure goes with the transaction. A run's load writes into the one
     * the run will commit, so a failure there poisons everything it has left to
     * do, and ends the run in the store's own words, which name the write and
     * the path it failed at; a preview's keeps the failure of its own, as status's
     * does.
     */
    output_gap(out, OUTPUT_VERBOSE);
    output_print(out, OUTPUT_VERBOSE, "Loading workspace...\n");

    /* Orphan detection for the settle; the directory scan is update's, and no
     * apply reads a new file. */
    workspace_options_t ws_opts = {
        .analyze_orphans   = true,
        .analyze_untracked = false
    };
    workspace_t *ws = NULL;
    err = workspace_load(
        repo, state, config, content_cache, manifest, &ws_opts, ctx->arena, &ws
    );
    if (err) return err;

    /* Both kinds: a scope of tracked directories alone is a workspace, not an
     * empty one. */
    char loaded[64];
    output_format_counts(
        workspace_files(ws).count, workspace_directories(ws).count,
        loaded, sizeof(loaded)
    );
    output_print(out, OUTPUT_VERBOSE, "Workspace loaded: %s\n", loaded);

    /* The view's health speaks before the plan: what it names is in no bucket
     * below, and silence at the deploy moment is exactly what the old hard error
     * existed to prevent */
    apply_print_health(out, scope, manifest);

    /* PLAN: decide once what deploy will do, from (workspace, scope).
     *
     * Every later consumer — preview, adoption, preflight, the prompt, execution
     * and the skipped report — reads this one object. The workspace already
     * computed fresh divergence for every active path; the planner gates each
     * item on scope and classifies it by deploy's work predicate into pending /
     * clean, or into one of the three skipped buckets (-e, a landing's orphan
     * in its way a flag keeps, --skip-existing) — and holds the landing's orphans,
     * dotta's nodes above the rows and the copies beneath the blob rows, where
     * the user's flags spare them or not. */
    output_gap(out, OUTPUT_VERBOSE);
    output_print(out, OUTPUT_VERBOSE, "Planning deployment...\n");

    deploy_plan_t *deploy_plan = deploy_plan_build(
        ctx->arena, ws, scope, opts->skip_existing, opts->keep_orphans
    );

    /* Per-item trace of the work the planner skipped, by reason: -e for both
     * kinds, --skip-existing for files, and the rows a landing's orphan a flag
     * spared stands in the way of; then the landing's orphans the run leaves,
     * by why. output_print gates on the verbosity level, so normal runs pay only
     * the loop cost. */
    for (size_t i = 0; i < deploy_plan->files.excluded.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Skipping (excluded): %s\n",
            deploy_plan->files.excluded.entries[i]->filesystem_path
        );
    }
    for (size_t i = 0; i < deploy_plan->directories.excluded.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Skipping (excluded): %s\n",
            deploy_plan->directories.excluded.entries[i]->filesystem_path
        );
    }
    for (size_t i = 0; i < deploy_plan->files.skipped_existing.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Skipping (exists): %s\n",
            deploy_plan->files.skipped_existing.entries[i]->filesystem_path
        );
    }
    for (size_t i = 0; i < deploy_plan->directories.skipped_kept.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Skipping (an orphan in its way stays): %s\n",
            deploy_plan->directories.skipped_kept.entries[i]->filesystem_path
        );
    }
    for (size_t i = 0; i < deploy_plan->files.skipped_kept.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Skipping (an orphan in its way stays): %s\n",
            deploy_plan->files.skipped_kept.entries[i]->filesystem_path
        );
    }
    for (size_t i = 0; i < deploy_plan->ceded.excluded.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Preserving orphan (excluded): %s\n",
            deploy_plan->ceded.excluded.entries[i]->filesystem_path
        );
    }
    for (size_t i = 0; i < deploy_plan->ceded.kept.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Preserving orphan (kept): %s\n",
            deploy_plan->ceded.kept.entries[i]->filesystem_path
        );
    }
    for (size_t i = 0; i < deploy_plan->ceded.unreached.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Preserving orphan (no row of the run needs its place): %s\n",
            deploy_plan->ceded.unreached.entries[i]->filesystem_path
        );
    }

    /* The plan's five counts, each only when it is non-zero — gated the way
     * cleanup's two lines below are, and by the preview's own rule: an empty
     * bucket has nothing to say, and says nothing (apply_print_deploy_preview). */
    if (deploy_plan->files.pending.count > 0) {
        output_print(
            out, OUTPUT_VERBOSE, "  %zu %s deployment (missing or divergent)\n",
            deploy_plan->files.pending.count,
            deploy_plan->files.pending.count == 1 ? "file needs" : "files need"
        );
    }
    if (deploy_plan->files.clean.count > 0) {
        output_print(
            out, OUTPUT_VERBOSE, "  %zu file%s already up-to-date (skipped)\n",
            deploy_plan->files.clean.count,
            deploy_plan->files.clean.count == 1 ? "" : "s"
        );
    }
    if (deploy_plan->directories.pending.count > 0) {
        output_print(
            out, OUTPUT_VERBOSE, "  %zu %s convergence\n",
            deploy_plan->directories.pending.count,
            deploy_plan->directories.pending.count == 1 ? "directory needs"
                                                        : "directories need"
        );
    }
    if (deploy_plan->directories.clean.count > 0) {
        output_print(
            out, OUTPUT_VERBOSE, "  %zu tracked director%s already converged\n",
            deploy_plan->directories.clean.count,
            deploy_plan->directories.clean.count == 1 ? "y" : "ies"
        );
    }
    if (deploy_plan->nodes.count > 0) {
        output_print(
            out, OUTPUT_VERBOSE, "  %zu %s replacing\n",
            deploy_plan->nodes.count,
            deploy_plan->nodes.count == 1 ? "obstructing file needs" : "obstructing files need"
        );
    }

    /* PLAN: decide once which orphans cleanup may touch, from (workspace, scope).
     *
     * Coherent Scope — the same operation-scope triplet the deployment planner
     * applies: orphans outside the profile / path dimensions are invisible; orphans
     * an -e pattern names are skipped and reported. The filter shapes that reach
     * the planner:
     *
     *   full sync (no filter)   every orphan converges — a disabled
     *                           profile's files, and files deleted from Git under
     *                           a profile that is still enabled — but a landing's,
     *                           which deploy's plan holds
     *   profile scoped (-p)     only that profile's orphans; the rest wait
     *                           for an unfiltered apply
     *   path scoped             only the orphans the filter names — the
     *                           orphan at a file path, the orphans beneath a
     *                           directory path — so one orphan can be retired
     *                           without a whole-scope run. The filter changes
     *                           reach, never verdicts: a modified orphan named
     *                           by path is still skipped, a released one still
     *                           let go.
     *
     * Whatever the filter, an orphan whose own note displaces orphans the filter
     * leaves out waits with them (core/cleanup.h cleanup_plan_t).
     *
     * --keep-orphans keeps every orphan in scope -e does not spare: reported,
     * decided by no stage. The plan's kept bucket is what every later stage reads,
     * so none re-encodes the flag. */
    output_gap(out, OUTPUT_VERBOSE);
    output_print(out, OUTPUT_VERBOSE, "Planning cleanup...\n");

    cleanup_plan_t *cleanup_plan = cleanup_plan_build(ctx->arena, ws, scope, opts->keep_orphans);

    /* Mirror the deployment-loop trace: for each orphan -e spared or --keep-orphans
     * kept, or one the run leaves with the orphans it displaces, emit a per-file
     * line. output_print gates on the verbosity level, so non-verbose runs pay
     * only the loop cost. */
    for (size_t i = 0; i < cleanup_plan->excluded.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Preserving orphan (excluded): %s\n",
            cleanup_plan->excluded.entries[i]->filesystem_path
        );
    }
    for (size_t i = 0; i < cleanup_plan->kept.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Preserving orphan (kept): %s\n",
            cleanup_plan->kept.entries[i]->filesystem_path
        );
    }
    for (size_t i = 0; i < cleanup_plan->displacing.count; i++) {
        output_print(
            out, OUTPUT_VERBOSE, "  Preserving orphan (an orphan it displaces stays): %s\n",
            cleanup_plan->displacing.entries[i]->filesystem_path
        );
    }

    if (cleanup_plan->files.count > 0) {
        output_print(
            out, OUTPUT_VERBOSE, "Found %zu orphaned file%s\n",
            cleanup_plan->files.count, cleanup_plan->files.count == 1 ? "" : "s"
        );
    }
    if (cleanup_plan->directories.count > 0) {
        output_print(
            out, OUTPUT_VERBOSE, "Found %zu orphaned director%s\n",
            cleanup_plan->directories.count,
            cleanup_plan->directories.count == 1 ? "y" : "ies"
        );
    }

    /* Each path argument answered alone, over apply's universe: the managed paths
     * — the workspace's items, active and orphaned, whatever bucket a plan holds
     * each in — and the claims no row stands for, each of the names its health
     * section asks it by (apply_print_health) — so what a flag withholds counts
     * as reached, an argument a section answers is no miss, and an entry that
     * reached only what its word's profiles leave out names the first one's profile
     * (core/scope.h scope_coverage_t): a path's miss beside the filter that hid
     * it, -p, and a profile:path's alone, its own word naming another profile.
     * One block, its boundary asked by its first line. */
    {
        scope_coverage_t *coverage = scope_coverage_create(scope, ctx->arena);

        workspace_items_t active = workspace_active(ws);
        for (size_t i = 0; i < active.count; i++) {
            const workspace_item_t *item = active.entries[i];
            if (!scope_coverage_add(
                coverage, item->profile, item->filesystem_path, item->storage_path,
                item->item_kind
                )) {
                break;
            }
        }

        workspace_items_t orphans = workspace_orphans(ws);
        for (size_t i = 0; i < orphans.count; i++) {
            const workspace_item_t *item = orphans.entries[i];
            if (!scope_coverage_add(
                coverage, item->profile, item->filesystem_path, item->storage_path,
                item->item_kind
                )) {
                break;
            }
        }

        manifest_unbound_t unbound = manifest_unbound(manifest);
        for (size_t i = 0; i < unbound.count; i++) {
            const manifest_unbound_claim_t *claim = &unbound.entries[i];
            if (!scope_coverage_add(
                coverage, claim->profile, NULL, claim->storage_path, claim->kind
                )) {
                break;
            }
        }

        manifest_unkept_t unkept = manifest_unkept(manifest);
        for (size_t i = 0; i < unkept.count; i++) {
            const manifest_unkept_claim_t *claim = &unkept.entries[i];
            if (!scope_coverage_add(
                coverage, claim->profile, claim->filesystem_path, claim->storage_path,
                claim->kind
                )) {
                break;
            }
        }

        manifest_contradicted_t contradicted = manifest_contradicted(manifest);
        for (size_t i = 0; i < contradicted.count; i++) {
            const manifest_contradicted_claim_t *claim = &contradicted.entries[i];
            if (!scope_coverage_add(
                coverage, claim->profile, NULL, claim->storage_path, claim->kind
                )) {
                break;
            }
        }

        scope_misses_t misses = scope_coverage_misses(coverage);
        if (misses.count > 0) output_gap(out, OUTPUT_NORMAL);

        for (size_t i = 0; i < misses.count; i++) {
            const scope_miss_t *miss = &misses.entries[i];
            if (miss->hidden && miss->profile) {
                output_warning(
                    out, OUTPUT_NORMAL, "No managed path matches %s'%s' (%s's)",
                    miss->entry.rule ? "pattern " : "", miss->entry.text, miss->hidden
                );
            } else if (miss->hidden) {
                output_warning(
                    out, OUTPUT_NORMAL,
                    "No managed path matches %s'%s' (%s's, hidden by the profile filter)",
                    miss->entry.rule ? "pattern " : "", miss->entry.text, miss->hidden
                );
            } else {
                output_warning(
                    out, OUTPUT_NORMAL, "No managed path matches %s'%s'",
                    miss->entry.rule ? "pattern " : "", miss->entry.text
                );
            }
        }
    }

    /* The profile reassignments the run acknowledges, named by the writers that
     * acknowledge them, each where it decides its write, and said with the
     * transaction that commits them — two lists, one per moment. The clean ones
     * here, by the adoption and acknowledgement loops below: written into the
     * present, committed at the checkpoint and said once it has, so the list is
     * sized to the two clean buckets. The pending ones off the verdicts after
     * preflight, previewed ahead of the record phase that writes them behind
     * the deployment (pending_reassignments). Each is named before the write
     * that acknowledges it replaces the record it is read from (reassignment_t).
     * A row the plan skips (-e, --skip-existing) is in no bucket of either and
     * is neither said nor counted: the run will not acknowledge it. The scope
     * is not re-derived — the planner applied it once, and the buckets are its
     * answer. The loops run before the early exit, so a reassignment-only workspace
     * is reported and acknowledged there too.
     *
     * A reassignment is the workspace's reading of the record against the row
     * and what stands at the path — the record dotta owns names one profile,
     * the row another, and describes the row's node, or a node of its own still
     * standing (core/workspace.h workspace_reassigned): the item's look for the
     * clean ones, the verdict's occupant for the pending, what the run will find
     * there. */
    size_t clean_reassignment_count = 0;
    reassignment_t *clean_reassignments = arena_calloc(
        ctx->arena,
        deploy_plan->files.clean.count + deploy_plan->directories.clean.count,
        sizeof(*clean_reassignments)
    );

    /* One moment for everything this run records — the adoption loop below and
     * the post-deploy record after the plan — so a run's ownership events carry
     * one timestamp. */
    time_t now = time(NULL);

    /* Apply-level adoption and acknowledgement: the ownership events for in-scope
     * clean files.
     *
     * A clean in-scope row whose record has deployed_at == 0 — or no record at
     * all — represents a file the user declared scope over (via profile enable
     * or add/update) AND that workspace_analyze_file just classified as clean
     * for deploy's purposes: an item carrying no bit but the blob's, ENCRYPTION,
     * which deploy_needs_work masks out. Apply is the ownership moment: running
     * it is how the user claims the in-scope set. The write is the ownership
     * event (workspace_anchor), the row's whole record with the stamp no
     * observation carries, deployed_at — which the ownership gate reads
     * (core/workspace.c workspace_analyze_orphans): once the path leaves the
     * view, its profile disabled or its file deleted from it, a copy apply adopted
     * is pruned where unchanged, and one dotta only observed is released and
     * left alone. The stat is the analysis's own — the one its comparison stood
     * on (core/workspace.h workspace_item_t's stat) — never a fresh lstat, which
     * would bind whatever stands at the path now to a verdict from two phases
     * earlier.
     *
     * A record of another kind than the row is no record for it either: it is a
     * fact about a node that is gone — Git retyped the name, and the row's own
     * kind stands there clean — and its ownership stamp vouches for a node dotta
     * never wrote. The row is adopted as a row with no record is, and the ownership
     * event rewrites the record whole. Asked, never assumed: a clean file is
     * one whose content the load learned, so the flush writes the row's first
     * observation in that record's place — save where this host has no name for
     * the file's owner or group, which no observation spells (core/workspace.h
     * workspace_load) — and the clause reads a preview whose flush was refused
     * as the run will, "Would adopt" where the run adopts. The kind is the ladder's
     * first rung (core/workspace.h workspace_type_occupant): a link beside a
     * file is another kind there, where path_type_kind would call both files.
     *
     * A clean row whose record dotta owns under another profile, of the row's
     * own kind, is a reassignment: disk holds what A deployed, B owns the path
     * now, and the content is the same. It sits in files.clean by construction
     * (nothing to deploy), so this loop is the one place its record is re-stamped
     * under B — the acknowledgement. Same write, same stat, one more name on
     * the clean list; a stale reassignment is acknowledged by its deployment
     * and named on the pending list, off the verdicts below.
     *
     * Division of labor with the load's flush: the proof of this run's match is
     * the item's own verdict, the one that filed it among the clean (core/deploy.c
     * deploy_needs_work: DEPLOYED, no squatter above it, no bit but the blob's),
     * and the stat it stood on is the item's too. What this loop reads of the
     * flush's work is the record alone — the observation the same flush made at
     * a clean row with no record, or in a gone node's record's place, or none
     * where the observation could not be spelled — and a learning keeps the stamp
     * and the node it read, and the binding of a record dotta owns, the one binding
     * asked here (a learning of the content moves only one dotta never owned
     * onto the row), so all three remain valid probes here; each writer points
     * the item at the record it wrote, so the item holds what the store holds.
     *
     * Placement rationale: MUST run before the nothing-to-do early exit below,
     * otherwise the canonical case (clean manifest, no orphans) never reaches
     * workspace_anchor. A run's writes land in the dispatch transaction, which
     * the checkpoint below commits — on every path, the early exit included; a
     * preview writes nothing here at all, by the gate below.
     *
     * Write gated by !dry_run: stamping deployed_at is a write-effect that
     * contradicts dry-run's read-only ownership contract, so the workspace_anchor
     * call is skipped. Classification runs regardless, so --dry-run previews
     * "Would adopt N file(s)".
     *
     * deploy_plan->files.clean IS "in scope ∧ no work" — no gates re-derived
     * here. Which is what decides the row a release left standing: the workspace's
     * guard releases the record of a path a row stands on under another spelling
     * (core/workspace.c workspace_row_stands), and this loop adopts that row
     * only where it reads clean. A release beside a [modified] row, or a conflict,
     * adopts nothing, and the path leaves the ownership gate until a forced apply
     * or an update converges it; [stale] alone is deployed and anchored by the
     * same run.
     *
     * No row beneath a squatter reaches either loop, and none needs a gate: the
     * workspace looked at nothing there, so such a row carries a displaced item,
     * the work predicate reads it, and the plan puts it in pending or excluded
     * — never in clean (core/workspace.h workspace_displaced_t, core/deploy.c
     * deploy_needs_work). Which is the answer these loops want: adopting a path
     * nobody looked at would set deployed_at on a stranger's file, and
     * acknowledging one would re-stamp an owned record with a stat no look gave. */
    size_t adopted_count = 0;

    for (size_t i = 0; i < deploy_plan->files.clean.count; i++) {
        const workspace_item_t *item = deploy_plan->files.clean.entries[i];
        const manifest_row_t *file = item->row;
        const state_record_t *record = item->record;

        bool adopt = !record || record->deployed_at == 0 ||
            record->kind != workspace_type_occupant(file->type);

        /* A record dotta owns of this file's node whose binding names another
         * row than this — another profile's, or another name of the same profile,
         * whose path the view gave to this one — has yet to follow this row,
         * and this loop is where it does (core/workspace.h
         * workspace_unacknowledged, which says why the whole binding). One already
         * bound to this row owes nothing. */
        if (!adopt && !workspace_unacknowledged(file, record)) continue;

        /* The reassignment this write acknowledges, named off the record the
         * load read, which the write below replaces and never writes. Only the
         * profile half is that fact, which is the predicate's half: a name flip
         * within one profile is bookkeeping the user did not ask for and cannot
         * act on from this screen. Asked of the item's own look, so an adopted
         * record never reads as one: none, never owned, or another kind's — a
         * node this clean item's look found gone. */
        if (workspace_reassigned(file, record, item->occupant)) {
            clean_reassignments[clean_reassignment_count++] = (reassignment_t){
                .item = item,
                .from = record->profile,
            };
        }

        if (!opts->dry_run) {
            /* The stat the load's comparison stood on, the item's
             * (workspace_item_t's stat): the base's where the fast path matched
             * it, the look's triple where the slow path read — whatever the record
             * this write replaces, one the load could confirm nothing onto
             * included: one dotta owns, bound to another row. Its length alone
             * where the read met a second still open, and the next load's slow
             * path confirms. The whole claim, which the clean look found disk
             * standing on. */
            err = workspace_anchor(
                ws, item, item->stat, DIVERGENCE_MODE | DIVERGENCE_OWNERSHIP, now
            );
            if (err) {
                /* The present lands whole or ends the run, as the flush's writes
                 * do: the store refused this write before anything on disk moved,
                 * and a refusal SQLite answers by ending the transaction has
                 * taken the load's writes with it, so a write past it would land
                 * on its own. */
                return err;
            }
        }
        if (adopt) adopted_count++;
    }

    /* The directory half of the acknowledgement — and only that half. A clean
     * in-scope directory row whose owned record names another profile is the
     * same pending reassignment a file row is, and this loop is the one place
     * its record is re-stamped under the row's profile (same derivation as the
     * file loop's, its inputs in hand; no stat — a directory has none). The adopt
     * half is deliberately not taken: capture (add, update) is the ownership
     * event for a directory, apply's observation is not — an apply that adopted
     * every pre-existing clean parent would own it and prune it at scope exit.
     * A recordless clean directory stays the flush's observation, exactly as
     * before — and a directory record the workspace's guard released comes back
     * observed for the same reason, where an owned one was pruned. A record of
     * another kind of node is no record of the directory, and no acknowledgement
     * moves it onto the row (core/workspace.h workspace_unacknowledged), so an
     * owned file record never re-stamps a directory the user created. */
    for (size_t i = 0; i < deploy_plan->directories.clean.count; i++) {
        const workspace_item_t *item = deploy_plan->directories.clean.entries[i];
        const manifest_row_t *dir = item->row;
        const state_record_t *record = item->record;

        /* A record this loop moves onto the directory's row: one dotta owns of
         * the directory's own node — its kind asked, never assumed — bound to
         * another row (workspace_unacknowledged) */
        if (!workspace_unacknowledged(dir, record)) continue;

        /* The file loop's naming, by the same rule: off the record the load read,
         * which the write below replaces and never writes. */
        if (workspace_reassigned(dir, record, item->occupant)) {
            clean_reassignments[clean_reassignment_count++] = (reassignment_t){
                .item = item,
                .from = record->profile,
            };
        }

        if (!opts->dry_run) {
            /* The whole claim, the file loop's: the clean look stands on it */
            err = workspace_anchor(
                ws, item, STATE_STAT_UNSET, DIVERGENCE_MODE | DIVERGENCE_OWNERSHIP, now
            );
            if (err) {
                /* The file loop's stance: the present lands whole or ends the run */
                return err;
            }
        }
    }

    /* Checkpoint: the run's reading of the present is complete, and recorded
     *
     * Everything written so far is a fact about the load — the flush's observations
     * (in the place of a record of another kind of node too) and confirmations,
     * and the ownership events above, which claim rows the analysis found clean
     * — and it stays a fact whatever the rest of the run does. Each landed, or
     * the run ended at the write the store refused, with nothing on disk moved.
     * What follows can end without writing anything else: the nothing-to-do exit
     * below, a strict_ownership error, a hook that refuses, a declined prompt.
     * The dispatch transaction is committed here so that none of those exits
     * rolls the present back, and before a line of it is said: "Adopted N files"
     * and the reassignments the loops acknowledged are said below once the record
     * says them too, or the next run adopts them again and the next status reads
     * a path the load observed as never seen. The commit is itself a write the
     * store can refuse — a full disk meets it here, where the transaction's pages
     * reach the write-ahead log — and one it refuses ends the run with nothing
     * of the present said. A preview has no dispatch transaction to commit —
     * its flush took and committed its own, and this save closes nothing — but
     * the reading is as true as a run's and is persisted the same way, which is
     * what status does with it too.
     *
     * The record of the run's own effects — the ownership events the deployment
     * writes, the records cleanup retires — is the run's second transaction,
     * taken back past the early exit where the store still stands as this commit
     * leaves it, and ended by the record phase (apply_write_record). */
    err = state_save(state);
    if (err) return err;

    /* What the run's reading of the present has to say, in one block: the rows
     * it claimed, the files Git has moved under it, the work its flags withheld
     * — said once the checkpoint above has committed it, so no line of it stands
     * above a write the store refused. One boundary above the three, asked here
     * and paid by whichever of them is the first to print — a block that says
     * nothing leaves the debt standing for the next one (base/output.h). At normal
     * nothing stands above it yet, so the boundary is refused and the block opens
     * the report. */
    output_gap(out, OUTPUT_NORMAL);

    if (adopted_count > 0) {
        output_print(
            out, OUTPUT_NORMAL,
            opts->dry_run ? "Would adopt {yellow}%zu{reset} file%s\n"
                          : "Adopted {yellow}%zu{reset} file%s\n",
            adopted_count, adopted_count == 1 ? "" : "s"
        );
    }

    /* How many planned paths Git's side holds otherwise than what dotta last
     * saw or left, and disk does not hold already — a file's bytes, kind or claim,
     * a directory's kind or claim. [stale] alone the plan brings like any other
     * divergence, and beside [modified] what one version holds with the edit;
     * any other there preflight reports, a conflict or bytes no base proves, as
     * its skip label says (apply_route_label). Released files are covered by
     * the orphan-prune summary below.
     *
     * The item's fact and not the plan's — the plan says what the run does, the
     * item says why — so the plan's pending items are walked once more, each
     * bucket one kind, and each is asked what its line's [stale] asks
     * (core/workspace.c workspace_item_line). Of a path standing, the bits:
     * DIVERGENCE_STALE and DIVERGENCE_CLAIM_MOVED are the workspace's verdict
     * of that move — the content, another kind or another confirmed blob
     * (core/workspace.h workspace_stale), or a claim — the record of the node's
     * (workspace_claims_moved), or one no record of the node holds
     * (core/workspace.c workspace_analyze_claim) — with a claim naming an owner
     * this host cannot resolve counted beside them, Git's to bring though no
     * run here can (core/workspace.h divergence_type_t) — a persistent signal
     * that survives status→apply sequences and counts the same however the branch
     * moved; work by definition (core/deploy.c deploy_needs_work), so only a
     * pending item carries either. Of an absence, the record: no path bit survives
     * one, so an UNDEPLOYED row is asked its record against the row — another
     * kind, or bytes it confirmed (workspace_stale) — and a DELETED one never
     * is, its record the row's own, which the view has not moved past
     * (core/workspace.c classify_absent). Every planned row counts, a row preflight
     * will skip included — a Git move is the record against the view, and
     * preflight's answer does not change it — and a row the plan skips (-e,
     * --skip-existing) is in neither bucket, nor is a rung the run creates on
     * the way, which is no planned row: the preview counts no ancestor
     * (apply_print_deploy_preview), so an absent rung's [stale] is status's
     * alone. */
    size_t stale_files = 0;
    size_t stale_dirs = 0;

    for (size_t i = 0; i < deploy_plan->files.pending.count; i++) {
        const workspace_item_t *item = deploy_plan->files.pending.entries[i];

        if ((item->divergence & (DIVERGENCE_STALE | DIVERGENCE_CLAIM_MOVED)) ||
            (item->state == WORKSPACE_STATE_UNDEPLOYED && item->record &&
            workspace_stale(item->row, item->record))) {
            stale_files++;
        }
    }
    for (size_t i = 0; i < deploy_plan->directories.pending.count; i++) {
        const workspace_item_t *item = deploy_plan->directories.pending.entries[i];

        if ((item->divergence & (DIVERGENCE_STALE | DIVERGENCE_CLAIM_MOVED)) ||
            (item->state == WORKSPACE_STATE_UNDEPLOYED && item->record &&
            workspace_stale(item->row, item->record))) {
            stale_dirs++;
        }
    }
    if (stale_files + stale_dirs > 0) {
        char stale[64];
        output_format_kinds(stale_files, stale_dirs, stale, sizeof(stale));
        output_info(out, OUTPUT_NORMAL, "Found %s changed in Git", stale);
    }

    /* Everything the plans withheld, said once — above the exit below, so a run
     * whose only work was withheld still reports it, and above the prompt, so
     * consent is given with the full picture — and counted by the block that
     * says it: the nothing-to-do line must not claim no work was there when its
     * only work was withheld. ("Withheld" is the plan-time word — the user's
     * own flags, -e, --skip-existing and --keep-orphans, and the orphans the
     * line's narrowing leaves waiting on a path the run does not reach; "skipped"
     * is preflight's, a fate the run decided.) */
    size_t withheld = apply_print_withheld(out, deploy_plan, cleanup_plan);

    /* The clean reassignments, said where they are written: the loops above wrote
     * every one the list names, or the run ended at the write the store refused,
     * and the checkpoint committed them whatever the rest of the run does — so
     * the run's count is the list's, as the dry run's is, and no later exit (a
     * failed preflight, a refusing hook, a declined prompt) leaves one done and
     * unsaid. The pending ones are the preview's, ahead of the record phase that
     * writes them. */
    if (clean_reassignment_count > 0) {
        apply_print_reassignments(out, clean_reassignments, clean_reassignment_count);
        if (opts->dry_run) {
            output_gap(out, OUTPUT_NORMAL);
            output_info(
                out, OUTPUT_NORMAL,
                "Would acknowledge %zu profile reassignment%s",
                clean_reassignment_count, clean_reassignment_count == 1 ? "" : "s"
            );
        } else {
            output_success(
                out, OUTPUT_NORMAL,
                "Acknowledged {cyan}%zu{reset} profile reassignment%s",
                clean_reassignment_count, clean_reassignment_count == 1 ? "" : "s"
            );
        }
    }

    /* Nothing pends: neither plan holds work, so the run's whole story is what
     * the checkpoint committed — the adoptions and the clean reassignments, the
     * present, recorded before any hook whatever the run does next — said above,
     * and it leaves here, firing no hook, as every command's nothing-to-do exit
     * fires none. A run with work, whatever it touches, goes on through preflight
     * and its hooks: a release or a reclaim alone is a run as a deploy is, and
     * only the question asks what a run removes (apply_ask). Nothing is written
     * past the checkpoint, so there is nothing left to save. */
    if (deploy_plan_is_empty(deploy_plan) && cleanup_plan_is_empty(cleanup_plan)) {
        /* A run whose clean reassignments were said above has told its whole
         * story; any other says why nothing else happens, in what the plans
         * compared — the rows and the record, in scope where a filter narrowed
         * them — and never that all is clean: that is status's word, over a scan
         * apply never runs, a new file being update's. */
        if (clean_reassignment_count == 0) {
            if (withheld > 0) {
                /* The report above named what and why; this only has to avoid
                 * claiming the work was never there. */
                output_summary(out, OUTPUT_NORMAL, "Nothing left to deploy");
            } else if (scope_filters_profiles(scope) || scope_filters_paths(scope)) {
                output_summary(out, OUTPUT_NORMAL, "Nothing to deploy in scope");
            } else {
                output_summary(out, OUTPUT_NORMAL, "Nothing to deploy");
            }
        }

        return NULL;
    }

    /* The run's transaction: the record of what the two engines do, which the
     * record phase ends (apply_write_record). Taken back here rather than at
     * the first write so the lock the dispatcher took is this process's again
     * across the preview, the prompt and the execution — two applies must not
     * interleave, and a status must not record paths this run is rewriting.
     *
     * Taken back only where the store stands as the checkpoint left it. The plan
     * is the load's, and the lock was let go to say the present, so a writer
     * there — a profile disabled, another apply's present — would have the run
     * deploy and prune for a store that is gone; the resume refuses it before
     * anything executes (state_resume). Any commit refuses it, a learning's as
     * much as a move, since the store cannot tell the two apart; a status there
     * owes only what this load could not record — a stat taken in a second still
     * open — or what the disk has done since, so the refusal is rare, and costs
     * a run that executes nothing. It says so in the engines' words, never the
     * dry run's "applied": the present the checkpoint committed and said above
     * it stands.
     *
     * A preview resumes none: it executes nothing, and the transaction it would
     * hold across the exit below is one close_run would roll back unread — while
     * another process's writer waited on it. */
    if (!opts->dry_run) {
        err = state_resume(state);
        if (err) return error_wrap(err, "Nothing was deployed or pruned");
    }

    /* Decide deploy's verdicts from the plan, and the skips the run reports
     *
     * Divergence verdicts and occupants come from workspace_load's analysis,
     * read off the item each planned bucket holds; the landing check is
     * filesystem-level. The mode and ownership every write applies are decided
     * here too — deployable rows alone — so a strict_ownership failure ends the
     * run before the prompt, said under the run's outcome as the resume's is (a
     * skip is no failure), and the anomalies met on the way — an owner this system
     * does not know — print as warnings closing the preview.
     */
    output_gap(out, OUTPUT_VERBOSE);
    output_print(out, OUTPUT_VERBOSE, "Running pre-flight checks...\n");

    deploy_options_t deploy_opts = {
        .force            = opts->force,
        .side             = opts->conflicts_side,
        .strict_ownership = config->strict_ownership,
    };

    deploy_preflight_t *deploy_verdicts = NULL;
    err = deploy_preflight(
        ws, deploy_plan, &deploy_opts, content_cache, ctx->arena, &deploy_verdicts
    );
    if (err) return error_wrap(err, "Nothing was deployed or pruned");

    /* Decide cleanup's verdicts from the plan. A plan with no work — no orphans
     * in scope, or every one spared or kept — yields empty verdicts and a silent
     * preview — no gate needed anywhere. */
    cleanup_preflight_t *cleanup_verdicts = cleanup_preflight(
        ctx->arena, ws, cleanup_plan, opts->force
    );

    /* The pending reassignments, off the verdicts: a row preflight skipped is
     * not here — its reassignment rides a deployment that will not happen — and
     * a deployable row's record is rewritten only by the record phase, after
     * this is printed, so nothing is lost by naming it late, and the preview
     * names exactly what the record phase acknowledges behind a write that lands.
     * The item is the verdict's, verbatim (deploy_verdict_t): never NULL, and
     * its join facts sound on every one. What stands at the path is the verdict's
     * word, never the item's look: a row planned absent beneath a squatter the
     * run replaces finds nothing there, so a record of another kind names no
     * node its deployment takes over (core/workspace.h workspace_reassigned).
     * The ancestors are outside the plan and stay uncounted, as the record phase
     * leaves them. */
    size_t pending_reassignment_count = 0;
    reassignment_t *pending_reassignments = arena_calloc(
        ctx->arena,
        deploy_verdicts->files.count + deploy_verdicts->directories.count,
        sizeof(*pending_reassignments)
    );

    const deploy_verdicts_t *kinds[] = {
        &deploy_verdicts->files,
        &deploy_verdicts->directories,
    };

    for (size_t k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
        for (size_t i = 0; i < kinds[k]->count; i++) {
            const deploy_verdict_t *v = &kinds[k]->entries[i];

            if (workspace_reassigned(v->item->row, v->item->record, v->occupant)) {
                pending_reassignments[pending_reassignment_count++] = (reassignment_t){
                    .item = v->item,
                    .from = v->item->record->profile,
                };
            }
        }
    }

    /* The previews: the reassignments the record phase acknowledges, then each
     * engine's story told the same way — what it will do (the preview, every
     * caveat on the promise with it), then what it will not and why (the skips,
     * closing with their remedies) — read the same way in a real run and a dry
     * run. */
    apply_print_reassignments(out, pending_reassignments, pending_reassignment_count);
    apply_print_deploy_preview(out, deploy_verdicts);
    apply_print_deploy_skips(out, config, deploy_verdicts, opts->revisions);
    apply_print_cleanup_preview(out, cleanup_verdicts);
    apply_print_cleanup_skips(out, config, cleanup_verdicts, opts->revisions);
    apply_print_cleanup_refused(out, cleanup_verdicts);

    /* Neither engine's skips abort: what can be deployed is deployed, what can
     * be pruned is pruned, and what cannot is named with its remedy — better
     * than doing nothing. Both previews above counted the skips and printed their
     * remedies, and both executors act on these same verdicts, so there is nothing
     * to add here. What the run planned and could not deliver reaches the exit
     * code at the run's tail. */

    /* The pre-apply hook, over the decided run — a dry run's too, told so
     * (DOTTA_DRY_RUN=1) — handed the scope's profiles and every path the run
     * changes on disk, each once (apply_hook_paths); the post-apply hook is handed
     * the same list, last */
    const string_array_t hook_paths = apply_hook_paths(
        ctx->arena, deploy_verdicts, cleanup_verdicts
    );
    const hook_invocation_t hook_inv = {
        .cmd        = HOOK_CMD_APPLY,
        .profile    = string_array_join(ctx->arena,scope_profiles(scope),  " "),
        .paths      = hook_paths.entries,
        .path_count = hook_paths.count,
        .dry_run    = opts->dry_run,
    };

    /* Execute pre-apply hook */
    err = hook_fire_pre(config, out, &hook_inv);
    if (err) return err;

    /* What the run did: nothing, until an engine runs. A dry run, and a run with
     * no deployment work, read the empty receipt — every count zero, as an empty
     * bucket of the verdicts reads (core/deploy.h, core/cleanup.h). Nothing frees
     * a receipt, so the empty one is a value here. */
    deploy_receipt_t *deploy_receipt = &(deploy_receipt_t){ 0 };
    cleanup_receipt_t *cleanup_receipt = &(cleanup_receipt_t){ 0 };

    /* A dry run ends here, beneath its pre-hook. Both previews have printed,
     * and neither engine is called: the verdicts are the run's decisions, and
     * executing would teach a dry run nothing it does not already know. What
     * the record phase would acknowledge — the pending reassignments the preview
     * named — is said in the conditional, and the run's last line names the act
     * it did not do: apply's own verb, true of every act a run takes, the adoptions
     * among them. The run that writes goes on to its question, the two engines,
     * then the record of what they did. */
    if (opts->dry_run) {
        if (pending_reassignment_count > 0) {
            output_gap(out, OUTPUT_NORMAL);
            output_info(
                out, OUTPUT_NORMAL, "Would acknowledge %zu profile reassignment%s",
                pending_reassignment_count, pending_reassignment_count == 1 ? "" : "s"
            );
        }
        output_summary(out, OUTPUT_NORMAL, "Dry run: nothing was applied");
    } else {
        /* Declined is the user's word, and no failure; unanswered — the input
         * ended before a line, a cron job's closed stdin — nobody declined, and
         * the run did not do what it was asked: its refusal, naming the key that
         * answers in advance (--force would too, and overwrites besides) */
        switch (apply_ask(ctx, opts, deploy_verdicts, cleanup_verdicts)) {
            case OUTPUT_ANSWER_YES:
                break;
            case OUTPUT_ANSWER_NO:
                output_summary(out, OUTPUT_NORMAL, "Cancelled");
                return NULL;  /* Not an error - user cancelled */
            case OUTPUT_ANSWER_NONE:
                return error_create(
                    ERR_VALIDATION, "Cannot apply without a confirmation, and none was "
                    "read; confirm_destructive = false applies without asking"
                );
        }

        /* Carry the verdicts out (files-only, directories-only, or mixed — one
         * call). Reporting reads the result: outcomes, never plan counts. The
         * gate is verdict truth, not plan truth — a plan whose every row was
         * skipped carries no work — and a run with none acts on nothing here:
         * the preview named each skip by the block that emptied it, and the summary
         * says nothing was deployed (apply_print_deploy_summary). */
        if (deploy_verdicts->files.count + deploy_verdicts->directories.count > 0) {
            output_gap(out, OUTPUT_VERBOSE);
            output_print(out, OUTPUT_VERBOSE, "Executing deployment plan...\n");

            /* Deploy reads every row's bytes through the content cache, taking
             * back what the load decrypted to look at a sealed row. Every failure
             * the run meets is an outcome on the receipt — a row's here, a hold's
             * at the release below — and the run goes on to record what landed. */
            deploy_receipt = deploy_execute(ctx->arena, ws, deploy_verdicts, content_cache);
        }

        /* The acts, in their one order: deploy's above, then cleanup's, then
         * the release of deploy's holds. Deploy first, because a write can resolve
         * through the user's link into a directory a scope exit would empty:
         * written first, the removal then finds it holding the write; removed
         * first, the row would be refused for good. The release last, because a
         * directory a fix narrows must still admit the removals inside it — and
         * a kill before it leaves the held directories at their working modes
         * (core/deploy.h deploy_working_mode). cleanup_execute changes the
         * filesystem only; apply, as the transaction owner, settles the records
         * behind what went and what was let go (apply_write_record, below). */
        cleanup_receipt = cleanup_execute(ctx->arena, cleanup_verdicts);
        deploy_release(ctx->arena, deploy_receipt);

        /* The record of what the run did — the orphans it settled, the paths it
         * wrote — whole or not at all (apply_write_record), once every act is
         * done and before a line of them is said: a release, a reclaim and an
         * acknowledgement are the record's alone, so each is said only where
         * the phase landed it, and every other line names an act on disk, which
         * stands either way and the next apply reads back */
        size_t acknowledged_count = 0;
        error_t record_err = apply_write_record(
            ctx, ws, cleanup_verdicts, cleanup_receipt, deploy_receipt, now, &acknowledged_count
        );

        /* The receipts, in the order the previews printed them, and beneath them
         * all the run's summary, their counts one block at every level: the empty
         * receipt says nothing */
        apply_print_deploy_receipt(out, deploy_receipt);
        apply_print_cleanup_receipt(out, cleanup_verdicts, cleanup_receipt, !record_err);
        apply_print_deploy_summary(out, deploy_verdicts, deploy_receipt);
        apply_print_cleanup_summary(out, cleanup_verdicts, cleanup_receipt, !record_err);

        /* A record the store refused is said beneath the receipts, in the store's
         * own words, and names no remedy: the first refused statement ended the
         * phase and the rollback took the rest, so every path's record is what
         * it was before the run, and what the run wrote on disk the next apply
         * reads back. One that landed says the pending reassignments it
         * acknowledged, both kinds, rewritten behind the run's own writes (deployed
         * files; converged directories), a line of the receipts' summary — the
         * clean ones were said where they were written. */
        if (record_err) {
            output_gap(out, OUTPUT_NORMAL);
            output_warning(out, OUTPUT_NORMAL, "%s", error_line(record_err));
        } else if (acknowledged_count > 0) {
            output_success(
                out, OUTPUT_NORMAL, "Acknowledged {cyan}%zu{reset} profile reassignment%s",
                acknowledged_count, acknowledged_count == 1 ? "" : "s"
            );
        }
    }

    /* The post-apply hook, last (utils/hooks.h hook_fire_post), handed the list
     * the pre-apply hook was — the decided run's, so a run that failed part-way
     * names paths it did not change. The record phase settled the run's transaction
     * before this — committed or rolled back — and a preview began none, so the
     * hook meets the database this run leaves. */
    hook_fire_post(config, out, &hook_inv);

    /* The receipt is printed; what remains is the return value. The plan is the
     * run's promise: a row the user's own flags withheld (-e, --skip-existing)
     * or that dotta skipped for want of consent (--force) was never promised,
     * and the receipt is the whole of its report; a row the run planned and could
     * not deliver was promised, and the exit code says so — the incapacity skips,
     * and the rows the run could not land (the receipt's failed bucket) — as
     * does a directory the run widened for its writes and could not narrow back
     * (the receipt's held), a path the run leaves off its claim as surely as a
     * row it could not land, and an orphan the run tried to prune and could not
     * (failed_prunes, off cleanup's receipt): one clause per engine. The execution
     * halves are facts a dry run does not have, so `apply -n` predicts the
     * preflight half alone. Every skip and failure was already rendered where
     * it happened, so the error carries the one fact the receipt does not — that
     * the run did not keep its promise. ERR_FS, not ERR_CONFLICT: the class is
     * filesystem incapacity, and a conflict no longer ends the run. */
    size_t undelivered = deploy_receipt->failed.count + deploy_receipt->held.count;

    for (size_t i = 0; i < deploy_verdicts->skipped.count; i++) {
        const deploy_skip_t *s = &deploy_verdicts->skipped.entries[i];

        /* A node's skip is no promise: it stands at no row, and its rows count,
         * each skipped in its class (core/deploy.h deploy_skip_t) */
        if (s->item->row && !deploy_skip_needs_force(s->reason)) {
            undelivered++;
        }
    }

    /* Attempted and refused only — the skipped orphans stay out: cleanup's plan
     * is permission, not obligation (cleanup_receipt_t's exit contract, the table
     * both engines draw). */
    size_t failed_prunes = cleanup_receipt->failed.count;

    if (undelivered > 0 && failed_prunes > 0) {
        return error_create(
            ERR_FS, "%zu path%s could not be deployed, %zu orphan%s could not be pruned",
            undelivered, undelivered == 1 ? "" : "s",
            failed_prunes, failed_prunes == 1 ? "" : "s"
        );
    }
    if (undelivered > 0) {
        return error_create(
            ERR_FS, "%zu path%s could not be deployed",
            undelivered, undelivered == 1 ? "" : "s"
        );
    }
    if (failed_prunes > 0) {
        return error_create(
            ERR_FS, "%zu orphan%s could not be pruned",
            failed_prunes, failed_prunes == 1 ? "" : "s"
        );
    }

    return NULL;
}

/* ══════════════════════════════════════════════════════════════════
 * Spec-engine integration
 * ══════════════════════════════════════════════════════════════════ */

/* Command-local positional classes. Start at 1 to reserve 0 for the engine's
 * "unclassified" sentinel (see args.h:args_class_t). */
enum apply_class { APPLY_CLASS_PATH = 1, APPLY_CLASS_PROFILE, APPLY_CLASS_REFSPEC, };

/**
 * Positional classifier, from the token alone — completion runs it and never
 * apply_post_parse (base/args.h args_completion_t), and apply_complete asks it
 * of the word before an `@` being typed: a token carrying a commit (base/refspec.h
 * refspec_commit) or setting a profile apart at its first ':' (infra/input.h
 * input_announces_profile) goes to refspecs[], for apply_post_parse to read
 * (infra/input.h input_refspec) — one with no name before its ':' among them,
 * which the reading refuses as every verb's does; one that announces a path to
 * paths[] (input_announces_path); and what announces nothing is a profile name.
 * The commit is asked first, since a commit may hold a ':' or a glob's bytes,
 * and the profile's name before the pattern, so `p:'*.conf'` is p's; every token
 * neither question takes keeps the class it had, a path or a profile's name.
 * The reading asks the ':' of the word its commit leaves, and the classifier of
 * the token: the two part only where the commit holds a ':' (`p@HEAD:x`), a token
 * the commit already routes to the reading, so the class agrees with the reading.
 */
static args_class_t apply_classify(const char *tok) {
    if (refspec_commit(tok) || input_announces_profile(tok)) return APPLY_CLASS_REFSPEC;
    return input_announces_path(tok) ? APPLY_CLASS_PATH : APPLY_CLASS_PROFILE;
}

/**
 * The side --conflicts names, and each word read into the view's fact and the
 * scope's
 *
 * A word that names a profile and reads its rows names the revision it reads
 * them at — the commit it carries, or the profile's head where it carries none
 * — and a negation, which reads none, names one only where it carries a commit.
 * A path named on its own names no profile, so it reads each at the revision
 * the line names it at: `apply ~/.c p:~/.b@C` takes p's ~/.c from C, as `apply
 * p@C ~/.c` does. A profile is read at one (core/manifest.h manifest_build, its
 * map): one named at two is refused before anything is read. The map's readers
 * are the dispatcher's build of the run's view, off apply's row (src/main.c
 * open_run), and the skips' remedies, which name apply's own way at a commit
 * (apply_print_deploy_skips, apply_print_cleanup_skips). Each token is read once,
 * as every verb reads one (infra/input.h input_refspec): one that sets a profile
 * apart is the scope's, the token raw (core/scope.h scope_inputs_t); one that
 * sets none apart is a profile's name, named on its own, so `apply p@C X` is
 * p's X, or a path, which at a commit is refused. The profiles and the refspecs
 * are laid out anew in `arena`, the profiles named on their own first and each
 * word after them in the line's order: the options point at the new arrays and
 * the map, and the engine's are never written.
 */
static error_t apply_post_parse(void *opts_v, arena_t *arena, const args_command_t *cmd) {
    (void) cmd;
    cmd_apply_options_t *o = opts_v;

    /* The side --conflicts names, sync's two words (cmds/sync.c sync_post_parse),
     * none being MERGE_SIDE_NONE, the options' zero. Beside --force it is a second
     * answer to the same rows, which --force takes whole */
    if (o->conflicts) {
        if (strcmp(o->conflicts, "ours") == 0) {
            o->conflicts_side = MERGE_SIDE_OURS;
        } else if (strcmp(o->conflicts, "theirs") == 0) {
            o->conflicts_side = MERGE_SIDE_THEIRS;
        } else {
            return error_create(
                ERR_INVALID_ARG, "Unknown side '%s' for --conflicts (valid: ours, theirs)",
                o->conflicts
            );
        }
        if (o->force) {
            return error_create(
                ERR_INVALID_ARG, "Option '--conflicts' contradicts '--force'"
            );
        }
    }

    /* No word carries a commit or names its profile before a ':': no map is made,
     * and the build reads every profile at its head */
    if (o->refspec_count == 0) return NULL;

    /* Worst case: every refspec a profile's name, or every one a profile:path
     * (update_post_parse's raw shape), and the map a profile a word */
    char **profiles = arena_calloc(arena, o->profile_count + o->refspec_count, sizeof(*profiles));
    size_t profile_count = 0;
    char **refspecs = arena_calloc(arena, o->refspec_count, sizeof(*refspecs));
    size_t refspec_count = 0;
    hashmap_t *revisions = hashmap_borrow(arena, o->profile_count + o->refspec_count);

    /* The profiles named on their own, -p's and bare: each at its head, which
     * no two disagree on, so none is asked */
    for (; profile_count < o->profile_count; profile_count++) {
        profiles[profile_count] = o->profiles[profile_count];
        hashmap_set(revisions, profiles[profile_count], NULL);
    }

    for (size_t i = 0; i < o->refspec_count; i++) {
        char *token = o->refspecs[i];

        /* The token read once, as every verb reads one (infra/input.h
         * input_refspec): one that names no file — `p:`, `p:@C`, `@HEAD`, `:@HEAD`
         * — or no profile before its ':' — `:x` — is refused there, before anything
         * is asked of it */
        input_refspec_t rs;
        error_t err = input_refspec(token, arena, &rs);
        if (err) return error_wrap(err, "Failed to parse file specification");

        if (rs.profile != NULL) {
            /* A profile:path, the scope's, the token raw: the scope reads it as
             * this reading does, so the two set the same profile apart */
            refspecs[refspec_count++] = token;
        } else if (input_announces_path(rs.path)) {
            /* A path, here only at a commit: no profile to read it at, whatever
             * -p names (show reads one profile, apply's -p filters any number) */
            return error_create(
                ERR_INVALID_ARG, "A path at a commit names its profile: '%s'", token
            );
        } else {
            /* A profile's name, here only at a commit: named on its own, in the
             * bucket's own copy of a string the reading lends const */
            profiles[profile_count++] = arena_strdup(arena, rs.path);
        }

        /* A negation leaves out what another rule of its profile selected
         * (infra/pathspec.h) and reads none of the profile's rows itself */
        if (rs.commit == NULL && rs.path[0] == '!') continue;

        /* The revision its word names its profile at — the profile its ':' sets
         * apart, or the word whole, a profile's name at a commit — the map the
         * seen-set and the build's input in one, holding its own copy of the
         * commit: the first word holds it, the same again is one revision, and
         * another is refused, compared as typed and before anything is read —
         * an absent commit spelled HEAD as the build spells it, so `p:a@HEAD
         * p:b` is one revision and `p:a p:b@C` two */
        const char *profile = rs.profile ? rs.profile : rs.path;
        char *commit = rs.commit ? arena_strdup(arena, rs.commit) : NULL;
        if (!hashmap_add(revisions, profile, commit)) {
            const char *seen = hashmap_get(revisions, profile);
            if (strcmp(seen ? seen : "HEAD", commit ? commit : "HEAD") != 0) {
                return error_create(
                    ERR_INVALID_ARG, "Profile '%s' is named at %s and at %s", profile,
                    seen ? arena_str_format(arena, "'%s'", seen) : "its head",
                    commit ? arena_str_format(arena, "'%s'", commit) : "its head"
                );
            }
        }
    }

    o->profiles = profiles;
    o->profile_count = profile_count;
    o->refspecs = refspecs;
    o->refspec_count = refspec_count;
    o->revisions = revisions;
    return NULL;
}

/**
 * What can stand at the cursor: for --conflicts, a side; else an enabled profile
 * or a path of the view (files, and directory claims as subtree filters), in
 * any order, as apply_classify routes them — the view narrowed to what the profiles
 * named on their own win, by -p or bare, the filter the run will apply but for
 * a profile at a commit, which only apply_post_parse reads as one named on its
 * own and so narrows nothing here — or a filesystem path. An `@` in the token
 * being typed completes its commit part where the word before it names a profile,
 * as apply_classify reads that word, a path's `@` being its own
 * (completion_commits_at); a ':' being typed that sets a profile apart, with
 * its name before it or none, every profile's files and directory claims as
 * `profile:path` (completion_refspecs, completion_directories).
 */
static args_want_t apply_complete(
    const void *ctx_v, const void *opts_v, const args_completion_t *at, FILE *out
) {
    const dotta_ctx_t *ctx = ctx_v;
    const cmd_apply_options_t *o = opts_v;

    if (ARGS_VALUE_IS(at, cmd_apply_options_t, profiles)) {
        completion_profiles(ctx, out, COMPLETION_ENABLED);
        return ARGS_WANT_NONE;
    }
    if (ARGS_VALUE_IS(at, cmd_apply_options_t, conflicts)) {
        fputs("ours\tKeep the local side where both changed\n", out);
        fputs("theirs\tKeep Git's side where both changed\n", out);
        return ARGS_WANT_NONE;
    }
    if (at->value_of != NULL) {
        return ARGS_WANT_NONE;   /* -e: a pattern */
    }

    /* A commit rides the word that names its profile: the word before the `@`
     * being typed, classed as the run classes a token, asks for its commit where
     * it is no path, a path's `@` being its own */
    const char *commit_at = strrchr(at->current, '@');
    if (commit_at != NULL) {
        const char *word = arena_strndup(
            ctx->arena, at->current, (size_t) (commit_at - at->current)
        );
        if (apply_classify(word) != APPLY_CLASS_PATH &&
            completion_commits_at(ctx, out, at->current, NULL)) {
            return ARGS_WANT_NONE;
        }
    }

    /* A ':' being typed that sets a profile apart, its name before it or none:
     * every profile's files and directory claims as `profile:path`, a directory
     * slash-marked, the shell matching what it will */
    if (input_announces_profile(at->current)) {
        completion_refspecs(ctx, out, NULL);
        completion_directories(ctx, out, NULL);
        return ARGS_WANT_NONE;
    }

    completion_profiles(ctx, out, COMPLETION_ENABLED);
    completion_files(ctx, out, o->profiles, o->profile_count);
    return ARGS_WANT_FILES;
}

static error_t apply_dispatch(const void *ctx_v, void *opts_v) {
    const dotta_ctx_t *ctx = ctx_v;
    return cmd_apply(ctx, (const cmd_apply_options_t *) opts_v);
}

static const args_opt_t apply_opts[] = {
    ARGS_GROUP("Options:"),
    ARGS_APPEND(
        "p profile",        "<name>",
        cmd_apply_options_t,profiles,         profile_count,
        "Filter deployment to profile(s) (repeatable)"
    ),
    ARGS_APPEND(
        "e exclude",        "<pattern>",
        cmd_apply_options_t,exclude_patterns, exclude_count,
        "Skip paths matching a .dottaignore-style pattern (repeatable)"
    ),
    ARGS_FLAG(
        "f force",
        cmd_apply_options_t,force,
        "Overwrite local changes, prune modified orphans, skip confirmation"
    ),
    ARGS_STRING(
        "conflicts",        "<side>",
        cmd_apply_options_t,conflicts,
        "Keep one side where both changed: ours or theirs"
    ),
    ARGS_FLAG(
        "n dry-run",
        cmd_apply_options_t,dry_run,
        "Preview without applying"
    ),
    ARGS_FLAG(
        "keep-orphans",
        cmd_apply_options_t,keep_orphans,
        "Leave orphaned files in place (advanced)"
    ),
    ARGS_FLAG(
        "skip-existing",
        cmd_apply_options_t,skip_existing,
        "Skip files whose path is already occupied"
    ),
    ARGS_FLAG_SET(
        "v verbose",
        cmd_apply_options_t,verbosity,        DOTTA_VERBOSITY_VERBOSE,
        "Verbose output"
    ),
    /* Positionals: bare `<path>` tokens append to paths[]; bare `<profile>` tokens
     * append to profiles[]. The -p/--profile flag above targets the same profiles[]
     * array, so `-p darwin foo` and `darwin foo` produce the same list in argv
     * order. A token carrying a commit, or naming its profile before a ':', appends
     * to refspecs[], which apply_post_parse reads: a profile at a commit joins
     * profiles[] there, after every name given on its own. The revisions every
     * word names, the map apply_post_parse lays out beside them, are named for
     * the dispatcher (the last row), which builds the run's view at them. */
    ARGS_POSITIONAL(
        APPLY_CLASS_PATH,
        cmd_apply_options_t,paths,            path_count
    ),
    ARGS_POSITIONAL(
        APPLY_CLASS_PROFILE,
        cmd_apply_options_t,profiles,         profile_count
    ),
    ARGS_POSITIONAL(
        APPLY_CLASS_REFSPEC,
        cmd_apply_options_t,refspecs,         refspec_count
    ),
    ARGS_MAP(
        "revisions",
        cmd_apply_options_t,revisions
    ),
    ARGS_END,
};

const args_command_t spec_apply = {
    .name         = "apply",
    .summary      = "Deploy enabled profiles to the filesystem",
    .usage        =
        "%s apply [options] [profile|path]...\n"
        "   or: %s apply [options] [profile@commit]...\n"
        "   or: %s apply [options] [profile:path[@commit]]...",
    .description  =
        "Converge the filesystem with enabled profiles: deploy new and\n"
        "updated files, prune the unchanged copies of files deleted from\n"
        "their profiles or whose profile was disabled, and update the\n"
        "deployment state.\n",
    .notes        =
        "Path Arguments:\n"
        "  A path narrows the run to what lies at or beneath it: files there\n"
        "  are deployed and old copies there cleaned up. Write it as on disk\n"
        "  (~/.bashrc) or as the profile stores it (home/.bashrc). A path\n"
        "  holding *, ? or [ is also a pattern, and a \\ before each names it\n"
        "  alone. A leading ! leaves it out.\n"
        "\n"
        "Profile Paths:\n"
        "  'work:~/.ssh' narrows the run to work's files in ~/.ssh. A ! after\n"
        "  the ':' leaves a path out of them, and -e leaves it out of the\n"
        "  whole run.\n"
        "\n"
        "Edited Files:\n"
        "  A file edited locally keeps the edit, merged with what its profile\n"
        "  changed elsewhere in it. Where both changed the same line or\n"
        "  permission, the file is skipped: --conflicts ours keeps the local\n"
        "  side there, --conflicts theirs Git's, and the rest of both stays.\n"
        "  --force takes Git's file whole; a binary file or a link takes no\n"
        "  side.\n"
        "\n"
        "Past Commits:\n"
        "  A profile or a profile path ending in @<commit> deploys its files\n"
        "  as that commit had them ('work@HEAD~1', 'work:~/.ssh@a4f2c8e').\n"
        "  Nothing is committed: 'dotta status' then shows those files as\n"
        "  changed, a plain 'dotta apply' brings back the latest, and\n"
        "  'dotta revert' with the same argument commits the old version.\n"
        "\n"
        "Exclusion Patterns:\n"
        "  Excluded paths are protected from deployment, directory\n"
        "  convergence and pruning. Patterns follow gitignore glob syntax;\n"
        "  a trailing slash restricts a pattern to directories. Repeatable.\n"
        "  A pattern names a path as in .dottaignore: '.ssh/*' for ~/.ssh/*.\n",
    .examples     =
        "  %s apply                            # Deploy all enabled profiles\n"
        "  %s apply --force                    # Lift the consent skips (overwrite, prune)\n"
        "  %s apply -p work                    # Filter to 'work' profile\n"
        "  %s apply -p work ~/.bashrc          # Profile + path filter\n"
        "  %s apply ~/.bashrc ~/.zshrc         # Deploy specific files only\n"
        "  %s apply --conflicts ours ~/.zshrc  # Keep the local side where both changed\n"
        "  %s apply work:~/.config/nvim@HEAD~1 # nvim as work held it a commit ago\n"
        "  %s apply -n                         # Preview without applying\n"
        "  %s apply --exclude '.ssh/*'         # Protect matched paths\n",
    .epilogue     =
        "See also:\n"
        "  %s status          # Preview pending deployment\n"
        "  %s update          # Commit filesystem changes back\n"
        "  %s profile enable  # Enable a profile for deployment\n",
    .opts_size    = sizeof(cmd_apply_options_t),
    .opts         = apply_opts,
    .classify     = apply_classify,
    .post_parse   = apply_post_parse,
    .complete     = apply_complete,
    .payload      = &(const dotta_needs_t){
        .repo     = DOTTA_REPO_OPEN,
        .state    = DOTTA_STATE_WRITE,
        .crypto   = DOTTA_CRYPTO_OBTAIN,
        .manifest = true,
    },
    .dispatch     = apply_dispatch,
};
