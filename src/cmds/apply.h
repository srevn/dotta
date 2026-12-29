/**
 * apply.h - Apply profiles to filesystem
 *
 * Deploys what the enabled profiles claim to the filesystem: files, links and
 * the directories they track.
 */

#ifndef DOTTA_CMD_APPLY_H
#define DOTTA_CMD_APPLY_H

#include <git2.h>
#include <runtime.h>
#include <types.h>

/**
 * Command options
 */
typedef struct {
    char **profiles;             /* Profile names (NULL = use state/config) */
    size_t profile_count;        /* Number of profiles */
    char **paths;                /* Specific paths to apply (NULL = all) */
    size_t path_count;           /* Number of paths */
    char **refspecs;             /* profile:path arguments, raw: the scope parses each whole */
    size_t refspec_count;        /* Number of profile:path arguments */
    const hashmap_t *revisions;  /* Profile name -> the commit its words name it at, as typed; none: its head (NULL = all at HEAD) */
    bool force;                  /* Override deploy's conflicts and cleanup's skip reasons */
    const char *conflicts;       /* --conflicts' word (NULL: none) */
    merge_side_t conflicts_side; /* Its side, MERGE_SIDE_NONE without it (apply_post_parse) */
    bool dry_run;                /* Don't actually deploy */
    bool keep_orphans;           /* Don't remove orphaned files (opt-out from default cleanup) */
    int verbosity;               /* dotta_verbosity_t (int for ARGS_FLAG_SET) */
    bool skip_existing;          /* Leave occupied paths alone (plan filter) */
    char **exclude_patterns;     /* -e's words, each a pattern or a path - read-only */
    size_t exclude_count;        /* Number of them */
} cmd_apply_options_t;

/**
 * Apply profiles to filesystem
 *
 * Converges the filesystem with the enabled profiles in both directions: deploys
 * the files and tracked directories that diverge, and removes the ones orphaned
 * by a disabled profile or by a deletion in Git.
 *
 * Orchestrates scope resolution, workspace divergence analysis, plan construction,
 * pre-flight checks, the apply hooks, and execution, over the view it converges
 * to: the run's (ctx->run.manifest), each enabled profile at the revision the
 * line names for it and at its head where it names none, read through the
 * workspace. Never asks for root: a landing the invoker cannot write, a pair it
 * cannot set or an orphan whose parent refuses its removal is a preflight skip
 * that closes by naming sudo, and a run under sudo lands or prunes it through
 * the syscall's second try (sys/filesystem) with no prompt of dotta's between.
 *
 * @param ctx Dispatch context (must not be NULL)
 * @param opts Command options (must not be NULL)
 * @return Error or NULL on success
 */
error_t cmd_apply(const dotta_ctx_t *ctx, const cmd_apply_options_t *opts);

/**
 * Spec-engine command specification for `dotta apply`.
 *
 * Registered in main.c's static `dotta_commands[]`; defined in apply.c beside
 * the dispatch wrapper.
 */
extern const args_command_t spec_apply;

#endif /* DOTTA_CMD_APPLY_H */
