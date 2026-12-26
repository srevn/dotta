/**
 * types.h - The vocabulary every layer may assume
 *
 * A prelude, not a module: five opaque handles, base's error codes and transparent
 * containers, a managed path's kind and type, the mode a claim does not make
 * and a directory's floor, what a look finds standing at a path, and a side of
 * a merge — not a path's two keys, which are strings and declare nothing
 * (infra/input.h). include/config.h is the second prelude — the config layout,
 * read by core without including utils/. base/args.h re-declares the handles it
 * needs instead of including this, staying a standalone engine; every other base
 * header includes it, or no header of dotta's at all (base/encoding.h, secure.h,
 * timeutil.h, wildmatch.h). No base header or source names a path's kind or type,
 * either mode, an occupant or a side: base compiles against those words and reads
 * none, so its charter — zero domain knowledge — holds of its code.
 *
 * Admission is by meaning, not by owner. A value a reader can interpret holding
 * nothing else stands here; a verdict one module computes stands with that module:
 * workspace_state_t and divergence_type_t in core/workspace.h, beside
 * workspace_displaced_t and workspace_fault_t. Reach bounds what meaning admits:
 * everything here is named by three headers or more, and the best candidate below
 * — output_color_t — by two besides its own.
 *
 * path_kind_t, path_type_t, fs_occupant_t and merge_side_t cross layers besides:
 * infra/pathspec matches on the kind core/manifest produces; the type is read
 * by manifest.h and policy.h, neither of which can hold it for the other, and
 * mapped onto the node it stands as by workspace.h; the occupant sys/filesystem's
 * look produces is the node core/state keeps a record of, which core/workspace
 * and core/deploy hold against the next look; and the side a line names is the
 * one core/profiles settles a merge's conflicts for, which sys/gitops says in
 * Git's words. The two modes cross modules: the sheet's item and the claim a
 * profile decodes from it carry them (core/metadata.h metadata_item_t,
 * core/profiles.h profile_claim_t), so a reader of the decoded claim reads them
 * without the sheet's codec.
 *
 * <stdint.h> and <stdbool.h> have no user here: base/gitignore.h reaches uint8_t
 * and a dozen headers reach bool through this file. Not unused.
 */

#ifndef DOTTA_TYPES_H
#define DOTTA_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <sys/types.h>

/**
 * Forward declarations
 *
 * error_t is the one handle that is a pointer: an immutable error, NULL for
 * success, borrowed by every reader (base/error.h "Lifetime"). It is must-check
 * by its type: an error a call answers and nobody reads does not compile under
 * the build's -Werror, called directly, through a function pointer or from any
 * producer. A deliberate discard is spelled `(void) f()`.
 */
typedef const struct error *error_t __attribute__((warn_unused_result));
typedef struct arena arena_t;
typedef struct config config_t;
typedef struct output output_t;
typedef struct hashmap hashmap_t;

/**
 * Error codes
 */
typedef enum {
    OK = 0,                    /* Success */
    ERR_INVALID_ARG,           /* Invalid argument */
    ERR_NOT_FOUND,             /* Resource not found */
    ERR_EXISTS,                /* Resource already exists */
    ERR_PERMISSION,            /* Permission denied */
    ERR_GIT,                   /* Git operation failed */
    ERR_FS,                    /* Filesystem operation failed */
    ERR_STATE_INVALID,         /* Invalid state file */
    ERR_CONFLICT,              /* Conflict detected */
    ERR_VALIDATION,            /* Validation failed */
    ERR_MEMORY,                /* A mapping or a linked library could not get memory */
    ERR_CRYPTO,                /* Cryptographic operation failed */
    ERR_LOCKED,                /* No usable key this run, or encryption off */
    ERR_INTERNAL               /* Internal error */
} error_code_t;

/**
 * String array - names, each a copy in the arena the array was made in
 *
 * entries[count] is NULL whenever entries is not, so the entries are an argv or
 * an envp as they stand once anything was pushed or reserved.
 */
typedef struct {
    char **entries;
    size_t count;
    size_t capacity;
    arena_t *arena;       /* where the spine and every copy live; NULL until string_array_init */
} string_array_t;

/**
 * Pointer array - borrowed pointers, the spine in the arena it was made in
 *
 * Each slot holds a void *: a reader converts every slot it reads to its own
 * type (`const T *x = arr.entries[i]`), and nothing reads the spine as a T ** —
 * a cast of entries, or a comparator that sorts it through one. C11 §6.5p7 admits
 * no access to a void * through another pointer type.
 */
typedef struct {
    void **entries;
    size_t count;
    size_t capacity;
    arena_t *arena;       /* where the spine grows; NULL until ptr_array_init */
} ptr_array_t;

/**
 * Buffer - dynamic byte buffer
 */
typedef struct {
    char *data;
    size_t size;
    size_t capacity;
} buffer_t;

/**
 * Path kind — what a managed storage path refers to
 *
 * The manifest's kind, not the on-disk kind: a tracked directory currently squatted
 * by a regular file is still PATH_KIND_DIRECTORY. Symlinks are files (matching
 * gitignore's treatment — a symlink is never descended). Layer-neutral: carried
 * by workspace items and consumed by the infra matchers, whose directory-only
 * patterns (`dir/`) need it.
 *
 * Two divisions are called a kind, and this is the coarse one. The ladder's keeps
 * a link apart from a file: the node a type stands as (fs_occupant_t below,
 * core/workspace.h workspace_type_occupant), which is the kind a record keeps
 * (core/state.h state_record_t).
 */
typedef enum {
    PATH_KIND_FILE,       /* Regular file, symlink, or executable — content + metadata */
    PATH_KIND_DIRECTORY   /* Directory — metadata only (mode/ownership) */
} path_kind_t;

/**
 * Path type — what stands at a managed path
 *
 * The type axis of a manifest row (core/manifest.h). The first three are the
 * Git filemodes a blob can carry; the fourth is a metadata-only container dotta
 * creates and converges, claimed through a profile's metadata.json rather than
 * its tree. Kind is coarse and derived from it (path_type_kind); it is never
 * stored beside the type. The record dotta keeps of a path holds no type: it
 * keeps the node it describes (fs_occupant_t below), and the executable half,
 * Git's filemode, is the row's alone.
 */
typedef enum {
    PATH_TYPE_FILE,        /* Regular blob, 0644 default */
    PATH_TYPE_SYMLINK,     /* Link blob; carries no settable mode */
    PATH_TYPE_EXECUTABLE,  /* Regular blob, 0755 default */
    PATH_TYPE_DIRECTORY    /* Metadata-only: a container dotta creates and converges */
} path_type_t;

/**
 * Derive a path's kind from its type
 *
 * A directory is the one metadata-only type; every blob type is a file.
 */
static inline path_kind_t path_type_kind(path_type_t type) {
    return type == PATH_TYPE_DIRECTORY ? PATH_KIND_DIRECTORY : PATH_KIND_FILE;
}

/**
 * The suffix a path's kind adds when the path is written out
 *
 * A directory reads as one: `~/.config/nvim/`. The trailing slash is the marker
 * dotta already spells on the pattern side — gitignore's directory-only rules
 * (base/gitignore.h), the globs infra/pathspec compiles from them — now given
 * to the paths those rules match, so a screen whose tags name the divergence
 * rather than the kind still says which lines are directories. A file adds nothing.
 *
 * The kind is the claim's, never the occupant's: a tracked directory currently
 * squatted by a regular file keeps its slash, and the tag beside it is what names
 * the squatter.
 */
static inline const char *path_kind_suffix(path_kind_t kind) {
    return kind == PATH_KIND_DIRECTORY ? "/" : "";
}

/**
 * The noun a path's type reads as on a screen: "file", "symlink" or "directory"
 *
 * An executable is a file, its bit being the claim's mode, and a link is named
 * as a look names one (sys/filesystem.h fs_stat_noun), so a sentence that sets
 * a claim beside what stands there says one word for one kind.
 *
 * Readers: cmds/add.c cmd_add (the kind refusal and the blob-above refusal),
 * add_collect (the walk's skip) and add_refuse_moves (a claim whose place the
 * command's directory claims would move).
 */
static inline const char *path_type_noun(path_type_t type) {
    return type == PATH_TYPE_DIRECTORY ? "directory" :
           type == PATH_TYPE_SYMLINK ? "symlink" : "file";
}

/**
 * Default mode for a directory claim that names none
 *
 * Mirrors the umask default any newly-mkdir'd directory gets on Linux/ macOS/BSD
 * (0755 = rwxr-xr-x) — the mode a chain of parents gets when nothing claims them.
 *
 * A value, never evidence: what a directory claim means is said by its kind and
 * its "tracked" word (core/metadata.h), never by the bits it carries, so nothing
 * compares a mode against this to read intent back out of it. Readers, each
 * supplying the answer where a claim named none: the claim's floor, which the
 * view's rows take (core/profiles.c profile_claim_mode), the layer's rung at a
 * place a blob lost, which no claim names (core/manifest.c manifest_rung), deploy's
 * creation of a rung no claim covers (core/deploy.c create_ancestor), and export's
 * materialisation — each arm's root and every directory the copy completes
 * (cmds/export.c export_collect_profile, export_collect_storage,
 * export_collect_filesystem, complete_directories).
 */
#define DIR_MODE_DEFAULT 0755

/**
 * The mode a claim does not make
 *
 * Permission bits run 0000–0777 and 0000 is one of them: `chmod 000` is a real
 * mode a user can mean. Absence therefore needs a value outside the domain, not
 * the domain's floor. A sheet's item carries it (core/metadata.h metadata_item_t),
 * and so does the claim a profile decodes from one (core/profiles.h
 * profile_claim_t); it ends wherever a mode is placed — the view's rows, export's
 * copy and a capture's record take the claim's floor (core/profiles.h
 * profile_claim_mode: the filemode floor for a blob, DIR_MODE_DEFAULT for a
 * directory, and on a link, the one capture that claims no mode, the record's
 * don't-care) — so no row, record, entry or verdict carries it. The header show
 * prints and the capture lines add prints test it on the decoded claim, where a
 * mode is claimed (cmds/show.c show_print_blob, cmds/add.c add_print_capture);
 * a restore writes it back as its commit claimed it, absence and all
 * (core/profiles.h profile_restore_file).
 */
#define MODE_UNCLAIMED ((mode_t) -1)

/**
 * Occupant — what stands at a path, as one look finds it
 *
 * The link itself, never its target: a symlink is a distinct occupant, not the
 * thing it points to. Every reader that removes or replaces a path acts on the
 * node at the path, so the target's type and permissions are none of its business.
 *
 * NONE is absence. UNKNOWN is a look that failed for any other reason — something
 * may well be there, and a reader must never infer absence from a failure to
 * look — or no look at all. So UNKNOWN is the zero too: an occupant no look wrote
 * reads as a look nobody took, never as absence.
 *
 * One producer, the look (sys/filesystem.h fs_lstat_occupant). The record keeps
 * one as the node it describes — a regular file, a link or a directory, never
 * the rest (core/state.h state_record_t) — so a look is asked whether that node
 * still stands by one compare.
 */
typedef enum {
    FS_OCCUPANT_UNKNOWN = 0, /* unstattable for a reason other than absence, or not looked at */
    FS_OCCUPANT_NONE,        /* absent, or beneath a non-directory */
    FS_OCCUPANT_REGULAR,
    FS_OCCUPANT_SYMLINK,     /* the link itself, never its target */
    FS_OCCUPANT_DIRECTORY,
    FS_OCCUPANT_OTHER        /* fifo, socket, device */
} fs_occupant_t;

/**
 * A side of a merge — whose version stands where both changed one place
 *
 * Ours is this machine's in every merge: its branch, beside the commit merged
 * into it (core/profiles.h profile_draft_merge), and the copy on its disk, beside
 * the profile's version (infra/content.h content_merge_blob). Theirs is the other
 * one. NONE is the zero, and settles nothing: what both changed is a conflict,
 * and stands.
 */
typedef enum {
    MERGE_SIDE_NONE = 0,  /* None named */
    MERGE_SIDE_OURS,      /* This machine's */
    MERGE_SIDE_THEIRS     /* The other's */
} merge_side_t;

#endif /* DOTTA_TYPES_H */
