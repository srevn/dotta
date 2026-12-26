/**
 * filesystem.h - Safe filesystem operations
 *
 * Provides filesystem operations with comprehensive error handling and resource
 * management.
 *
 * Design principles:
 * - A path is the kernel's to answer: handed to it as the caller spelled it, an
 *   empty one included, and its refusal is the error
 * - Return errors for all failure cases
 * - Clean up resources on error paths
 * - No silent failures
 *
 * The funnel: every question core/, infra/ and cmds/ ask the kernel about a managed
 * path — what stands there, may it be opened, read, entered, written beneath —
 * is asked through this module, never through the raw call. What the run may do
 * to a path is answered in one place, and every reader inherits whatever that
 * answer becomes.
 *
 * The reach: a run that holds root for a user (sys/identity — `sudo dotta`, dropped
 * to the invoker at main()) takes it back one syscall at a time. Every kernel
 * call this module makes on a path is the invoker's first, and on a refusal —
 * EACCES, EPERM — the same call once more as root. So a path only root can reach
 * reads as present to a sudo'd run and as absent or refused to a plain one, and
 * what the second try creates is root's, as sudo would have created it; the write's
 * fchown then says whose it becomes — the claim's names, the invoker where it
 * names no owner, and the second try's own group where it names none (core/deploy).
 * Nothing outside this module ever runs as root, and no second try spans a call
 * into libgit2, SQLite, the keymgr or a fork: it is one syscall wide, inside
 * one wrapper.
 *
 * The word: every error this module makes from a kernel refusal is error_errno's
 * — the site's prose, strerror's word, the errno's code — so a reader acts on
 * the code and never on the prose: ERR_PERMISSION is the class the workspace
 * reads off any failed look, and a read of any other code is named in the doc
 * of the function it calls (base/error.h "Codes"). A site that tells two refusals
 * apart by errno before the error is made (ENOENT is "already gone" to a removal)
 * keeps doing so at the syscall; the error carries the rest.
 *
 * Dotta's own artifacts are the exception and keep their raw calls: the session
 * cache (crypto/session), the temp scripts (cmds/ignore, the bootstrap trio),
 * the store's database (core/state builds it in a private file and publishes it
 * by link(2)), libgit2's and SQLite's files. Those paths are the invoker's by
 * construction — the drop is what makes them so under sudo — and a refusal on
 * one is a broken installation to report, not a question about reach. A primitive
 * serves both worlds where one of those paths goes through it — the session cache's
 * directory created, the directory a store goes in, a failed clone taken away —
 * and carries the reach with it; on the invoker's own paths it never fires.
 *
 * Three more read raw, and on purpose. A source repository's layout — its `.git`,
 * a gitdir's HEAD, commondir, objects and refs — which sys/source discovers as
 * the invoker, because the repository's configuration is libgit2's to read as
 * the invoker, and a repository found through the reach would be one dotta could
 * not configure (sys/source.h). A refusal there is the repository's failure
 * (ERR_GIT), as git's is; the rule files beneath it are this module's, and so
 * is their refusal's reach. And a hook's name (utils/hooks.c hook_find), looked
 * up as the invoker its exec runs as: a hook found through the reach would be
 * one the exec could not run. And git's file of credentials (sys/credentials.c
 * credential_file), read and written as the invoker its helpers run as: one the
 * invoker may not read is no file, as git reads it, and a lock created through
 * the reach would be root's in the invoker's home.
 */

#ifndef DOTTA_FILESYSTEM_H
#define DOTTA_FILESYSTEM_H

#include <dirent.h>
#include <limits.h>
#include <stdbool.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <types.h>
#include <unistd.h>

#include "base/arena.h"

/**
 * The kernel's calls on managed paths
 *
 * The syscalls the funnel is made of — one wrapper per kind, syscall-shaped on
 * purpose: the return and errno are the kernel's, untouched — the second try's,
 * where the reach ran — so a caller's classification of a failure (ENOENT read
 * as absence, fs_lstat_occupant; EACCES as a denial, fs_denied) stays its own.
 * The primitives below are built on these and never on the raw call, so a reader
 * that wants an error_t and a reader that wants the errno make the same call at
 * the same site. The six here have outside readers; the write kinds (mkdir, unlink,
 * rename, …) are the primitives' own and stay inside the module.
 */

/**
 * lstat(2) — the node at the path, a link itself and never its target
 *
 * @param path Path (must not be NULL)
 * @param st Receives the stat (must not be NULL)
 * @return 0, or -1 with errno
 */
int fs_lstat(const char *path, struct stat *st);

/**
 * stat(2) — through a link to what it names
 *
 * @param path Path (must not be NULL)
 * @param st Receives the stat (must not be NULL)
 * @return 0, or -1 with errno
 */
int fs_stat(const char *path, struct stat *st);

/**
 * open(2)
 *
 * @param path Path (must not be NULL)
 * @param flags open(2) flags
 * @param mode Read iff flags carry O_CREAT; 0 otherwise
 * @return The descriptor, or -1 with errno
 */
int fs_open(const char *path, int flags, mode_t mode);

/**
 * opendir(3)
 *
 * @param path Directory path (must not be NULL)
 * @return The stream, or NULL with errno
 */
DIR *fs_opendir(const char *path);

/**
 * faccessat(2) with AT_EACCESS — may the effective user do `amode` at the path?
 *
 * With the reach: a run that holds root answers as root would, and a read-only
 * filesystem or an immutable flag refuses root too. access(2) answers for the
 * real user, which is the wrong one the moment the two differ, and only the
 * effective one lands a write. Knows what a mode test does not: ownership, groups,
 * ACLs, root.
 *
 * @param path Path (must not be NULL)
 * @param amode R_OK, W_OK, X_OK, or'd
 * @return 0, or -1 with errno — the reach's second call's where root was tried
 */
int fs_eaccess(const char *path, int amode);

/**
 * realpath(3) — the path as the kernel spells it, every link resolved
 *
 * @param path Path (must not be NULL)
 * @param resolved Receives the spelling, PATH_MAX bytes (must not be NULL)
 * @return resolved, or NULL with errno
 */
char *fs_realpath(const char *path, char *resolved);

/**
 * File operations
 */

/**
 * Read entire file into buffer
 *
 * Opens the path, takes the descriptor's look (fstat) and reads what it says
 * (fs_read_fd): follows symlinks (the fstat sees the resolved target), and refuses
 * non-regular files, files past 256 MB and a file that shrank between its look
 * and its read, through the read's own gates. The open waits on nothing, so a
 * FIFO is refused at once, never read while its writer comes. A file that is
 * not there is the open's ERR_NOT_FOUND (ENOENT, or ENOTDIR above it), and
 * utils/config.c read_file reads it as no configuration file — a FIFO is no
 * absence.
 *
 * @param path File path (must not be NULL)
 * @param out Output buffer (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_read_file(const char *path, buffer_t *out);

/**
 * Read the bytes a look says a descriptor's regular file holds
 *
 * Exactly the look's st_size of them, from the descriptor's offset — each caller's
 * fresh open, at 0 — into a buffer made that size once: the file as the look
 * saw it. One that grew since is read as it stood; one that shrank is refused,
 * the bytes the look covers no longer there to read. That is Git's index read
 * (lib/git/object-file.c index_core), so a triple distilled from the look stands
 * behind exactly its blob's length (core/state.h state_stat_from_read).
 *
 * The look is the caller's: the descriptor's own fstat, one inode with the bytes
 * by construction (fs_read_file, infra/content.c content_read_file, sys/source.c,
 * sys/remote.c), or a look at the path taken before the open (infra/compare.c
 * read_copy), where a node swapped in since is read no further than the look's
 * extent. Its kind must be a regular file's — the extent a look gives is a regular
 * file's alone — and its size within 256 MB (FS_MAX_READ_SIZE): each is refused
 * before a byte is read.
 *
 * A refusal leaves `out` cleared, whatever was read wiped first: a sealed row's
 * plaintext is among what passes here. Never closes the descriptor. Errors carry
 * no path (an fd has none): callers wrap them with the name they opened.
 *
 * @param fd Readable file descriptor, at offset 0
 * @param st The look whose extent is read (must not be NULL)
 * @param out Output buffer (must not be NULL; cleared first, filled on success)
 * @return Error or NULL on success
 *
 * Errors:
 * - ERR_FS: not a regular file, a file past the cap ("File too large"), or the
 *   kernel's refusal of the read, by its errno (base/error.h error_errno_code)
 * - ERR_CONFLICT: the file ended before the look's extent — it changed while it
 *   was read
 */
error_t fs_read_fd(int fd, const struct stat *st, buffer_t *out);

/**
 * Write every byte to a file descriptor
 *
 * The primitive beside fs_read_fd: a short write resumes where it stopped and
 * EINTR is retried, until `size` bytes are written or the kernel refuses one. A
 * write that takes no byte and refuses none is no room left, ENOSPC, as Git reads
 * it (lib/git/wrapper.c write_in_full). Writes at the descriptor's current offset;
 * never closes it. An fd has no name, so the refusal is said of `path`, the name
 * the caller opened — "Cannot write '<path>'" in the errno's words — and no caller
 * wraps it to say which file.
 *
 * @param fd Writable file descriptor
 * @param path The name the descriptor was opened at (must not be NULL)
 * @param data The bytes (may be NULL when size is 0)
 * @param size Byte count
 * @return Error or NULL on success
 */
error_t fs_write_fd(int fd, const char *path, const void *data, size_t size);

/**
 * One write created beside its path and not yet published
 *
 * The node a write puts at a path, created whole under a temporary name in the
 * path's own directory — a file's bytes with its mode and owner, or a link with
 * its owner — while the path stands as it was. The publish renames it over what
 * stands there, so a caller that must take something out of the way does it between
 * the two, and a write the world refuses — a full disk, a file-size limit, a
 * name the kernel will not take — is refused before anything at the path moves
 * (core/deploy.c deploy_file). fs_write_file_raw and fs_replace_symlink are the
 * create and the publish with nothing between.
 *
 * Both act on the path's directory, never on the path: the permission a write
 * needs is write and search there, so a caller that must predict whether a write
 * can land asks about that directory and nothing else — core/deploy's preflight
 * is built on exactly that — and a read-only file, or a link into a read-only
 * store, is no obstacle at all.
 *
 * A value its caller holds: FS_TEMP_INIT, one create, the publish. A create's
 * refusal and a publish, either way, leave no temporary standing; fs_temp_deinit
 * takes back one created and not published, in the tail of a caller with a step
 * between. A process killed between the create and the publish leaves the temporary
 * where it was created — nothing cleans at a terminating signal (src/main.c
 * terminating_signal) — and a scan beneath a tracked directory lists it there
 * as a new file, removed by hand.
 *
 * Readers: core/deploy.c deploy_file; sys/filesystem.c fs_write_file_raw and
 * fs_replace_symlink. A reader not on this list is a bug.
 */
typedef struct {
    char name[PATH_MAX];   /* The temporary, beside the path; "" while none stands */
    const char *path;      /* Where the publish puts it: the create's, borrowed */
} fs_temp_t;

/** Zero-initializer: no write created */
#define FS_TEMP_INIT {0}

/**
 * Create a file's write beside its path, whole
 *
 * mkstemp's temporary in the path's own directory — two names in one directory
 * are on one filesystem, so the publish never meets EXDEV — given the owner and
 * the mode through its own descriptor before its first byte, then the bytes,
 * synced. SECURITY: the bytes never stand with the wrong owner or mode, not for
 * a moment — critical for a key or a token. Nothing is created above the path:
 * a directory that does not stand is mkstemp's refusal, naming it. A refusal at
 * any step leaves nothing created and the path as it was, and is said of the
 * path, never of the temporary.
 *
 * @param temp The write, created (must not be NULL; left as it was on a failure)
 * @param path The path the write is for (must not be NULL; borrowed, read by
 *        the publish)
 * @param data The bytes (may be NULL when size is 0)
 * @param size Byte count
 * @param mode Permission mode, applied exactly
 * @param uid Owner, or (uid_t) -1 to leave it as created
 * @param gid Group, or (gid_t) -1 to leave it as created
 * @param out_st Optional (may be NULL): the fstat of the written descriptor,
 *        taken after the last mutation — it describes exactly the bytes and
 *        metadata this call wrote, which the publish puts at the path (rename
 *        keeps inode, size and mtime), never what a later look there would find.
 *        What a caller recording the write as its own act reads (core/deploy.c
 *        deploy_file)
 * @return Error or NULL on success
 */
error_t fs_temp_file(
    fs_temp_t *temp,
    const char *path,
    const unsigned char *data,
    size_t size,
    mode_t mode,
    uid_t uid,
    gid_t gid,
    struct stat *out_st
);

/**
 * Create a link's write beside its path, whole
 *
 * fs_temp_file's template in the path's own directory, its six Xs drawn fresh
 * (sys/entropy) until symlink(2) takes one: a name another holds is EEXIST and
 * the next is drawn, the exclusivity mkstemp's open gives a file's temporary.
 * Then owned there, by lchown on the link itself, the one node with no descriptor
 * to fchown. The target and the ownership are fs_create_symlink's: the target
 * as it stands, and -1 for either half leaving it as created. Nothing is created
 * above the path, and a refusal leaves nothing created and the path as it was.
 *
 * @param temp The write, created (must not be NULL; left as it was on a failure)
 * @param target Link target (must not be NULL)
 * @param linkpath The path the link is for (must not be NULL; borrowed, read by
 *        the publish)
 * @param uid Owner to set on the link, or (uid_t) -1 to leave it
 * @param gid Group to set on the link, or (gid_t) -1 to leave it
 * @return Error or NULL on success
 */
error_t fs_temp_symlink(
    fs_temp_t *temp,
    const char *target,
    const char *linkpath,
    uid_t uid,
    gid_t gid
);

/**
 * Put a created write in its path's place
 *
 * rename(2) of the temporary over the path: what stands there — a regular file,
 * a link (itself, never what it leads to), a device — is replaced whole, and
 * where nothing stands the path is created. A directory refuses it (EISDIR) and
 * stands: a caller that must replace one removes it between the create and this.
 * The temporary is gone either way — published, or unlinked beside the refusal,
 * "Failed to replace '<path>'" in the errno's words.
 *
 * @param temp A created write (must not be NULL): none stands once this returns
 * @return Error or NULL on success
 */
error_t fs_temp_publish(fs_temp_t *temp);

/**
 * Take back a write created and not published — nothing, where none stands
 *
 * For the tail of a caller with a step between the create and the publish that
 * may refuse: the temporary unlinked. After a create's refusal or a publish none
 * stands, and nothing is done.
 *
 * @param temp A write (must not be NULL): none stands once this returns
 */
void fs_temp_deinit(fs_temp_t *temp);

/**
 * Write raw bytes to a file, in the place of what stands at the path
 *
 * The create and the publish with nothing between (fs_temp_file, then
 * fs_temp_publish): the bytes are written whole beside the path, its owner and
 * mode on the temporary's descriptor before the first byte, then renamed over
 * it — so what stood there, a regular file or a link itself rather than what it
 * leads to, is replaced whole or not at all. Nothing is created above the path:
 * its directory must stand (fs_ensure_parent_dirs is the caller's courtesy). A
 * directory at the path refuses the write (EISDIR); a caller that must replace
 * one creates the write with fs_temp_file and removes the directory before
 * fs_temp_publish. Raw bytes, for a caller that holds no buffer (fs_write_file
 * takes one).
 *
 * @param path File path (must not be NULL)
 * @param data Raw data bytes (can be NULL if size is 0)
 * @param size Number of bytes to write
 * @param mode Permission mode (e.g., 0600, 0644, 0755), applied exactly
 * @param uid Owner, or (uid_t) -1 to leave it as created
 * @param gid Group, or (gid_t) -1 to leave it as created
 * @param out_st Optional (may be NULL): fs_temp_file's
 * @return Error or NULL on success
 */
error_t fs_write_file_raw(
    const char *path,
    const unsigned char *data,
    size_t size,
    mode_t mode,
    uid_t uid,
    gid_t gid,
    struct stat *out_st
);

/**
 * Write buffer to file (overwrites if exists)
 *
 * Creates parent directories if needed (fs_ensure_parent_dirs), then
 * fs_write_file_raw at 0644.
 *
 * @param path File path (must not be NULL)
 * @param content Buffer to write (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_write_file(const char *path, const buffer_t *content);

/**
 * Copy file preserving permissions
 *
 * The source read whole, then the destination's parent directories created if
 * needed (fs_ensure_parent_dirs), as fs_write_file creates them, and the bytes
 * written by fs_write_file_raw at the source's mode.
 *
 * @param src Source path (must exist, must not be NULL)
 * @param dst Destination path (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_copy_file(const char *src, const char *dst);

/**
 * Remove file
 *
 * Not an error if file doesn't exist.
 *
 * @param path File path (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_remove_file(const char *path);

/**
 * Check if filename is OS metadata (should be ignored during cleanup)
 *
 * Detects OS-generated metadata files that are not user content and should be
 * transparent to dotta operations (especially directory empty checks).
 *
 * Recognized metadata files:
 * - macOS: .DS_Store, ._* (AppleDouble resource forks)
 * - Linux: .directory (KDE folder settings)
 * - Windows: Thumbs.db, desktop.ini, Desktop.ini
 *
 * @param filename Basename of file to check (e.g., ".DS_Store", not
 *                 "/path/.DS_Store")
 * @return true if filename matches known OS metadata pattern, false otherwise
 */
bool fs_is_os_metadata_file(const char *filename);

/**
 * Directory operations
 */

/**
 * Create directory
 *
 * @param path Directory path (must not be NULL)
 * @param parents Create parent directories if true
 * @return Error or NULL on success
 */
error_t fs_create_dir(const char *path, bool parents);

/**
 * Create directory with specific mode (idempotent)
 *
 * Ensures a directory exists with the exact specified permissions. This function
 * is idempotent - it can be safely called multiple times and will ensure the
 * directory has the correct permissions each time.
 *
 * Behavior:
 * - If directory doesn't exist: creates it with exact mode
 * - If directory already exists: updates its mode to match (useful with --force)
 * - Uses chmod() to enforce exact mode (not affected by umask)
 *
 * If parents is true, parent directories are created with default mode (0755),
 * while the target directory is ensured to have the specified mode.
 *
 * Consistency: Matches file behavior where fs_write_file_raw() always sets exact
 * permissions regardless of whether file exists.
 *
 * @param path Directory path (must not be NULL)
 * @param mode Permission mode for the target directory, at most 0777 (e.g., 0700,
 *        0755)
 * @param parents Create parent directories if true
 * @return Error or NULL on success
 *
 * Errors: a creation or a chmod the kernel refused, by its errno's code (the
 * header's "The word" — ERR_PERMISSION for a denial (EACCES), ERR_FS for the rest).
 */
error_t fs_create_dir_with_mode(const char *path, mode_t mode, bool parents);

/**
 * Create directory with specific mode and ownership (atomic, idempotent)
 *
 * Ensures a directory exists with exact permissions and ownership. This function
 * atomically sets ownership and mode using file descriptor operations (fchown +
 * fchmod), eliminating any security window where the directory has incorrect
 * attributes.
 *
 * Atomic sequence:
 * 1. Create directory with restrictive mode (0700) or open existing
 * 2. Open directory to obtain file descriptor
 * 3. fchown(fd, uid, gid) - atomic ownership change
 * 4. fchmod(fd, mode) - atomic permission change
 * 5. Close file descriptor
 *
 * Behavior:
 * - If directory doesn't exist: creates with atomic ownership + mode
 * - If directory exists: opens it for reading, so its bits must grant the caller
 *   the read (core/deploy.c holdable predicts it), and updates ownership + mode
 *   atomically
 * - Use uid=-1 or gid=-1 to skip ownership change
 * - A directory this call created and could not attribute is removed — the
 *   exclusive sibling's rule — so a refusal leaves the path as the call found
 *   it; one it opened stands, its attributes as they were, save an owner the
 *   fchown set before the fchmod refused
 * - The parent must exist: this primitive never invents attributes for ancestors
 *   — the caller decides those (core/deploy materializes them from their own
 *   claims, and invents nothing for the rest)
 *
 * @param path Directory path (must not be NULL)
 * @param mode Permission mode for target directory, at most 0777 (e.g., 0700, 0755)
 * @param uid Target UID for directory ownership (use -1 to preserve)
 * @param gid Target GID for directory ownership (use -1 to preserve)
 * @return Error or NULL on success
 *
 * Errors: a creation, a chown or a chmod the kernel refused, by its errno's code
 * (the header's "The word" — ERR_PERMISSION for a denial (EACCES), ERR_FS for
 * the rest).
 */
error_t fs_create_dir_with_ownership(
    const char *path,
    mode_t mode,
    uid_t uid,
    gid_t gid
);

/**
 * Create a directory that must not already exist (atomic, create-only)
 *
 * The create-only sibling of fs_create_dir_with_ownership: the same atomic
 * ownership + mode application through the directory's own descriptor, but an
 * existing path is ERR_EXISTS, never opened and converged. mkdir(2) itself is
 * the exclusivity — O_EXCL semantics, with no window in which whatever now stands
 * at the path could be re-attributed.
 *
 * For the caller whose authority is creation alone: core/deploy creates the absent
 * chain above a planned path (create_ancestor), and a path the world made present
 * between its probe and the mkdir is not that run's to converge — the refusal
 * is the outcome of the act that met it, and every act beneath fails naming the
 * path (core/deploy.h deploy_execute), where the idempotent sibling would have
 * silently chmod'd and chown'd what it met.
 *
 * Atomic sequence:
 * 1. mkdir() with restrictive mode (0700) — EEXIST is the refusal
 * 2. Open the new directory (O_NOFOLLOW) to obtain the descriptor
 * 3. fchown(fd, uid, gid) - atomic ownership change
 * 4. fchmod(fd, mode) - atomic permission change
 * 5. Close file descriptor
 *
 * All or nothing: a refusal at step 3 or 4 removes the directory step 1 created,
 * so a pair the run cannot set (a foreign-owned claim, no root held) leaves the
 * path absent for the run that can, never a directory of the wrong owner that
 * no later run converges. The parent must exist, as for the sibling.
 *
 * @param path Directory path (must not be NULL)
 * @param mode Permission mode for the directory, at most 0777 (e.g., 0700, 0755)
 * @param uid Target UID for directory ownership (use -1 to leave as created)
 * @param gid Target GID for directory ownership (use -1 to leave as created)
 * @return Error or NULL on success
 *
 * Errors:
 * - ERR_EXISTS: Something already stands at the path
 * - ERR_FS: Failed to create, open or attribute the directory
 */
error_t fs_create_dir_exclusive(
    const char *path,
    mode_t mode,
    uid_t uid,
    gid_t gid
);

/**
 * Set the mode of the directory that stands at a path — never created, never
 * through a link
 *
 * Through the directory's own descriptor — opened for reading, O_DIRECTORY |
 * O_NOFOLLOW, so a link at the path is refused rather than followed, then fchmod
 * — the mode lands on the node that was opened, whatever the path names by then.
 * The open needs the read: a directory whose bits refuse the caller that read
 * refuses the call (EACCES), its mode as it was (core/deploy.c holdable predicts
 * it). Where no directory stands there is nothing to set, and absence is success,
 * told apart at the syscall before any error is made, as a removal tells "already
 * gone" (the header's "The word"): ENOENT and ENOTDIR — nothing there, something
 * there that is no directory, or a component above that is no directory — the
 * absence fs_lstat_occupant reads. Every other refusal is the call's failure,
 * ELOOP among them: a loop above the path leaves a directory the call could not
 * reach, never one that is not there.
 *
 * The converging sibling with the creation taken out: fs_create_dir_with_ownership
 * creates or converges, fs_create_dir_exclusive creates, and this sets the mode
 * of what stands and creates nothing. Readers: core/deploy.c open_landing_directory
 * (a landing held at a working mode) and deploy_release (each hold released to
 * its exact mode).
 *
 * @param path Directory path (must not be NULL)
 * @param mode Permission mode, at most 0777
 * @return Error or NULL on success — where no directory stands, too
 */
error_t fs_set_dir_mode(const char *path, mode_t mode);

/**
 * Set the mode and ownership of the regular file that stands at a path, in place
 * — never created, never through a link
 *
 * Through the file's own descriptor, and nothing else of the node moves: its
 * bytes, its inode and its mtime stay, and every name hard-linked to it takes
 * both. The open needs the read (core/deploy.c holdable predicts it). Nothing
 * at the path is a failure, where fs_set_dir_mode finds nothing to set.
 *
 * No moment lets in a user that neither the standing mode and pair nor the new
 * ones do, and a refusal part-way leaves no bit that did not stand.
 *
 * @param path File path (must not be NULL)
 * @param mode Permission mode, at most 0777, or (mode_t) -1 to leave it
 * @param uid Owner to set, or (uid_t) -1 to leave it
 * @param gid Group to set, or (gid_t) -1 to leave it
 * @return Error or NULL on success — ERR_FS where another kind of node stands
 */
error_t fs_set_file_ownership(const char *path, mode_t mode, uid_t uid, gid_t gid);

/**
 * Remove a directory and its whole subtree
 *
 * Every path beneath `path` goes, tracked or not, entered by lstat so a link
 * inside is removed and never followed. The walk's listings live in a scratch
 * of its own, freed before the answer. Absence is success. Callers that may only
 * remove the directory itself want fs_remove_empty_dir, which refuses rather
 * than descends.
 *
 * @param path Directory path (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_remove_dir(const char *path);

/**
 * Clear path for replacement (remove file, symlink, or directory)
 *
 * Removes whatever exists at the given path to prepare for deployment. Handles
 * all filesystem entity types:
 * - Regular files: removed via unlink()
 * - Symlinks: removed via unlink() (does NOT follow to target)
 * - Directories: removed via recursive rmdir
 *
 * @param path Path to clear (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_clear_path(const char *path);

/**
 * Check if path is a directory
 *
 * @param path Path to check (must not be NULL)
 * @return true if path exists and is a directory
 */
bool fs_is_directory(const char *path);

/**
 * Predicate over a directory entry's full path, with caller context
 */
typedef bool (*fs_path_pred_fn)(const char *path, void *ctx);

/**
 * What a directory holds, once OS metadata and vouched-for entries are looked past
 *
 * Three answers, because "not empty" and "cannot tell" are different facts: a
 * caller that removes what it has verified empty treats the two alike, but a
 * caller that reports on the directory must not call one the other.
 */
typedef enum {
    FS_DIR_EMPTY,        /* nothing but OS metadata and vouched-for entries */
    FS_DIR_OCCUPIED,     /* an entry nobody vouched for — the walk stopped at it */
    FS_DIR_UNREADABLE    /* opendir or readdir failed; nothing can be said */
} fs_emptiness_t;

/**
 * Is the directory empty once the entries the caller vouches for are looked past?
 *
 * An entry is looked past when it is OS metadata — exactly what fs_remove_empty_dir
 * clears — or when `vouch`, handed the entry's full path, answers true: the caller
 * is about to remove it, or has decided it does not count. The path is joined
 * as base/path.h path_join joins one — a child of "/" is "/x" — so a caller keyed
 * by path finds what it names. That lets a caller who is about to remove things
 * beneath a directory ask whether the directory will then be empty, without
 * mutating anything and without a second walk of its own. With vouch == NULL
 * only metadata is looked past.
 *
 * One walk, so a prediction and the removal that follows it cannot mean different
 * things by "empty". The walk stops at the first entry nobody vouches for, so
 * the predicate is not asked about every entry.
 *
 * UNREADABLE when the directory cannot be opened or read (absent, not a directory,
 * permission denied, an I/O error), for a NULL path, and for an entry whose path
 * could not be built: the walk stopped without asking, so "cannot tell" is the
 * answer — never OCCUPIED, which a caller may read as a settled fact about the
 * directory (core/workspace's release retires the record on it).
 *
 * @param path Directory path to check (NULL reads UNREADABLE)
 * @param vouch Predicate answering "look past that entry" (may be NULL)
 * @param ctx Opaque context handed to vouch
 * @return What the directory holds
 */
fs_emptiness_t fs_directory_emptiness(const char *path, fs_path_pred_fn vouch, void *ctx);

/**
 * Check if directory is empty (ignoring OS metadata)
 *
 * A directory is considered empty if it contains only:
 * - "." and ".." entries (standard directory entries)
 * - OS metadata files (.DS_Store, ._*, Thumbs.db, etc.)
 *
 * Metadata is recognized by name AND by type: only a regular file is OS metadata.
 * A directory or a symlink wearing one of those names is a user object, and looking
 * past it would promise a removal fs_remove_empty_dir cannot deliver.
 *
 * Returns false if the directory cannot be opened (doesn't exist, not a directory,
 * permission denied, or read error) for safety (don't delete what we can't verify):
 * the FS_DIR_EMPTY reading of fs_directory_emptiness with no predicate, for the
 * callers that treat "occupied" and "cannot tell" alike.
 *
 * @param path Directory path to check (must not be NULL)
 * @return true if directory contains no user content, false otherwise
 */
bool fs_is_directory_empty(const char *path);

/**
 * Remove a directory that holds nothing but OS metadata
 *
 * The mechanical counterpart of fs_is_directory_empty, and deliberately its
 * neighbour: that predicate calls a directory empty when every entry is OS
 * metadata, so the removal that honours it must clear exactly those entries and
 * nothing else. rmdir(2) alone cannot — .DS_Store counts as an entry, and on
 * macOS that is every directory Finder has ever opened.
 *
 * Removes the OS-metadata entries, then the directory. Refuses with ERR_CONFLICT,
 * before removing anything, if any entry is one it may not remove — so a file
 * that appeared since an emptiness probe stops the removal instead of going with
 * it, and a refused directory keeps its metadata too. That is what makes this
 * safe to call on a prediction, and core/cleanup.c cleanup_execute reads the
 * code so: a directory not empty after all, skipped.
 *
 * Absence is success: a caller that must tell "removed" from "was never there"
 * probes presence first (cleanup_execute does, with fs_lstat_occupant).
 *
 * Never recurses. For a directory whose whole subtree is dotta's to delete, that
 * is fs_remove_dir.
 *
 * @param path Directory path (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_remove_empty_dir(const char *path);

/**
 * List directory contents (excludes . and ..)
 *
 * The listing is a value of `arena`, the names copied there as read. On a failure
 * `out` is left as it was, and what was read so far stays the arena's.
 *
 * @param path  Directory path (must not be NULL)
 * @param arena Arena the listing lives in (must not be NULL)
 * @param out   The names, in readdir's order (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_list_dir(const char *path, arena_t *arena, string_array_t *out);

/**
 * One directory's entries, each joined onto it, for a walk's frame to read in turn
 *
 * The listing lives in a scratch the walk owns, whole — the stream closed with
 * it, so a walk holds one descriptor however deep it goes — and each entry's
 * path is joined there as it is read (base/path.h path_join: the root joins as
 * every directory does). How deep it goes is the kernel's to say: a path past
 * PATH_MAX fails the look at it (ENAMETOOLONG), which each walk answers as it
 * answers any look that failed — and a frame costs a few hundred bytes of stack,
 * so the deepest path the kernel resolves is well inside the run's. Reading an
 * entry first returns the scratch to where the entry before it began, so that
 * entry's path goes with everything the walk made in the scratch for it since,
 * a child's whole frame included; past the last entry the listing gives the scratch
 * back as it found it. The scratch holds the listings from the walk's root down
 * to the frame reading one, and one entry's strings — never the tree's.
 *
 * So what outlives an entry is copied out of the scratch by the walk, and no
 * container grows in it: a return to a mark drops a growth after it (base/arena.h
 * arena_mark). A frame that leaves before its last entry — a failure — leaves
 * the scratch as it stands, for the walk's driver, which made it, to free whole.
 *
 * A value its frame holds, and nothing frees one. Readers: sys/filesystem.c
 * fs_remove_subtree; core/workspace.c workspace_scan, whose entries leave the
 * scratch through workspace_add_untracked and workspace_add_unscanned; cmds/add.c
 * add_collect, whose leave through add_list.
 */
typedef struct {
    arena_t *scratch;       /* The walk's: every listing, path and string it makes */
    const char *directory;  /* Every entry's prefix; the frame's own */
    string_array_t names;   /* The entries, in readdir's order, above `frame` */
    arena_mark_t frame;     /* The scratch as the listing found it */
    arena_mark_t entry;     /* Above the names: where each entry's strings begin */
    size_t next;            /* The next name's index */
} fs_listing_t;

/**
 * List a directory for a walk's frame
 *
 * The whole listing, in `scratch`, above a mark the listing returns it to once
 * its entries run out. A listing that fails leaves the scratch as it was found,
 * and the error is fs_list_dir's, naming the directory. Its ERR_NOT_FOUND is
 * the directory's own ENOENT or ENOTDIR, at the open or, rarely, at a read —
 * nothing else beneath mints it — and core/workspace.c workspace_scan reads it
 * so: a directory that left since the look that found it, no failure of the walk's.
 *
 * @param listing   The frame's listing (must not be NULL)
 * @param scratch   The walk's scratch (must not be NULL)
 * @param directory The directory, every entry's prefix (must not be NULL; borrowed
 *                  for the listing's life)
 * @return Error or NULL on success
 */
error_t fs_listing_init(fs_listing_t *listing, arena_t *scratch, const char *directory);

/**
 * The next entry's path, or NULL past the last
 *
 * The scratch goes back first to where the entry before began: its path, and
 * whatever the walk made in the scratch since, go. Past the last entry it goes
 * back to where the listing found it.
 *
 * @param listing A listing fs_listing_init made (must not be NULL)
 * @return The entry's path, the scratch's until the next call; NULL past the last
 */
const char *fs_listing_next(fs_listing_t *listing);

/**
 * Ensure parent directories exist
 *
 * Creates all parent directories for the given path if they don't exist. Similar
 * to `mkdir -p $(dirname path)`.
 *
 * @param path Full path to file/directory (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_ensure_parent_dirs(const char *path);

/**
 * Path operations
 */

/**
 * The working directory, spelled as the shell spells it
 *
 * $PWD by pwd -L's rule — the fold's own spelling (base/path.h path_folded),
 * one device and inode with "." — and getcwd's physical path when the shell set
 * none, or it has gone stale, or it is not folded (every shell writes a fixed
 * point; a hand-set variable may not). Logical, because a path names the entry
 * it is reached through: a link in the working directory's path (`~/.config`)
 * stays the entry it is, as an absolute argument typed through it does. Physical
 * only where nothing spelled it — a sudo that dropped $PWD, a cron, an env -i.
 *
 * Readers: fs_make_absolute, which joins a relative path onto it; and the
 * argument's reading (infra/input.h input_filesystem_path), which spells it under
 * HOME before it joins — the one reader that reads the kernel's spelling back.
 *
 * @param arena Arena the directory is spelled into (must not be NULL)
 * @param out The directory, the arena's (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_working_directory(arena_t *arena, const char **out);

/**
 * The directory a file the run hands another program goes in: $TMPDIR where it
 * names one, else /tmp
 *
 * One answer for every such file, so no two of them drift: the editor's
 * (sys/editor.h editor_edit), a bootstrap script's run (sys/bootstrap.h
 * bootstrap_extract_to_temp), and a child's output kept in a file (sys/process.c
 * process_file, PROCESS_OUTPUT_FILE). An empty $TMPDIR names none, and /tmp is
 * the directory POSIX promises. Nothing is asked of the directory here: a file
 * that cannot be created in it is refused by the mkstemp that tried, naming it.
 * A write's own temporary is never created here: it stands beside its path
 * (fs_temp_t).
 *
 * @return The directory (never NULL)
 */
const char *fs_tmpdir(void);

/**
 * A path as the kernel will open it: absolute, folded wherever the kernel reads
 * the fold the same, no link resolved
 *
 * A leading tilde expands as the shell expands one (fs_expand_tilde, whose refusal
 * of a login the system does not know is this function's one), a relative path
 * joins the working directory as the shell spells it (fs_working_directory),
 * and the whole folds (base/path.h path_fold): `.` and empty components always,
 * and a `..` where the component it takes is a directory — the directory holding
 * it, whatever stands above — or is a file or nothing at all, which the kernel
 * has no reading of. After a link the `..` stays, and so does one whose look is
 * refused: the kernel steps out of what a link reaches, and a fold by the string
 * would name another directory. Unlike fs_canonicalize_path, which resolves every
 * link through realpath(3), a link stays the entry it is reached through, and
 * the path need not exist; the filesystem is asked only at a `..`, and of the
 * working directory.
 *
 * Readers: the store's directory, the one reading its two sources share so that
 * the two can be compared — the configured one, settled at load (utils/config.c
 * config_load), and a create-style command's positional (utils/repo.c
 * repo_create_target); the hooks' directory beside it; the configuration's own
 * file, settled before the load reads it, so a child of the run handed it reads
 * the same file from any directory (utils/config.h config_child_env); and a clone's
 * remote that is a path, stored for every later run (cmds/clone.c cmd_clone). A
 * CLI argument that names a key goes to the argument's reading instead
 * (infra/input.h), which spells the working directory for a key before it joins
 * and folds by the string alone.
 *
 * Examples:
 *   /home/user/mylink -> /home/user/mylink (even if mylink is a symlink)
 *   ~/x/../y          -> /home/user/y       (x a directory, a file or nothing)
 *   ~/link/../y       -> /home/user/link/../y (link a symlink)
 *   mylink            -> /current/dir/mylink
 *   ./x, ., ../y      -> /current/dir/x, /current/dir, /current/y
 *
 * @param path Input path (must not be NULL; the empty string is refused)
 * @param arena Arena the answer lives in, its steps beside it (must not be NULL)
 * @param out Absolute, folded path, the arena's (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_make_absolute(const char *path, arena_t *arena, const char **out);

/**
 * Canonicalize path (resolve symlinks, . and ..)
 *
 * Path must exist: a path that does not (ENOENT, or ENOTDIR — a component above
 * it is not a directory) is ERR_NOT_FOUND; any other failure carries its errno's
 * code (error_errno_code).
 *
 * @param path Path to resolve (must not be NULL)
 * @param arena Arena the canonical path lives in (must not be NULL)
 * @param out Canonical path, the arena's (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_canonicalize_path(const char *path, arena_t *arena, const char **out);

/**
 * The directory a path stands in
 *
 * `mkdir -p`'s parent, and dirname(3)'s rule: the last component goes with the
 * separators on either side of it, so a trailing separator — the same path spelled
 * as a directory — names the same parent (`a/b/` is in `a`). A path with no
 * separator stands in ".", and one directly beneath the root in "/". Pure in
 * the string; whether the parent is there is the caller's question. "." and "/"
 * are their own parents, and both always stand — which is what ends every recursion
 * that climbs through this one.
 *
 * The heap's: the mkdir -p recursions' transient, freed before each returns —
 * no arena is in reach there.
 *
 * @param path Path (must not be NULL or empty)
 * @return The parent (caller frees); never NULL
 */
char *fs_parent_dir(const char *path);

/**
 * Expand a leading tilde, as the shell and git expand one: `~` alone or before
 * a '/' is the invoker's home (sys/identity), and `~login` that user's home, as
 * the system's user database answers it.
 *
 * Examples:
 *   ~/.bashrc      -> /home/user/.bashrc
 *   ~/foo/bar      -> /home/user/foo/bar
 *   ~              -> /home/user          (so does ~/)
 *   ~alice/.bashrc -> /home/alice/.bashrc (whoever runs it)
 *
 * The tail joins the home at one separator (base/path.h path_join), so `~//x`
 * is `~/x`. Inputs without a leading '~' are copied verbatim — into the arena,
 * like every answer, so no answer shares its lifetime with the caller's input.
 * A login the system does not know, or one with no home, is refused
 * (ERR_INVALID_ARG), as git refuses one (path.c interpolate_path).
 *
 * @param path Path with optional ~ prefix (must not be NULL)
 * @param arena Arena the expanded path lives in (must not be NULL)
 * @param out  Expanded path, the arena's (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_expand_tilde(const char *path, arena_t *arena, const char **out);

/**
 * Symlink operations
 */

/**
 * Create symbolic link
 *
 * Where nothing stands: symlink(2) refuses a path anything stands at (EEXIST),
 * so a link created here never takes the place of what arrived since its caller
 * looked — fs_replace_symlink puts one in the place of a node.
 *
 * With its ownership: a link carries no mode (symlink(2) takes none, and most
 * filesystems ignore one) but it has an owner, and that matters for auditing
 * and consistency. The link is the one node without a descriptor to fchown, so
 * the path-based call lives here, inside the primitive — lchown, which changes
 * the link itself and never its target. -1 for either half leaves it as created.
 *
 * The target goes to symlink(2) as it stands, an empty one included: whether
 * the link can be created is the kernel's answer, as Git hands a link blob's
 * bytes to it (lib/git/entry.c write_entry).
 *
 * @param target Link target (must not be NULL)
 * @param linkpath Link path (must not be NULL)
 * @param uid Owner to set on the link, or (uid_t) -1 to leave it
 * @param gid Group to set on the link, or (gid_t) -1 to leave it
 * @return Error or NULL on success
 */
error_t fs_create_symlink(
    const char *target,
    const char *linkpath,
    uid_t uid,
    gid_t gid
);

/**
 * Put a symbolic link in the place of what stands at a path
 *
 * The create and the publish with nothing between (fs_temp_symlink, then
 * fs_temp_publish): the link is created beside the path, owned there, and renamed
 * over it. So what stood there — a regular file, a device, or a link itself rather
 * than what it points at — stands until the new link does, which then stands
 * owned as it was asked; a link that cannot be created, owned or renamed leaves
 * the path as it was, and no temporary behind. Nothing is created above the path.
 * Where nothing stands the rename creates the path; a caller that must refuse
 * whatever arrives there creates it with fs_create_symlink, whose symlink(2)
 * refuses a path anything stands at. A directory at the path refuses the link
 * (EISDIR); a caller that must replace one creates the link with fs_temp_symlink
 * and removes the directory before fs_temp_publish.
 *
 * @param target Link target (must not be NULL)
 * @param linkpath The path the link is put at (must not be NULL)
 * @param uid Owner to set on the link, or (uid_t) -1 to leave it
 * @param gid Group to set on the link, or (gid_t) -1 to leave it
 * @return Error or NULL on success
 */
error_t fs_replace_symlink(
    const char *target,
    const char *linkpath,
    uid_t uid,
    gid_t gid
);

/**
 * Read symbolic link target into buffer
 *
 * A link's target is its content — the bytes a blob of mode 120000 holds — so
 * it fills a buffer as fs_read_file does: `*out` is emptied first, and holds
 * the target on success and nothing after an error. The target whole, or a refusal:
 * readlink(2) cuts a target longer than its buffer short without a word, so a
 * read that fills the PATH_MAX bytes offered is refused as the name too long it
 * is (ENAMETOOLONG, ERR_FS) rather than taken for a shorter target. A link that
 * is not there is ERR_NOT_FOUND (ENOENT, or ENOTDIR above it), which
 * infra/compare.c judge_copy reads as a path that left between its look and this
 * read.
 *
 * @param linkpath Link path (must not be NULL, must be a symlink)
 * @param out Output buffer (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_read_symlink(const char *linkpath, buffer_t *out);

/**
 * Permission operations
 */

/**
 * Get file permissions
 *
 * @param path File path (must not be NULL, must exist)
 * @param out Mode (must not be NULL)
 * @return Error or NULL on success
 */
error_t fs_get_permissions(const char *path, mode_t *out);

/**
 * Set file permissions
 *
 * @param path File path (must not be NULL, must exist)
 * @param mode Permission mode
 * @return Error or NULL on success
 */
error_t fs_set_permissions(const char *path, mode_t mode);

/**
 * Check if path exists (any type)
 *
 * @param path Path to check (must not be NULL)
 * @return true if path exists
 */
bool fs_exists(const char *path);

/**
 * Check if path exists (without following symlinks)
 *
 * @param path Path to check (must not be NULL)
 * @return true if path exists
 */
bool fs_lexists(const char *path);

/**
 * lstat a path and name what it found (fs_occupant_t, include/types.h)
 *
 * Two failures are absence: ENOENT, and ENOTDIR — a component above the path is
 * not a directory, so nothing can be at the path either. Any other failure (EACCES,
 * ELOOP, EIO, …) is UNKNOWN. On FS_OCCUPANT_UNKNOWN, errno is lstat's — read it
 * before anything else runs. *st is meaningful only for a present occupant; a
 * caller that wants the type alone passes NULL.
 *
 * @param path Path to probe (must not be NULL)
 * @param st Receives the lstat of a present occupant (may be NULL)
 * @return What stands at the path
 */
fs_occupant_t fs_lstat_occupant(const char *path, struct stat *st);

/**
 * Do the permission bits deny the effective user `amode` at the path?
 *
 * fs_eaccess, read for the one refusal that is the run's own: EACCES — the bits,
 * an ACL among them, refusing this identity where another passes, as root does.
 * A run that holds root has asked as root already, so a denial left to it is
 * one root met too (a MAC policy, an NFS export that squashes root). Every other
 * answer is no denial: the path admits the run; or it refuses every identity —
 * a read-only filesystem (EROFS), an immutable flag (EPERM: faccessat asks no
 * owner rule, so its EPERM is a flag's, never one root lifts); or it says nothing
 * of identity — the path gone, a loop, a name too long. The call the question
 * predicts meets each of those itself, and reports its cause.
 *
 * A directory's W_OK | X_OK is "may an entry be created in it, or removed from
 * it" — asked of the directory a write lands in, or a removal is made from —
 * and its R_OK "may it be opened", as the descriptor that sets a standing
 * directory's mode is (fs_set_dir_mode).
 *
 * @param path Path (must not be NULL)
 * @param amode R_OK, W_OK, X_OK, or'd
 * @return true iff the bits deny this identity (EACCES)
 */
bool fs_denied(const char *path, int amode);

/**
 * The noun for what a look found
 *
 * "regular file", "symlink", "directory", "FIFO", "socket", "character device",
 * "block device", "special file" — one spelling for the verbs that must name an
 * occupant they cannot take: infra/content.c content_capture_file and
 * content_capture_link (the capture's refusal), cmds/add.c add_collect and cmd_add
 * (the walk's skip and the argument's), utils/hooks.c hook_find (a hook's name
 * the exec would refuse) — or one that is not the kind a claim expects
 * (infra/compare.c compare_type_mismatch, the line a diff prints where another
 * kind stands). The input is that look's own stat: an lstat's, a stat's that
 * followed a link as an exec does (hook_find), or the fstat of the descriptor a
 * capture already holds. There is no noun for NONE or UNKNOWN, which are answers
 * about the call and not about an occupant, and none for a look never taken —
 * what this returns is printed, so a noun made for a NULL would reach the user
 * as a kind nothing stands as.
 *
 * Why the stat and not fs_occupant_t: the enum deliberately folds FIFO, socket
 * and both devices into FS_OCCUPANT_OTHER, and the noun is exactly the reading
 * OTHER withholds, so the key is the stat. Total over the type bits even where
 * a reader reaches only some of them — a total mapping over a total input has
 * no unreached arm. The test is not here: a kind asked of a path is
 * fs_lstat_occupant's, and one asked of a look already in hand is S_ISREG, S_ISLNK
 * or S_ISDIR where it is asked, as the rest of the tree spells it.
 *
 * @param st The look's stat (must not be NULL)
 * @return The noun, a string literal that outlives every caller
 */
const char *fs_stat_noun(const struct stat *st);

#endif /* DOTTA_FILESYSTEM_H */
