# Encryption

Dotta supports transparent file encryption for sensitive dotfiles. Files are encrypted at rest in Git and decrypted on demand during deployment.

For the detailed cryptographic design and invariants, see the [Encryption Specification](encryption-spec.md).

## Setup

Enable encryption in `~/.config/dotta/config.toml`:

```toml
[encryption]
enabled = true
```

The configuration file controls only local client preferences: whether encryption is enabled, glob patterns for automatic encryption, and how long to cache passphrases. Cryptographic parameters (salt and Argon2id work factor) are owned by the repository itself, not by the configuration file.

## The Repository Epoch

Each dotta repository owns its derivation parameters as an immutable **epoch** stored at `refs/dotta/epoch`. The epoch is created once at `dotta init` and holds two blobs:
- `salt` (32 random bytes from the OS CSPRNG)
- `params` (4 bytes: memory cost in MiB, pass count and lanes)

The epoch makes every repository a distinct cracking target: precomputation against one repository's passphrase guesses cannot be reused against any other, and every machine that shares the repository derives the identical master key from the same passphrase.

The epoch ref travels with the repository: `dotta clone` fetches it, and `dotta sync` pushes and reconciles it.

### Work Factor (Strength Presets)

The Argon2id work factor is chosen when initializing the repository with `--strength`:

```bash
dotta init --strength fast        # 64 MiB RAM, 3 passes (~85 ms)
dotta init --strength balanced    # 256 MiB RAM, 3 passes (~0.3 s, default)
dotta init --strength paranoid    # 1024 MiB RAM, 4 passes (~1.2 s)
```

Every preset derives on four lanes, as RFC 9106 recommends, computed side by side on four threads: the times are an unlock on a desktop i9, and grow with fewer free cores or less memory bandwidth. Memory hardness is the primary wall bounding an attacker's guessing speed: each guess holds the preset's memory for as long as it runs.

Once minted, the epoch is immutable for as long as encrypted files exist. An existing valid epoch is preserved across re-initialization. `dotta key status -v` displays the repository's epoch parameters and the matching preset name.

**Cloning a remote without an epoch.** The epoch ref doubles as the repository's identity marker. A remote that does not advertise `refs/dotta/epoch` is not recognized as a dotta repository, and `dotta clone` refuses it.

## Adding Encrypted Files

Files can be encrypted explicitly or automatically:

```bash
# Explicit: force encryption for a file
dotta add global ~/.ssh/id_rsa --encrypt

# Auto-encrypt: matches a config pattern (see below)
dotta add global ~/.ssh/id_ed25519

# Override: skip auto-encryption for a specific file
dotta add global ~/.aws/config --no-encrypt
```

A file that begins with `DOTTA` followed by any byte — dotta's cipher magic — can't be stored as plaintext, since every reader would take it for encrypted content: `add` and `update` refuse it. Add it with `--encrypt`, or change its first bytes.

## Auto-Encrypt Patterns

Glob patterns automatically encrypt matching files when added or updated:

```toml
[encryption]
auto_encrypt = [
    ".ssh/id_*",           # SSH private keys
    ".gnupg/*",            # GPG keys
    "*.key",               # Generic key files
    ".aws/credentials",    # AWS credentials
    ".netrc",              # Network credentials
]
```

**Pattern syntax** (gitignore semantics):
- Patterns without `/` match basename at any depth (`*.key` matches `dir/api.key`).
- Patterns with `/` match the full path from the directory the file deploys under (`.ssh/id_*` matches `~/.ssh/id_rsa`, but not `~/backup/.ssh/id_rsa`).
- Wildcards: `*` (any characters), `?` (single character), `[abc]` (character class), `**` (recursive directories).
- `!` negates a prior match, and stands wherever it is put: the list is a *selector*, so the last rule that reaches a file decides. A rule reaches a file when it matches the file itself or any directory above it (`.gnupg/*` covers the keyring; `secrets/` covers everything under it), and nothing is final — `[".ssh/", "!.ssh/*.pub"]` leaves the public keys plaintext, while `["!.ssh/*.pub", ".ssh/"]` encrypts them, because the directory rule came last. This is not `.dottaignore`'s reading, where an excluded directory is final and a `!` beneath one has no effect.

Patterns match against the path as seen from the directory the file deploys under (see [Ignore Patterns](configuration.md#ignore-patterns)): write `.ssh/id_*` rather than `home/.ssh/id_*`.

## Key Management

A single passphrase derives all encryption keys.

```bash
dotta key set                 # Cache passphrase for the session
dotta key status              # Show cache state, expiry, encrypted file count
dotta key status -v           # Include epoch parameters, session timeout, auto-encrypt patterns
dotta key clear               # Drop cached key (memory and session file)
```

### The Unlock Proof

Dotta treats the master key not as an unchecked derivation cache, but as **the repository's unlock proof**. A master key enters neither process memory nor disk cache until it has been proven to open repository data:
- When decrypting, a candidate key must successfully authenticate and decrypt the blob in hand.
- In commands that encrypt or set a key (`dotta add`, `dotta key set`), dotta finds a **witness** ciphertext already in the repository and verifies the candidate key against it.
- In a repository with no ciphertext yet, a typed passphrase is confirmed by typing it twice.
- If a passphrase fails verification, it is wiped immediately. At an interactive terminal, dotta allows three attempts (`Wrong passphrase, try again: `).
- Once an attempt fails or no passphrase source is available, the refusal stands for the rest of the process run; dotta will not prompt repeatedly across a workspace of multiple files.

### Command Reach (`CACHED` vs `OBTAIN`)

Commands declare how far they may reach for a passphrase:
- **Reporting commands** (`dotta status`, `dotta key status`, `dotta key clear`) operate in `CACHED` mode. They read only what earlier commands left in the cache. They **never prompt**, never read environment variables, and never create a session file. If the cache is cold, an encrypted file they cannot compare without the key is reported as `[locked]`.
- **Content operations** (`dotta apply`, `dotta add`, `dotta update`, `dotta diff`, `dotta show`, `dotta export`, `dotta revert`, `dotta key set`) operate in `OBTAIN` mode. If the cache is cold, they will check `DOTTA_ENCRYPTION_PASSPHRASE` or prompt interactively.

### Session Caching

When a passphrase is verified, the master key is held in process memory and saved to an on-disk session file under the user's home directory:

```
~/.cache/dotta/session-<epoch fingerprint, 16 hex>
```

The file is the **epoch's**, not the repository's. Two repositories that each minted their own epoch never contest a file; two checkouts of one repository share one, deliberately — the master is a function of (passphrase, epoch), so there is only one of it to cache. A checkout that adopts a different epoch during `dotta sync` leaves its old file where it stands, for whichever checkout is still on that epoch.

```toml
[encryption]
session_timeout = 3600   # 1 hour (default)
# session_timeout = 0    # Memory-only: cache for the process run, no disk file
# session_timeout = -1   # Never expire
```

**Security model of the session file:**
- The session file is **obfuscated, not encrypted at rest**: the obfuscation key is derived from the repository's public epoch. It protects against casual exposure in directory listings, but anyone with read access to the file and the repository can recover the master key.
- The file's security rests entirely on POSIX filesystem permissions (mode `0600`) and verification that the file is owned by the invoking user's UID.
- Under `sudo`, dotta resolves the cache directory using the invoker's original user ID and home directory (`identity()->home`), ensuring keys set before invoking `sudo` remain accessible without leaking across users.
- Run `dotta key clear` before lending, transferring, or retiring a machine, and exclude `~/.cache/dotta` from cloud backups.

### Passphrase Sources (priority order)

In `OBTAIN` mode, dotta resolves passphrases in the following order:
1. **In-memory cache**: Process memo from an earlier operation in the same run.
2. **On-disk session file**: When `session_timeout != 0`, matching the repository epoch, unexpired, and authentic.
3. **Environment variable**: `DOTTA_ENCRYPTION_PASSPHRASE`.
4. **Interactive TTY prompt**: Terminal prompt with echo disabled (signal-safe terminal restore).

## Understanding Status Tags

In commands like `dotta status`, `dotta update`, and `dotta apply`, files that cannot be verified are categorized by the remedy that resolves them:

```
$ dotta status --local
Enabled profiles
  global (deployed 2 hours ago)

Unverifiable paths (1 item) (dotta could not verify them; apply and update skip them)

  [locked] /home/user/.ssh/id_ed25519 (from global)

  [locked] - run 'dotta key set' to unlock it

Status summary
  Workspace: 1 item diverged, 1 dotta could not verify
```

| Tag | Meaning | Remedy |
|---|---|---|
| `[locked]` | File is encrypted, but no valid key is currently cached (or encryption is disabled over a sealed file). | Run `dotta key set` to authenticate. |
| `[unreadable]` | Filesystem permissions refused the read. | Run under `sudo`, which may lift it. |
| `[unverified]` | A held key did not open this blob, or nothing ever could: a tampered file, a foreign epoch, an unsupported version, or an I/O error. | Run the verb that touches it (`dotta show`, `dotta export`) to view the cause. |

A wrong passphrase reads `[locked]`, not `[unverified]`. It leaves the run holding no key at all — one fact for every encrypted row, and one `dotta key set` settles them — where `[unverified]` is a key in hand that this one blob refuses, which is the blob's own problem.

Dotta names no single remedy for `[unverified]` because there is none. The command that actually touches the file prints the reason:

```
$ dotta show global:home/.ssh/id_ed25519
Error: Failed to get file content
  Caused by: Cannot decrypt 'home/.ssh/id_ed25519'
  Caused by: No passphrase: End of input; set DOTTA_ENCRYPTION_PASSPHRASE, or run 'dotta key set' at a terminal
```

`dotta apply` skips locked paths and deploys the rest; `dotta update` skips them; `dotta diff` shows the row with its status line and no hunk.

## Passphrase and Strength Rotation

### Changing the Passphrase

There is no rotation command, and there is no way to keep existing ciphertext: every blob is sealed under the current passphrase, so changing it means re-sealing every one of them.

A new passphrase cannot be installed while old ciphertext stands: `dotta key set` verifies against the repository — inspecting every profile branch and its **full Git history** — and refuses a passphrase that opens nothing. Removing a file from a profile's head is not enough, because its blob remains reachable through historical commits. Moving to a new passphrase means dropping the branches holding that history:

```bash
dotta apply                                # last chance under the OLD passphrase:
                                           #   the plaintext lands on disk
dotta remove <profile> --delete-profile    # every profile whose history holds ciphertext
dotta key clear
dotta key set                              # the NEW passphrase: with nothing left to
                                           #   verify against, it is confirmed by typing twice
dotta add <profile> <paths> --encrypt      # re-sealed
```

A repository must keep at least one profile, so if the only profile is the encrypted one, create another (`dotta add <other> <some file>`) before deleting it.

The epoch does not change here — the salt and work parameters belong to the repository, not to the passphrase. Only the ciphertext has to go.

### Changing Repository Strength (Minting a New Epoch)

Argon2id parameters belong to the repository epoch, and the epoch is immutable while ciphertext sealed under it exists. A new strength is a new epoch:

```bash
dotta apply                                # plaintext on disk under the old epoch
dotta remove <profile> --delete-profile    # every profile whose history holds ciphertext
dotta git update-ref -d refs/dotta/epoch
dotta init --strength paranoid
dotta add <profile> <paths> --encrypt
```

The order matters. `dotta init` refuses to mint an epoch while any encrypted file is still reachable through Git history, preventing accidental permanent data loss:

```
$ dotta init --strength paranoid
Error: Repository epoch 'refs/dotta/epoch' is missing and encrypted files may be sealed under it; a fetch of '+refs/dotta/epoch:refs/dotta/epoch' from a remote that holds this repository's epoch restores it
```

That refusal is the safety net for the accident this procedure resembles — a deleted, lost or unreadable epoch ref, where the remedy is to restore it, not to mint. `dotta sync` meets that state against a divergent remote too: a ref that is gone it replaces with the remote's epoch, which restores it where the remote holds this repository's; over one that cannot be read it prints the same finding and the same remedy, and refuses to replace the ref. The refspec is forced (`+`) because an epoch commit is an orphan: over a ref that is present but damaged, a plain fetch is rejected as non-fast-forward and restores nothing. A ref that names no commit at all — the null id, a symbolic ref to nothing, a file Git cannot parse — no fetch restores: git's own dies over it, so `dotta init` refuses it and `dotta sync` leaves it alone, each naming what is broken, and it is removed by hand before anything else. `dotta remove` needs no key and works either way. Naming a `--strength` that an existing epoch does not match is refused rather than silently ignored, and an existing valid epoch is always preserved.

### Moving a Repository an Earlier Version Encrypted

This version writes encrypted files in a new format, and its epoch names the four lanes it derives on. A repository an earlier version encrypted is refused until it is moved over once: every encrypted command stops at its epoch, which "cannot be read".

The move rewrites the repository's history. Every encrypted file in every commit is decrypted by the earlier version and encrypted again by this one, under a new epoch at the repository's own strength. Commits keep their authors, dates and messages, and the branches holding encrypted files are replaced with the epoch in one push. Afterwards this version reads every commit, the earliest included; the earlier version reads none.

Every machine then starts again from the moved repository:

```bash
dotta profile list               # with the earlier version: its profiles, each custom/ one's target
dotta key clear                  # with the earlier version: its cached key is the old epoch's
mv ~/.local/share/dotta/repo ~/.local/share/dotta/repo.before-move
dotta clone <url>                # with this version
dotta profile fetch <profile>    # each profile the clone did not enable,
dotta profile enable <profile> --target <path>    # a custom/ one with its target
dotta apply
```

Where the earlier version is gone already, its cached key is the file under `~/.cache/dotta/` named by the old epoch's fingerprint, removed by hand.

No machine syncs with the earlier version after the move: its repository still holds the history the move replaced.

## Security Properties

- **Memory-hard key derivation** — Argon2id (RFC 9106) with bounded memory and pass counts.
- **Deterministic AEAD** — Identical `(passphrase, profile, path, plaintext)` produces byte-identical ciphertext (v10), enabling Git deduplication. Git reads every encrypted file as binary: a commit's diff says only that its bytes differ, and no merge combines two versions of it.
- **Path-bound authentication** — Files are authenticated against their storage path; moving a blob to a different path causes decryption to fail.
- **Per-profile isolation** — Domain-separated subkeys derived via keyed BLAKE2b (`dot-mac\0`, `dot-prf\0`).
- **Epoch binding** — Each cipher blob header embeds an 8-byte BLAKE2b fingerprint of the repository epoch.
- **Nonce-misuse resistance** — Synthetic IV (SIV) derived from MAC over header, path, and plaintext; no random nonces to exhaust.
- **Memory isolation** — Passphrase buffers, Argon2 work areas, and key manager slots reside in dedicated anonymous mappings (`secure_alloc`) that are `mlock`ed, excluded from core dumps (`MADV_DONTDUMP`), and erased via volatile memory wipes (`secure_wipe`). Core dumps are disabled globally (`RLIMIT_CORE = 0`).
- **Fixed overhead** — Exactly 47 bytes overhead per encrypted file (15-byte authenticated header + 32-byte SIV tag).

## Limitations

- **Earlier commits.** Encrypting a file changes none of the commits made before: they still hold it in plaintext, locally and on every remote they were pushed to, so a secret that was ever pushed has to be replaced.
- **Plaintext-equality leakage.** Identical plaintexts at the same path produce identical ciphertext; Git history reveals *whether* an encrypted file changed, but not what changed.
- **Storage paths are public.** Paths are stored in plaintext in `.dotta/metadata.json` and in Git tree objects. Encryption protects file contents, not repository structure.
- **Non-ASCII path normalization.** Unicode normalization differences (NFC vs. NFD across macOS and Linux) yield different byte sequences for storage paths, resulting in SIV verification failures. If moving between OS platforms, paths should be normalized.
- **Local interactive access.** A process running with the user's UID (or root) can read keys from process memory or read the obfuscated session file from `~/.cache/dotta/`.
