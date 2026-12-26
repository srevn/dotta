# Encryption Technical Specification

## Overview

Dotta encrypts sensitive dotfiles transparently so they can be stored in a Git repository without exposing their contents. Files are encrypted at rest in Git and decrypted only when deployed to the filesystem.

**Design goals:**

- **Deterministic AEAD** — identical `(passphrase, profile, path, plaintext)` produces byte-identical ciphertext (v10). Git deduplicates, history is meaningful.
- **Path-bound authentication** — ciphertext is cryptographically tied to its storage path; a file moved to a different path cannot be decrypted.
- **Nonce-misuse resistant** — Synthetic-IV (SIV) construction; no random nonces to manage.
- **Single passphrase UX** — one passphrase covers every profile. Per-profile subkeys are derived deterministically.
- **Epoch-anchored derivation** — the repository owns all derivation inputs (salt and work factor parameters) in an immutable epoch ref; derivation is a function of `(passphrase, epoch)` alone.
- **The unlock proof** — master keys enter memory and session caches only after successfully opening repository ciphertext or being confirmed twice.
- **Session caching** — master key cached in memory and in an epoch-dedicated session file for a configurable timeout.

## Threat model

### Mitigated

- **Passive repository compromise.** An attacker who exfiltrates the Git repository (clone, disk image, backup) cannot recover plaintext without the passphrase. Brute-force resistance is bounded by Argon2id memory hardness × passphrase entropy against the repository's unique 256-bit salt.
- **Active tampering of encrypted blobs.** Modifying any byte of the magic, version, NUL, epoch fingerprint, SIV, or ciphertext fails SIV verification. The candidate plaintext is wiped before return; the error is a uniform "authentication failed" diagnostic.
- **Path confusion.** A blob encrypted for `home/.ssh/id_rsa` cannot decrypt as `home/.bashrc`. The storage path is absorbed into the SIV scope byte-for-byte.
- **Cross-profile contamination.** Per-profile subkeys are derived deterministically from `(master_key, profile_name)` under domain-separated tags; compromise of one profile's `(mac_key, prf_key)` pair leaks nothing about another's without the master key.
- **Epoch and version confusion.** The 15-byte header (`"DOTTA" || 0x0a || 0x00 || epoch_fp[8]`) is the first input absorbed into the SIV. A blob forged with a different version or relabelled to another epoch fails MAC verification. Foreign-epoch blobs are rejected up front by `keymgr_decrypt` before prompting.
- **Argon2-params tampering.** Parameters are stored in the signed repository epoch ref (`refs/dotta/epoch`), validated at load/fetch, and bound into the epoch fingerprint. Cipher blobs do not carry parameters, preventing remote-controlled DoS or parameter degradation.
- **Memory scraping and core dumps.** Sensitive buffers (passphrases, Argon2 work areas, keymgr slots) live in locked memory (`secure_alloc`) excluded from core dumps via `MADV_DONTDUMP`. Process core dumps are disabled globally (`RLIMIT_CORE = 0`).

### Not mitigated

- **Local interactive compromise.** A process running with the user's UID (or root) can read the master key from process memory while cached, or from `~/.cache/dotta/session-<epoch_fp>` in obfuscated form (see *Session cache*).
- **Weak passphrases.** Argon2id raises the per-guess wall but does not save short or dictionary-based passphrases.
- **Keyloggers, shoulder-surfing, evil-maid attacks** during passphrase entry.
- **Forensic disk imaging on a live host.** The session cache resists casual inspection and directory listing, not a forensic adversary on the host that wrote it.
- **Plaintext-length leakage.** Stream cipher; ciphertext length = plaintext length + 47-byte overhead. Padding to a fixed boundary would defeat Git deduplication and is not adopted.
- **Storage path leakage.** Paths are recorded in plaintext in `.dotta/metadata.json` and as Git tree entries. Encryption hides content, not repository structure.
- **Plaintext-equality leakage across commits.** Encryption is deterministic; identical inputs produce identical ciphertext. An attacker observing multiple commits learns *whether* an encrypted file at a given path changed, not *what* changed.

### Leakage matrix

| What leaks                            | Brute-force cost                                    | Notes                                                                                    |
|---------------------------------------|-----------------------------------------------------|------------------------------------------------------------------------------------------|
| Repo only                             | Passphrase entropy × Argon2id memory cost           | 256-bit per-repo salt in `refs/dotta/epoch` forecloses cross-installation precomputation; memory hardness is the wall against this specific repository. |
| Plaintext sizes (any leaked repo)     | N/A — leaked unconditionally                        | Stream cipher (47-byte fixed overhead); out of scope by design.                          |
| `~/.cache/dotta/session-*` + repo     | Master key recoverable without passphrase           | Session cache is obfuscation under public epoch bytes. Protection is POSIX permissions (0600) and UID checks. |

For "stolen laptop" / machine transfer exposures the response is `dotta key clear` before lending or retiring the machine, plus exclusion of `~/.cache/dotta` from any backup that already contains the repository.

## Cryptographic foundation

### Monocypher

Dotta uses [Monocypher](https://monocypher.org/), a small auditable C library implementing standard primitives:

| Operation             | Monocypher function                          | Standard                              |
|-----------------------|----------------------------------------------|---------------------------------------|
| Memory-hard KDF       | `crypto_argon2`                              | Argon2id, RFC 9106                    |
| Keyed hash / MAC      | `crypto_blake2b_keyed*`                      | BLAKE2b, RFC 7693                     |
| Stream cipher         | `crypto_chacha20_x`                          | XChaCha20 (RFC 8439 + 24-byte nonce)  |
| Constant-time compare | `crypto_verify32`                            | —                                     |
| Memory clearing       | `crypto_wipe`                                | Volatile byte stores                  |

Inside `src/crypto/` the canonical wipe primitive is `crypto_wipe`. Other layers use `secure_wipe` from `base/secure.h` (the same loop, volatile bytes through a plain pointer; removes the vendor dependency from non-crypto layers). A `buffer_t` wipes every block it lets go with the latter (`base/buffer.h`), in every layer: a decrypted file is held in one, and so is the candidate below.

### `crypto/mac` chokepoint

Every keyed-BLAKE2b call in the codebase routes through `src/crypto/mac.c`, which provides:

1. **Domain separation.** Each call is tagged with an 8-byte ASCII string absorbed into the keyed BLAKE2b state at init. Adding a new tag requires editing one file with a compile-time uniqueness check.
2. **Canonical LE64 length-prefixed framing.** `crypto_mac_absorb` unconditionally prepends `LE64(len)` to every absorbed input. Distinct sequences produce distinct absorbed byte streams even when the bytes coincide; concatenation-collision attacks are foreclosed at the framing layer.
3. **Audit chokepoint.** A CI grep enforces no direct `crypto_blake2b_keyed*` calls outside `mac.c`.

The 8-byte tag is absorbed *unframed* (fixed-length by construction); all subsequent absorptions ARE LE64-prefixed.

| Tag (`crypto_domain_t`)        | 8-byte value | Purpose                                                  |
|--------------------------------|--------------|----------------------------------------------------------|
| `CRYPTO_DOMAIN_SIV_MAC`        | `dot-mac\0`  | kdf: master + profile → mac_key                          |
| `CRYPTO_DOMAIN_SIV_PRF`        | `dot-prf\0`  | kdf: master + profile → prf_key                          |
| `CRYPTO_DOMAIN_CIPHER_SIV`     | `dot-siv\0`  | cipher: SIV over (header, path, plaintext)               |
| `CRYPTO_DOMAIN_CIPHER_KEY`     | `dot-key\0`  | cipher: keystream-seed from SIV under prf_key            |
| `CRYPTO_DOMAIN_SESSION_MAC`    | `dot-ses\0`  | session: cache MAC over the 81-byte prefix               |

## Key hierarchy

```
        User passphrase (1..1024 bytes)
                    │
                    ▼  Argon2id (RFC 9106)
                       memory, passes, lanes from repository epoch
                       lanes side by side, one thread each
                       salt = 32-byte per-repo random in `refs/dotta/epoch:salt`
        ┌────────────────────────────────────────────┐
        │              Master key (32 B)             │
        │    Held as unlock proof in keymgr slot     │
        │    and on-disk epoch session cache         │
        └────────────────────────────────────────────┘
                    │
        ┌───────────┴───────────┐
        ▼                       ▼
  crypto_mac_oneshot        crypto_mac_oneshot
  (master, SIV_MAC,         (master, SIV_PRF,
   profile_name)             profile_name)
        │                       │
        ▼                       ▼
   mac_key (32 B)           prf_key (32 B)
        │                       │
        └───────────┬───────────┘
                    ▼  Consumed by cipher_encrypt / cipher_decrypt
                       for one operation, then wiped before return.
```

**Two derivation tiers**:
1. **Passphrase + Epoch → Master Key**: Argon2id executed once per authenticated run (or restored from the session cache). Memory hardness bounds attacker guessing.
2. **Master Key + Profile Name → Subkeys**: Domain-separated keyed-BLAKE2b calls (`dot-mac\0` and `dot-prf\0`). Performed on demand per operation; the cipher module never sees the master key or the profile name.

| Step                                       | Module       | Primitive                         | Cost (warm) |
|--------------------------------------------|--------------|-----------------------------------|-------------|
| passphrase + epoch → master                | `kdf.c`      | `crypto_argon2`                   | 0 (cached)  |
| master + profile → mac_key                 | `kdf.c`      | `crypto_mac_oneshot`              | µs          |
| master + profile → prf_key                 | `kdf.c`      | `crypto_mac_oneshot`              | µs          |
| (mac_key, header, path, plaintext) → SIV   | `cipher.c`   | `crypto_mac_*` (incremental)      | bandwidth   |
| (prf_key, SIV) → keystream seed            | `cipher.c`   | `crypto_mac_oneshot`              | µs          |
| (seed, SIV[0..24], plaintext) → ciphertext | `cipher.c`   | `crypto_chacha20_x`               | bandwidth   |

### Argon2id parameters

| Preset      | memory     | passes | lanes | Wall-clock target | memory × passes |
|-------------|------------|--------|-------|-------------------|-----------------|
| `fast`      |    64 MiB  |    3   |   4   | ~85 ms            | 192 MiB·passes  |
| `balanced`  |   256 MiB  |    3   |   4   | ~0.3 s            | 768 MiB·passes  |
| `paranoid`  |  1024 MiB  |    4   |   4   | ~1.2 s            |   4 GiB·passes  |

Every preset computes four lanes, RFC 9106 §4's "Select p=4 lanes", and `fast` is exactly its second recommended option. `kdf_master_key` computes each slice's lanes side by side — lane 0 on the caller, each other on a thread joined at the slice's end (`kdf_slice`), a lane whose thread will not start computed on the caller — so a derivation takes about one lane's time (the targets: a cold unlock on an i9-10900K desktop). `memory × passes` stays the memory-hardness metric; at the same memory and passes, four lanes let a guess finish up to four times sooner for the defender and for an attacker with cores to spare alike, the time-area product of RFC 9106 §7.2.

**Parameter bounds** (enforced by `kdf_validate_params` at `epoch_load` and `epoch_adopt`):
- `memory` ∈ [8, 4096], in MiB. The 8 MiB floor is dotta's minimum operational security bound; the 4096 MiB ceiling is an allocation limit defending against hostile refs.
- `passes` ∈ [1, 20].
- `lanes` ∈ [1, 16]. The 16 ceiling bounds the threads a slice starts, 15.

Parameters do not travel in individual blob headers. They are owned strictly by the repository epoch, preventing attackers from forcing parameter degradation on arbitrary files.

### The Repository Epoch

The derivation parameters and salt constitute an immutable **epoch** stored at `refs/dotta/epoch`.

```
refs/dotta/epoch
  └── commit ("Initialize repository epoch")
        └── tree
              ├── salt   (32 bytes — random salt from OS CSPRNG)
              └── params (4 bytes — LE16 memory ‖ passes ‖ lanes)
```

The epoch structure guarantees that every input to key derivation except the passphrase itself has a single, immutable owner:
- **`salt`** (32 bytes): Ensures that every repository presents a unique attack surface. Precomputation built against one repository cannot be reused against another.
- **`params`** (4 bytes): Serialized via `kdf_params_store` (LE16 memory in MiB, then the pass count, then the lanes).
- **`fingerprint`** (8 bytes): Computed as BLAKE2b-8 over `salt ‖ params` (36 bytes). The fingerprint is public identity material embedded in every cipher blob header, allowing key-free readers (such as the ciphertext census or `keymgr_decrypt`'s preflight check) to determine whether a blob belongs to the current repository without prompting for a passphrase.

| Operation                       | Where                                          |
|---------------------------------|------------------------------------------------|
| Minted                          | `dotta init --strength <preset>` via `epoch_init` |
| Loaded & Validated              | `main.c::open_run` via `epoch_load` |
| Adopted & Reconciled            | `dotta clone` and `dotta sync` via `epoch_resolve` / `epoch_adopt`, over the command's one fetch |
| Inspected (raw)                 | `dotta git show refs/dotta/epoch:salt`, `dotta git show refs/dotta/epoch:params` |
| Inspected (CLI)                 | `dotta key status -v` (prints MiB, passes, lanes, and preset name) |

`epoch_init` reads the ref's id once and judges the commit at it, as the reconcile does. A commit that yields no epoch over a clean census is deleted from that id — a ref another writer moved since is refused — and re-minted, and `dotta init` says it repaired one; over any ciphertext it is refused, the restore named. A ref no read reaches — at the null id, a symbolic ref to nothing, a file Git cannot parse — has no id to judge or to delete from, and is refused before any census, naming what is broken and no restore: git's own fetch dies over such a ref, and neither git nor dotta makes one.

### Sync reconcile

`epoch_resolve` is a pure fact-finder: it reads the remote's epoch off the advertisement the command's session already listed (`sys/remote.h`) and compares **commit OIDs** — no connection of its own, zero object transfer. The epoch only ever propagates by an adopt, which installs the exact remote commit, so a converged local ref shares the remote's OID byte-for-byte. Two independently minted epochs hold different random bytes in different commits, hence different OIDs. Sync reconciles after its one fetch, which asks for the epoch's ref whenever the remote advertises it — free where the two agree — and before any profile acts: the census walks local branches, which the fetch leaves and a pull moves.

| Verdict | Condition | `cmd_sync` does |
|---|---|---|
| `EQUAL` | same OID | nothing |
| `ESTABLISH` | remote has none, the local ref yields an epoch | push the ref, as a create: refused where another machine established one since |
| `NO_LOCAL_EPOCH` | remote has none, the local ref yields none | nothing to publish |
| `ADOPT` | divergent, and nothing here depends on the bytes at the local ref | adopt the remote's |
| `CONFLICT` | divergent, the local epoch keys reachable ciphertext | warn; plaintext profiles still sync |
| `DAMAGED` | divergent, the local ref yields no epoch over ciphertext it may key | warn with the restore remedy; no git op |

`EQUAL` is that OID comparison and nothing more, not a claim that the epoch can be read: a repository whose epoch objects are gone still names the remote's commit, so sync has nothing to reconcile while every command that must *read* the epoch fails at dispatch.

The census walks the **full history** of every local branch, not just the heads — `dotta show` and `dotta revert` open blobs at any `@commit`, so history-reachable ciphertext pins the epoch exactly as head ciphertext does. What it is asked depends on what the local ref yields, because the question is about the **bytes at the ref**, not about the epoch derived from them:

- **The ref yields an epoch.** Attribution is by fingerprint: only ciphertext that epoch keys argues against replacing it; foreign-keyed blobs (pulled from a remote under its own epoch) argue *for* converging. Found → `CONFLICT`, clean → `ADOPT`.
- **The ref stands and yields no epoch.** Its salt blob may be intact and may be the only copy of what keys this repository — but with the parameters unreadable no fingerprint can be matched against anything, so the census asks for *any* ciphertext, any fingerprint, any version. Found → `DAMAGED`, clean → `ADOPT`. This is the same census `epoch_init` runs over the identical state, and on the found side it reaches the same verdict and prints the same remedy: restore the ref, do not replace it.
- **The ref is absent.** No census: the bytes are already gone, so nothing this verdict licenses can make it worse, and the remote's epoch may be exactly the root that keys whatever is here. → `ADOPT`. (`epoch_init` *does* census this state, because a mint introduces a **new** root that would orphan the ciphertext, where an adopt installs the remote's.)

Three routes reach one `ADOPT`, and the line `cmd_sync` prints for it names the act, never the census: only the third route ran a census it could attribute, so a success claiming "no local ciphertext depended on the replaced one" would describe work the other two did not do.

The census **fails closed by returning**: one that cannot finish — a branch listing that cannot be this repository's, a history that will not walk, an unattributable format version — is an error, never a verdict. It is one of the two errors `epoch_resolve` produces beyond a NULL argument, the other the local ref that would not read. Sync renders either's cause under a line of its own and continues; no git op runs. A remote that cannot be reached never reaches the verdict: the command's session fails at its open, the run's error.

The epoch is internal, and sync's output treats it that way: four of the six verdicts are a verbose line or nothing, and the two that speak at normal verbosity are the two the user must act on — `CONFLICT` and `DAMAGED` — each one line of finding and one of remedy.

Two ways the walk could report an absence it had not proved are closed. A revwalk that ends on an unreadable object returns that error instead of reading as a finished history. And the branch listing it walks is complete or an error at its producer (`sys/gitops.h`): libgit2's filesystem refdb *skips* a loose ref it cannot open or parse rather than reporting it and reads an unreadable `refs/heads` as empty, so every listing reads the loose store itself after the enumeration and looks up each ref file — the refusal is Git's own for the ref, or the walk's for the directory. The census inherits the guarantee and holds no proof of its own.

The acquisition is transactional: obtain, prove, install. The remote's advertisement names a commit; the command's one fetch, which names the epoch's ref, downloads its objects on the connection that listed it and stores no ref for them; `epoch_adopt` validates both blobs at that commit, and only then points `refs/dotta/epoch` at it — from the census's read: the local ref is replaced only where it still names the id the verdict judged, or stands nowhere where none stood, so a ref another writer moved, deleted or made since is refused and left as that writer left it. A malformed epoch returns `ERR_CRYPTO` with the local ref untouched — there is nothing to roll back, because a corrupt remote epoch never stood there to be mistaken for canonical later.

## SIV construction (cipher format v10)

Implemented in `src/crypto/cipher.c`. SIV deterministic AEAD in the spirit of RFC 5297, built from BLAKE2b (MAC) and XChaCha20 (keystream).

### Encryption

Inputs: `(plaintext, mac_key, prf_key, storage_path, epoch_fp)`.

1. **Build the 15-byte authenticated header:**
   ```
   bytes [0..5)   = "DOTTA"
   byte   [5]     = CIPHER_VERSION (0x0a)
   byte   [6]     = 0x00
   bytes [7..15)  = epoch_fp (BLAKE2b-8 over epoch's 36 bytes)
   ```

2. **Compute the synthetic IV** (32 bytes) over `(header, path, plaintext)`:
   ```
   crypto_mac_init(ctx, mac_key, CRYPTO_DOMAIN_CIPHER_SIV);
   crypto_mac_absorb(ctx, header, 15);                     /* LE64-prefixed */
   crypto_mac_absorb(ctx, storage_path, path_len);         /* LE64-prefixed */
   crypto_mac_absorb(ctx, plaintext, plaintext_len);       /* LE64-prefixed */
   crypto_mac_final(ctx, siv);
   ```

3. **Derive the keystream seed** from the SIV under `prf_key`:
   ```
   seed = crypto_mac_oneshot(prf_key, CRYPTO_DOMAIN_CIPHER_KEY, siv, 32);
   ```
   Keying the seed with `prf_key` keeps the keystream secret; the SIV tag alone is public.

4. **Encrypt** with XChaCha20:
   ```
   crypto_chacha20_x(ciphertext, plaintext, plaintext_len,
                     /*key=*/seed, /*nonce=*/siv[0..24], /*ctr=*/0);
   ```
   Monocypher reads exactly 24 bytes from the nonce pointer; the trailing 8 bytes of the 32-byte SIV serve as additional MAC tag width.

5. **Assemble** `[ header(15) | SIV(32) | ciphertext(N) ]`.

### Decryption

1. **Header parse** via `cipher_read_header`: validates length (≥ 15), magic `"DOTTA"`, and version `0x0a`; extracts `epoch_fp`.
2. **Epoch check**: `keymgr_decrypt` verifies `epoch_fp` matches the repository's epoch fingerprint. A mismatch returns `ERR_CRYPTO("Encrypted under a different repository epoch...")` immediately, without prompting for a passphrase.
3. **Derive `seed`** from `(prf_key, stored_siv)` under `CIPHER_KEY`.
4. **Decrypt**: `candidate = ciphertext_body XOR XChaCha20(seed, siv[0..24], 0)`.
5. **Recompute SIV** over `(header || storage_path || candidate)` under `mac_key`.
6. **Constant-time compare** via `crypto_verify32`. On match, transfer the candidate to caller. On mismatch, wipe candidate and return `ERR_CRYPTO("Authentication failed (wrong passphrase, tampered ciphertext, or path mismatch)")`. The candidate is never surfaced.

In SIV, the IV authenticates the plaintext; verification cannot happen before recovery. The candidate is held in a wiped buffer just long enough to verify.

### Determinism rationale

Standard AEAD modes (AES-GCM, ChaCha20-Poly1305) require a unique nonce per encryption and produce different ciphertext on every call. Dotta needs deterministic ciphertext for:

- **Git deduplication.** Identical plaintexts share Git storage.
- **Idempotency.** Re-running `dotta add` or `dotta update` on an unchanged file produces no diff.
- **Diffability.** Only files whose plaintexts actually changed appear in Git diffs of the encrypted tree.

SIV provides the same security as a nonce-based AEAD when nonces are unique and stays robust ("nonce-misuse resistant") under repeated plaintexts at the same path. Different plaintexts at the same `(mac_key, path, header)` yield different SIVs and different keystreams; many-time-pad leakage is structurally impossible.

### Why not ChaCha20-Poly1305

- Poly1305's 128-bit tag gives a 64-bit collision boundary, marginal for long-term Git storage.
- Poly1305-based AEAD is **not key-committing**: two distinct keys can decrypt the same ciphertext to different plaintexts without failing the tag (the "invisible salamander" attack). ETM-SIV with BLAKE2b's 256-bit collision resistance provides key commitment unconditionally.

### Cipher input bounds

- **Storage path:** at most 4096 bytes (excluding NUL).
- **Plaintext / ciphertext body:** at most `CIPHER_MAX_CONTENT = 100 MiB`. Defends against runaway allocations.

## File formats

### Encrypted blob (`CIPHER_VERSION = 0x0a`)

```
┌─────────┬────────────────────────────────────────┬─────────┬──────────────────┐
│ offset  │ field                                  │ size    │ encoding         │
├─────────┼────────────────────────────────────────┼─────────┼──────────────────┤
│      0  │ magic                                  │   5 B   │ ASCII "DOTTA"    │
│      5  │ version                                │   1 B   │ 0x0a             │
│      6  │ NUL                                    │   1 B   │ 0x00             │
│      7  │ epoch_fingerprint                      │   8 B   │ BLAKE2b-8        │
│     15  │ SIV / MAC tag                          │  32 B   │ BLAKE2b keyed    │
│     47  │ ciphertext                             │   N B   │ XChaCha20 ⊕ pt   │
└─────────┴────────────────────────────────────────┴─────────┴──────────────────┘

Total: 47 + N bytes overhead.
```

The 15-byte header is the first input absorbed into the SIV scope. Any tampering with magic, version, NUL, or epoch fingerprint fails MAC verification. The NUL is for Git, which reads a blob holding one in its first 8,000 bytes as binary: past the version a seal's bytes are uniform and would hold one only by chance, so the fixed NUL makes every seal binary — a patch says only that a sealed file changed, and no merge composes two seals.

### Encryption detection

`content_classify_bytes` (in `infra/content.c`) inspects the 6-byte detection window and returns one of three verdicts:

| First 5 bytes | Version byte         | Verdict                       |
|---------------|----------------------|-------------------------------|
| `"DOTTA"`     | `0x0a`               | `CONTENT_ENCRYPTED`           |
| `"DOTTA"`     | other                | `CONTENT_UNSUPPORTED_VERSION` |
| anything else | n/a                  | `CONTENT_PLAINTEXT`           |
| `< 6 bytes`   | n/a                  | `CONTENT_PLAINTEXT`           |

Bytes are the single authoritative source for "is this blob encrypted?":

- `CONTENT_PLAINTEXT` → copy bytes through to the filesystem.
- `CONTENT_ENCRYPTED` → decrypt via `keymgr_decrypt`.
- `CONTENT_UNSUPPORTED_VERSION` → `ERR_CRYPTO` with a version-skew diagnostic citing the unrecognized version byte; prevents deploying unrecognized ciphertext verbatim to the filesystem.

That authority is the **read path's**, and it is not the only question asked about a blob. Where the answer is a decision or a key — which route a read takes, which blobs a rotation must not orphan — the bytes answer, and nothing else may. Where the answer is a screen or a schedule, the branch's own claim sheet answers instead: `dotta list -v`'s `[E]` mark and the size beside it, `dotta show`'s `(encrypted)` annotation, and which blobs `dotta export` decrypts before its first write. Those readers open no content blob at all, because a packed object has no partial read and asking six bytes costs the whole file. What makes the sheet trustworthy there is the store refusal below, and a sheet written by hand to lie costs a glyph, a number, or the moment a passphrase prompt appears — never a byte, a secret, or a key.

When `add` or `update` stores a file again, it keeps the file encrypted if the profile has it encrypted: `.dotta/metadata.json` marks it `encrypted`, or its committed bytes are ciphertext. If the two disagree, dotta can't tell which was meant, so it keeps the file encrypted. A file marked `encrypted` by hand is treated like any other encrypted file: it's encrypted the next time it's committed, `--no-encrypt` is refused for it, and with encryption turned off, committing it stops with an error. Removing the path and adding it again starts it over.

### Store refusal and write-time invariant

Plaintext files of six bytes or more that open with the magic's five, `"DOTTA"`, cannot be stored as plaintext, whatever byte follows: a version byte this build reads makes them `CONTENT_ENCRYPTED`, any other `CONTENT_UNSUPPORTED_VERSION`, and either way every reader would take them for ciphertext. `content_capture_file` refuses them with `ERR_VALIDATION`:
```
Cannot capture '%s' as plaintext: its first bytes are dotta's cipher magic, so every reader would take it for ciphertext; add it with --encrypt, or change them
```
This write-boundary invariant guarantees that any blob written as plaintext will never be misclassified as ciphertext upon subsequent reads.

The record's base (`path_records.base_oid` in the state DB) carries no encryption flag: a load compares a copy against its base through `content_compare_blob_to_disk`, which classifies the base blob's bytes directly.

### Session cache (`SESSION_VERSION = 0x04`)

The cache file is named by the epoch, and is therefore the epoch's rather than any one checkout's:

```
~/.cache/dotta/session-<epoch fingerprint, 16 hex>
```

```
┌─────────┬────────────────────────────────────────┬─────────┬──────────────────┐
│ offset  │ field                                  │ size    │ encoding         │
├─────────┼────────────────────────────────────────┼─────────┼──────────────────┤
│      0  │ magic                                  │   8 B   │ ASCII "DOTTASES" │
│      8  │ version                                │   1 B   │ 0x04             │
│      9  │ created_at                             │   8 B   │ LE64 Unix sec    │
│     17  │ expires_at                             │   8 B   │ LE64 Unix sec    │
│     25  │ nonce                                  │  24 B   │ entropy_fill     │
│     49  │ obfuscated_key                         │  32 B   │ master ⊕ stream  │
│     81  │ mac                                    │  32 B   │ keyed BLAKE2b    │
└─────────┴────────────────────────────────────────┴─────────┴──────────────────┘

Total: 113 bytes. All multi-byte integers are little-endian.
```

`expires_at = 0` indicates the cache never expires (`session_timeout = -1`).

#### Cache-key derivation

```
cache_key = BLAKE2b(salt || params, out_size = 32)
```

Unkeyed BLAKE2b over the 36 bytes of the repository's epoch. The derivation uses only public epoch bytes.

#### Obfuscation keystream

```
obfuscated_key[i] = master_key[i] XOR XChaCha20(cache_key, nonce, ctr=0)[i]
```

The 24-byte `nonce` is drawn from the OS CSPRNG (`entropy_fill`) per save.

This construction is **obfuscation, not encryption**: anyone with read access to the cache file and the public repository epoch can recompute `cache_key` and recover `master_key`. The file is protected by POSIX filesystem permissions (`0600`) and verification that the file descriptor is owned by the invoking user's UID.

#### MAC

```
mac = crypto_mac_oneshot(cache_key, CRYPTO_DOMAIN_SESSION_MAC,
                         /*data=*/&cache[0..81], /*data_len=*/81);
```

The MAC covers bytes `[0..81)` under domain `CRYPTO_DOMAIN_SESSION_MAC`. It detects file corruption or tampering. Because the file name and MAC key are both bound to the epoch, a file is only ever read under the epoch that named it: repositories with distinct epochs never contest a file, and checkouts sharing an epoch share the one master it caches. Sync's `ADOPT` therefore leaves the old epoch's file in place — it belongs to that epoch, not to the checkout that has just stopped holding it. Verification is constant-time via `crypto_verify32`.

## Encryption workflow

### `dotta add ... --encrypt`

```
1. User: dotta add -p myprofile ~/.ssh/id_rsa --encrypt

2. Policy decision (core/policy.c):
   - Priority: --encrypt > --no-encrypt > already encrypted in the profile
               > auto-encrypt patterns > default plaintext.

3. Read plaintext from filesystem.
   - Whatever its first bytes: sealed, a plaintext opening with "DOTTA" is
     content like any other (the store refusal above is a plaintext store's).

4. Encrypt (crypto/keymgr → crypto/cipher):
   - keymgr resolves master_key under the repository's epoch.
   - If cold, keymgr verifies the fresh master against a witness in the repository
     (or confirms twice if repository has no ciphertext).
   - kdf_siv_subkeys: master_key + profile → mac_key, prf_key.
   - cipher_encrypt: builds 15-byte header (including epoch_fp), computes SIV,
     derives keystream seed, XChaCha20 → ciphertext.
   - mac_key and prf_key are wiped from the stack immediately.

5. Store in Git:
   - Create blob from ciphertext, update tree in profile branch.

6. Metadata (core/metadata.c):
   - Record encrypted=true and mode in .dotta/metadata.json.
   - Commit metadata.json to profile branch.
```

### `dotta apply`

```
1. User: dotta apply

2. Load workspace (manifest + per-profile metadata).

3. For each managed file (infra/content.c):
   - Read blob from Git tree.
   - Classify via content_classify_bytes.

   IF CONTENT_ENCRYPTED:
     - cipher_read_header validates header and extracts epoch_fp.
     - keymgr_decrypt verifies epoch_fp matches repository epoch.
     - keymgr resolves master_key with this blob as the witness in hand.
     - kdf_siv_subkeys → mac_key, prf_key.
     - cipher_decrypt: derives seed, XChaCha20, recomputes SIV,
                       constant-time compare; returns plaintext on match,
                       wipes candidate on mismatch.
     - Subkeys wiped on every exit path.

   IF CONTENT_PLAINTEXT:
     - Use blob content directly.

   IF CONTENT_UNSUPPORTED_VERSION:
     - Surface ERR_CRYPTO with a version diagnostic. Ciphertext is never
       written verbatim to the filesystem.

4. Deploy:
   - Copy plaintext to target path.
   - Restore mode and ownership from metadata (the recorded owner, or the user
     running dotta where none is recorded).
   - Update the record.
```

## Auto-encryption policy

Implemented in `src/core/policy.c`. It decides from the configuration, the command's flags, and whether the profile already holds the file encrypted — no cryptography involved.

### Configuration

```toml
[encryption]
enabled = true
auto_encrypt = [
    ".ssh/id_*",
    "*.key",
    ".gnupg/*",
]
```

Patterns compile once into a `gitignore_ruleset_t` at `config_load` — whether or not encryption is enabled, so a bad entry refuses the load either way — and live on the config handle (`config->auto_encrypt_ruleset`). Per-file matching runs in `encryption_policy_matches_auto_patterns`, which reads the list only when encryption is enabled, and strips the storage prefix (`home/`, `root/`, `custom/`) before evaluation so users can write `.ssh/id_*` rather than `home/.ssh/id_*`.

The grammar is gitignore's — `!` negation, directory-only patterns, anchoring, and `**` recursive globs (via `base/gitignore`) — but the program is *selection*, not exclusion: the last rule that reaches the path decides, where a rule reaches a path when it matches the path itself or any directory above it. A `!` stands wherever the user put it and nothing is final, so `[".ssh/", "!.ssh/*.pub"]` leaves the public keys plaintext while `["!.ssh/*.pub", ".ssh/"]` does not. `.dottaignore` reads the other program (an excluded directory is final), and `base/gitignore.h` states both.

A file already stored encrypted stays encrypted when the patterns change (priority 3).

### Decision priority

`encryption_policy_should_encrypt`:

1. **Explicit `--encrypt`** on the command line.
2. **Explicit `--no-encrypt`** on the command line — refused for a file the profile already holds encrypted.
3. **Already encrypted.** A file the profile already holds encrypted stays encrypted on later `add` and `update` runs, so *add → modify → update* doesn't quietly drop encryption.
4. **Auto-encrypt patterns**.
5. **Default plaintext.**

Priorities 1 and 3 apply even with encryption turned off: rather than quietly storing such a file as plaintext, dotta stops with an error saying encryption is disabled.

## Key management

Implemented in `src/crypto/keymgr.c`.

### The Unlock Proof

The key manager is structured as **the repository's unlock proof**, not a passive derivation cache.

```c
struct keymgr {
    kdf_epoch_t    epoch;
    uint8_t        epoch_fp[KDF_EPOCH_FP_SIZE];
    int32_t        session_timeout;
    keymgr_reach_t reach;

    /* The slot: process memo of one verified master, and the binding of the
     * witness it opened (both strings NULL when the master came from a cache
     * or was taken as given). */
    bool           has_key;
    uint8_t        master_key[KDF_KEY_SIZE];
    time_t         expires_at;
    char          *witness_profile;
    char          *witness_path;

    /* The standing refusal: the code and the top line of the ladder's first
     * refusal, re-issued by every resolve after. A NULL line means none
     * stands. */
    struct { error_code_t code; char *line; } refusal;

    /* The witness source, and the repository token handed back to it. */
    keymgr_witness_source_fn source;
    struct git_repository   *repo;
};
```

The key manager struct lives in its own `secure_alloc` mapping (anonymous `mmap`, `mlock`ed, dump-excluded).

Every master this module holds lives in exactly one of two carriers, each with one verb that fills it and one that empties it: the slot above (`install_slot` / `evict_slot`), and a `keymgr_proof_t` — a fresh master with the binding of whatever it opened — filled by `kdf_master_key` or `session_load` plus `bind_proof`, emptied by `wipe_proof`, or consumed by `install_slot`. There is no third buffer: subkeys are derived from the slot in place, and a witness trial's two subkeys are per-call intermediates wiped where they stand.

### The Witness

A fresh master (derived from a passphrase just obtained) is kept only after it has opened a **witness**: one ciphertext with the binding it was sealed under:

```c
typedef struct keymgr_witness {
    const uint8_t *ciphertext;   /* the blob, whole */
    size_t         len;
    const char    *profile;      /* the branch it is sealed under */
    const char    *storage_path; /* the tree path bound into its SIV */
} keymgr_witness_t;
```

Two sources, in order:
1. **The blob in hand**: For a decrypt, the very blob the caller requested. A cold decrypt verifies on its own row.
2. **The witness source**: `infra/epoch::epoch_find_ciphertext` presents every ciphertext of this epoch the repository holds — walking every local branch and its full Git history, **heads first** — to a predicate of the keymgr until one opens. One object at two paths or under two branches is presented under each candidate binding. Blobs belonging to other epochs or unsupported cipher versions are skipped.

A master that opens nothing is wiped and never kept. Tampered or relocated blobs cost nothing but their own row — the witness walk moves on.

### Core Invariants

1. **Verified before kept**: A fresh master key is never stored in the in-memory slot or session file until it has opened a witness (or, in an empty repository with no ciphertext, confirmed twice or supplied via `DOTTA_ENCRYPTION_PASSPHRASE`).
2. **Failure does not evict**: A cached master that fails to decrypt a blob stays cached. Tampered or corrupted blobs do not cost the user a verified key; the row is reported as `[unverified]`.
3. **Refusal stands for the process**: If passphrase acquisition fails (no passphrase in reach, prompt aborted, a passphrase that opens nothing, or 3 wrong attempts at a TTY), the code and the top line of that refusal are recorded on `km->refusal`. The asker that met it receives the error itself, causes and all — the chain describes an event that happened once — while every later resolve re-issues the recorded line, which is the one sentence true of the whole run. The refusal therefore names no row: `infra/content` wraps it with the path of the row that asked, and what varies in its wording is only how much there was to open, since against a single ciphertext a miss is undecidable. `dotta key set` clears a standing refusal; `dotta key clear` does not.

### Command Reach (`keymgr_reach_t`)

Commands declare how far keymgr may reach:
- `KEYMGR_REACH_CACHED`: Used by reporting commands (`status`, `key status`, `key clear`). Reads only the in-memory slot and on-disk session file. Returns `ERR_LOCKED` immediately on a cold cache without prompting or reading environment variables.
- `KEYMGR_REACH_OBTAIN`: Used by content commands (`apply`, `add`, `update`, `diff`, `show`, `export`, `revert`, `key set`). Permitted to read `DOTTA_ENCRYPTION_PASSPHRASE` and prompt interactively.

### Fault Classification (`core/workspace.h`)

Failed looks in divergence analysis are classified into three fault classes based on the root error code:

| Fault | Root code | CLI Tag | Remedy |
|---|---|---|---|
| `WORKSPACE_FAULT_LOCKED` | `ERR_LOCKED` | `[locked]` | Run `dotta key set` |
| `WORKSPACE_FAULT_UNREADABLE` | `ERR_PERMISSION` | `[unreadable]` | Run under `sudo`, which may lift it |
| `WORKSPACE_FAULT_UNVERIFIED` | anything else | `[unverified]` | Inspect with `dotta show <path>` |

The workspace item holds only the enum (`item->fault`). Display printers generate concise, consistent status lines and legends without borrowing error strings across architectural layers.

### Master-key resolution ladder

`resolve_master(km, in_hand)`, in cost order — `in_hand` is the blob a decrypt was asked for, or NULL for an encrypt and for `key set`:

1. **The slot**: if `km->has_key`, return (O(1)). The slot is read first, so a master that arrived *after* the ladder refused — one another process wrote and `keymgr_cached`'s probe installed — wins over an answer that is no longer true.
2. **The standing refusal**: if one stands, re-issue its line and stop. It sits above the file because it can only stand once the file tier has already been asked and missed, so N encrypted rows under a cold run cost one probe and one prompt, not N.
3. **The file tier** (`warm_from_file`): when `session_timeout != 0`, `session_load` under this epoch. Every miss is silent — absent, expired, MAC mismatch (the loader unlinks it), a transient I/O failure (it does not) — and a hit installs the slot with the file's recorded `expires_at`.
4. **`obtain`** — the ladder's user half, and the only step that can record a refusal:
   - **Reach gate**: `KEYMGR_REACH_CACHED` stops here with `ERR_LOCKED` ("No passphrase is cached, and this command does not ask for one").
   - **Environment**: `DOTTA_ENCRYPTION_PASSPHRASE`, derived and checked against the witnesses. One attempt, no retry — an explicit variable is the automation's own assertion.
   - **Prompt**: the shape is the repository's. A witness in reach means verify (`prompt_and_verify`); none means confirm by typing twice (`prompt_and_confirm`). Up to `KEYMGR_ATTEMPTS` rounds at a terminal, one over a pipe, and a miss of any kind spends a round.
5. **`keep`**: the verified proof enters the slot, and the session file when the tier is on. A save that fails unlinks the file so it never lies; it is silent inside an operation and returned by `keymgr_set`, whose job the file is.

Verification of a fresh master is `derive_and_check`: Argon2 under the epoch, then the witnesses in order — `in_hand` first, then whatever the source presents — until one opens. Nothing shown to it at all means nothing can refuse it, and it is taken as given.

### Session-cache load validation

`session_load` validates in this order:

1. `open(O_NOFOLLOW)` followed by `fstat` against the opened fd (closes TOCTOU windows).
2. Regular file, mode exactly `0600`, owned by invoker UID (`identity()->uid`).
3. File size exactly 113 bytes.
4. Magic `"DOTTASES"` and version `0x04`.
5. Recompute `cache_key = BLAKE2b(salt || params)`.
6. Verify MAC over bytes `[0..81)` via `crypto_verify32` constant-time compare.
7. Expiry against wall-clock (if `expires_at != 0`).
8. Deobfuscate `master_key` into caller's buffer.

On file corruption or expiry, the file is unlinked.

### Content cache

`infra/content.c` caches decrypted plaintexts for the lifetime of one command:
- Keyed by the binding refspec and the entry's filemode: `profile:storage_path@blob_oid_hex:mode`, the mode at a filemode's six octal digits.
- Prevents redundant decryptions of the same file while preserving path-binding guarantees.
- Plaintext buffers are zeroed with `crypto_wipe` before deallocation.

## Memory protection

Memory protection for secret-bearing data is implemented across `base/secure.c` and `sys/identity.c`:

- **Dedicated locked mappings (`secure_alloc` / `secure_free`)**: Every secret that outlives a function call resides in its own anonymous, page-aligned `mmap` mapping:
  - The `keymgr` struct and its internal master key slot.
  - Passphrase buffers allocated during prompt or environment acquisition (`sys/passphrase.c`).
  - The Argon2id work area (`memory << 20` bytes) allocated during derivation.
- **Locking against paging**: Mappings are locked into RAM via `mlock(2)`. If memory locking fails (e.g. due to restrictive `RLIMIT_MEMLOCK`), dotta logs a single advisory and proceeds.
- **Dump exclusion**: Where supported by the OS (Linux), mappings are tagged with `madvise(MADV_DONTDUMP)` to prevent inclusion in core dumps.
- **Core dump disablement**: `identity_init` sets `RLIMIT_CORE` to 0 via `setrlimit(2)` at process startup. `PR_SET_DUMPABLE` was explicitly declined to preserve user debugging (`ptrace`, `gdb`, `lldb`).
- **Memory scrubbing**: Mappings are wiped via volatile loops (`secure_wipe`) before `munlock` and `munmap`. Stack copies of ephemeral subkeys (`mac_key`, `prf_key`, keystream seed, candidate plaintext) are scrubbed via `crypto_wipe` immediately upon completion.

## Configuration reference

```toml
[encryption]

# Enable encryption support. Default: false (opt-in).
enabled = false

# Master-key session cache lifetime (seconds).
#   0    : process memory only (never written to disk; next process prompts again)
#   -1   : never expire
#   N>0  : seconds before expiry
# Default: 3600 (1 hour).
session_timeout = 3600

# Auto-encrypt patterns (gitignore-style).
auto_encrypt = [
    ".ssh/id_*",
    ".ssh/*.pem",
    ".gnupg/*",
    "*.key",
    ".aws/credentials",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".config/gh/hosts.yml",
]
```

Cryptographic derivation parameters (`memory` and `passes`) are **not** configured here; they belong to the repository epoch and are minted once via `dotta init --strength <fast|balanced|paranoid>`.

### Validation

Validation is performed at the boundary where parameters enter the system:

| Field | Location | Rule | Error |
|---|---|---|---|
| `session_timeout` | Config load | `-1`, `0`, or `1..INT32_MAX` | `ERR_INVALID_ARG` |
| `auto_encrypt[i]` | Config load, enabled or not | A string with no NUL, making one gitignore rule | `ERR_INVALID_ARG` (the value), `ERR_VALIDATION` (the rule) |
| `epoch.params.memory` | `epoch_load` / `epoch_adopt` | `8..4096` | `ERR_CRYPTO` |
| `epoch.params.passes` | `epoch_load` / `epoch_adopt` | `1..20` | `ERR_CRYPTO` |
| `epoch.params.lanes` | `epoch_load` / `epoch_adopt` | `1..16` | `ERR_CRYPTO` |

### Hardcoded constants

| Constant | Value | Rationale |
|---|---|---|
| KDF Algorithm | Argon2id | RFC 9106; memory-hard primitive in Monocypher |
| Epoch salt size | 32 bytes (256 bits) | Matches codebase key buffer width (`KDF_KEY_SIZE`) |
| Epoch params size | 4 bytes | LE16 memory ‖ passes ‖ lanes |
| Epoch fingerprint | 8 bytes (64 bits) | BLAKE2b-8 over 36 bytes of salt ‖ params |
| Cipher version | `0x0a` | Authenticated in header |
| Cipher header size | 15 bytes | `"DOTTA"` (5) + version (1) + NUL (1) + epoch_fp (8) |
| Cipher MAC tag size | 32 bytes | BLAKE2b keyed output; 256-bit collision boundary |
| Cipher overhead | 47 bytes | 15-byte header + 32-byte SIV tag |
| Session file version | `0x04` | Dedicated per-epoch cache file |
| Session file size | 113 bytes | Includes created_at, expires_at, nonce, obfuscated key, MAC |

## Security analysis

### Cryptographic primitives

- **Argon2id** — RFC 9106, memory-hard password-based key derivation.
- **BLAKE2b** — RFC 7693, used keyed for MAC/subkeys and unkeyed for epoch fingerprints and session cache keys.
- **XChaCha20** — RFC 8439 ChaCha20 with 24-byte extended nonce; stream cipher for blob encryption and cache obfuscation.
- **SIV pattern** — Synthetic Initialization Vector construction providing deterministic AEAD and nonce-misuse resistance.

### Key invariants

- **Determinism**: Identical `(passphrase, profile, path, plaintext)` produces byte-identical ciphertext under a given repository epoch.
- **Unlock proof**: Keys enter cache structures only after verifying against repository ciphertext or being confirmed twice.
- **Isolated subkeys**: The cipher module never handles the master key; operations use ephemeral `(mac_key, prf_key)` pairs derived per call and wiped immediately.
- **Header binding**: The 15-byte header is bound into the SIV scope; tampering with version, magic, NUL, or epoch fingerprint fails authentication.
- **Epoch ownership**: The repository owns its salt and work factor; blobs do not carry parameters and cannot dictate derivation cost.
- **Constant-time verification**: All authentication tags are verified via `crypto_verify32`.

## Implementation map

| Concern | Module | Public surface |
|---|---|---|
| Memory-hard derivation & Epoch | `src/crypto/kdf` | `kdf_epoch_t`, `kdf_params_t`, `kdf_epoch_fingerprint`, `kdf_master_key`, `kdf_siv_subkeys`, `kdf_validate_params`, `kdf_params_store/load`, `kdf_params_equal`, `kdf_presets` |
| Keyed-BLAKE2b chokepoint | `src/crypto/mac` | `crypto_mac_init/absorb/final/oneshot`, `crypto_domain_t` |
| SIV encrypt/decrypt + format | `src/crypto/cipher` | `cipher_encrypt`, `cipher_decrypt`, `cipher_read_header` |
| Unlock proof & key manager | `src/crypto/keymgr` | `keymgr_create`, `keymgr_encrypt`, `keymgr_decrypt`, `keymgr_set`, `keymgr_clear`, `keymgr_cached`, `keymgr_epoch`, `keymgr_witness`, `keymgr_free` |
| On-disk epoch session cache | `src/crypto/session` | `session_save`, `session_load`, `session_clear` |
| Repository epoch lifecycle & census | `src/infra/epoch` | `epoch_init`, `epoch_load`, `epoch_resolve`, `epoch_adopt`, `epoch_find_ciphertext` |
| Content abstraction & cache | `src/infra/content` | `content_cache_*`, `content_classify*`, `content_capture_file`, `content_capture_link` |
| Memory protection | `src/base/secure` | `secure_alloc`, `secure_free`, `secure_wipe` |
| Passphrase acquisition | `src/sys/passphrase` | `passphrase_prompt`, `passphrase_from_env` |
| CSPRNG entropy | `src/sys/entropy` | `entropy_fill` |
| Encryption policy | `src/core/policy` | `encryption_policy_should_encrypt`, `encryption_policy_matches_auto_patterns` |

## References

- Argon2 — RFC 9106. <https://datatracker.ietf.org/doc/html/rfc9106>
- BLAKE2 — RFC 7693. <https://datatracker.ietf.org/doc/html/rfc7693>
- ChaCha20 / XChaCha20 — RFC 8439. <https://datatracker.ietf.org/doc/html/rfc8439>
- SIV — RFC 5297. <https://datatracker.ietf.org/doc/html/rfc5297>
- Monocypher — <https://monocypher.org/>
