# WhiteSwan kernel signing key

The kernel signs audit checkpoints, attestations and decision envelopes with
one Ed25519 key. Anyone holding that key can sign a forged audit history, so
it must never sit in a readable file next to the code.

## Where the key comes from

`KernelKeyManager` (in `whiteswan/whiteswan_governance_kernel_v3_4.py`) looks,
in order, at:

1. **`WS_KERNEL_SIGNING_KEY`**: the 32-byte seed, as 64 hex characters or as
   base64. This is the way to run in production: on Render it is a secret
   environment variable, never written to disk by the kernel.
2. **The key file** (`key_file`, or `WS_KEY_FILE` for the v3.5 API): the hex
   seed. It must be mode `600` or `400`.

## Development and production

| | Development (default) | Production (`WS_ENV=production`) |
|---|---|---|
| No key configured | generates one into the key file, created mode 600 | refuses to start |
| Key file mode looser than 600 | tightened to 600 | refuses to start |
| Key file inside the code directory | allowed | refuses to start |
| PyNaCl missing (HMAC fallback) | allowed, public key not published | refuses to start |
| `WS_DEV_EXPOSE_KEYS=1` (v3.5 API) | allowed | refuses to start |

Without PyNaCl the kernel falls back to an HMAC signer whose "public" key is
the secret itself, so `kernel_pubkey_hex` is reported empty in that mode and
production refuses it.

## Pinning the public key

Set **`WS_KERNEL_PUBKEY`** to the kernel's public key (hex). If the loaded key
does not match, the kernel refuses to start, so a swapped or regenerated key
can't quietly begin signing a new history. The public key is shown by
`GET /v1/attestation` as `kernel_pubkey_hex`; verifiers outside the server can
pin the same value.

## Setting it up on a host

1. Generate a seed somewhere safe, for example:
   `python -c "import secrets; print(secrets.token_hex(32))"`.
   Render's dashboard can also generate a random value for an environment
   variable; a base64 value of 32 bytes works as well.
2. Set `WS_KERNEL_SIGNING_KEY` to it as a secret environment variable.
3. Set `WS_ENV=production`.
4. Start once, read `kernel_pubkey_hex` from `/v1/attestation`, and set
   `WS_KERNEL_PUBKEY` to it.

Changing `WS_KERNEL_SIGNING_KEY` later changes the kernel's identity: seals
signed by the old key no longer verify with the new one, so keep the old
public key with any exported history.

## Other keys in the repository

- Decision Ledger (`hws_ledger.KeyCustody`): already creates its key file with
  mode 600 and refuses looser files.
- `cornerstone.py` `SigningAuthority`: now creates `<name>_private.key` with
  mode 600 and tightens an existing looser file.
- No private key has ever been committed to the history of `main`, and
  `.gitignore` excludes `*.key`, `.ws35_key` and `.whiteswan_kernel_key`.
