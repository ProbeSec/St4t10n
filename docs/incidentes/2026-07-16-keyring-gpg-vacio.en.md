# Incident — Empty GPG keyring + 404 URL in the Tailscale installation

**Date:** 2026-07-16 · **System:** St4t10n · **Impact:** installation blocked for ~20 min · **Severity:** low (service not affected)

## Symptoms

1. `apt update` fails with `NO_PUBKEY 458CA832957F5868` and `The repository ... is not signed`.
2. Retrying the key download command: `curl: (22) The requested URL returned error: 404`.

## Diagnosis

**Root cause 1 — corrupt bracketed paste.** When pasting a multi-line block, the paste control characters (`^[[200~`) slipped into the command: the shell tried to run `^[[200~curl`, which does not exist. Key detail: in an `A | B` pipeline, **B runs even if A fails** — `sudo tee` ran with empty stdin and created a 0-byte keyring. The apt error was not an apt failure: it was apt **doing its job**, refusing to install from a source whose signature it cannot verify (the `signed-by` mechanism pointed to an empty key).

Verification:

```bash
ls -l /usr/share/keyrings/tailscale-archive-keyring.gpg   # 0 bytes
file /usr/share/keyrings/tailscale-archive-keyring.gpg    # "empty", no "OpenPGP public key"
```

**Root cause 2 — incorrect URL in the original instruction.** The reference command used `noble.noarch.gpg`; the real file on the package server is `noble.noarmor.gpg` (*no armor* = key in GPG binary, as opposed to the ASCII-armored format of `.asc` files; nothing to do with architectures). A typo of my own was ruled out by reproducing the error with the clean command, which shifted suspicion to the source of the instruction, later verified against `pkgs.tailscale.com`.

## Resolution

```bash
curl -fsSL https://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg | sudo tee /usr/share/keyrings/tailscale-archive-keyring.gpg >/dev/null
file /usr/share/keyrings/tailscale-archive-keyring.gpg    # OpenPGP public key ✔
sudo apt update && sudo apt install tailscale
```

## Lessons

- `curl | sudo tee` leaves empty files on silent failures: **verify the artefact** (`file`, size) before the next step, do not assume from the apparent exit status.
- An explanation that sounds coherent does not validate the data: the original instruction came with a convincing justification of "noarch"… and it was made up. Check against the official source.
- Methodology that worked: **reproduce → isolate variables → question the original instruction**. First the paste was ruled out (cause 1), then my own typo, and only then was the reference URL audited.
- The `NO_PUBKEY` error is a security *feature* of apt's supply chain, not an obstacle to silence with `--allow-unauthenticated`.
