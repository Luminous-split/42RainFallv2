# 42RainFallv2 — Solutions

A binary-exploitation project from 42 School (RainFall, v2 edition).

Each level ships a SUID binary owned by the next user. The goal of every level is
the same as in the classic RainFall: **exploit `levelN`'s binary to gain the
privileges of `levelN+1` and read `/home/user/levelN+1/.pass`**. That password is
then used to `su` into the next user and repeat.

This directory is laid out exactly as the subject requires: one `levelNN/` folder
per level, each containing a **`flag`** file (the recovered flag) and a
**`resources/`** folder with the `pwntools` proof-of-concept used to solve it.

```
levelNN/
├── flag              # the flag recovered at this level (= password for level NN+1)
└── resources/
    └── lvNNsol.py    # the exploit PoC (plus any helpers, e.g. level04/resources/README)
```

> ⚠️ These are offensive-security exercises for an isolated 42 lab VM. The
> flags below are the challenge passwords for that throwaway environment only.
> Per the subject, the repository contains **no binary files** — download the
> target binaries from the VM at evaluation time.

---

## Binaries & techniques at a glance

| Level | Binary        | Protections (relevant)      | Vulnerability → Technique                                            |
|-------|---------------|-----------------------------|----------------------------------------------------------------------|
| 00    | `case`        | Exec stack, ASLR off        | Shellcode injection via `jmp rsp` trampoline                         |
| 01    | `ono`         | NX, no PIE                  | Stack buffer overflow → return to win/target function               |
| 02    | `dixie`       | Exec stack, weak/no ASLR    | Off-by-one saved-`rbp` overwrite → stack pivot → injected shellcode  |
| 03    | `armitage`    | NX, no PIE                  | Stack buffer overflow → ret2libc ROP (`setresuid` + one-gadget)     |
| 04    | `riviera`     | NX, no PIE                  | Format-string write → ROP (needs saved-`rbp` byte brute force)      |
| 05    | `wintermute`  | NX, no PIE                  | Stack overflow + stack pivot → ROP                                  |
| 06    | `3jane`       | NX, canary, no PIE          | Format-string canary leak → overflow → ROP                          |
| 07    | `sprawl`      | NX, canary, no PIE          | Format-string canary leak → overflow (`fread`) → ROP                |
| 08    | `maelcum`     | NX, canary, no PIE          | Format-string canary leak → stack pivot → one-gadget ROP            |
| 09    | `neuromancer` | NX, canary, no PIE          | Format-string canary leak → overflow → ROP                          |
| 10    | `tessier`     | NX, canary, no PIE          | Format-string canary leak → overflow → ROP                          |
| bonus | `bobby`,`zion`| Full RELRO, canary, (PIE)   | *Challenge binaries present; no PoC in this tree yet*               |

All level 03–10 binaries are x86-64, Partial RELRO, NX, **no PIE** (fixed load
base `0x400000`); the canary appears from level 06 onward. The two bonus binaries
raise the bar with Full RELRO, and `zion` adds PIE.

---

## Common exploitation pattern (levels 03–10)

With NX enabled, every level after 00 reuses libc code instead of injecting
shellcode. The ROP chain is identical in shape across levels and does two things:

1. **Drop privileges onto the target uid** with `setresuid(uid, uid, uid)` so the
   spawned shell keeps the `levelN+1` identity even after the SUID binary exits.
   The uid is passed as the decimal constant in each script: `1020` for level 03,
   incrementing by one per level up to `1027` for level 10 (i.e. `uid = 1017 + N`).
2. **Spawn a shell** with a libc *one-gadget* (`execve("/bin/sh", …)`), preceded by
   a `ret` gadget for 16-byte stack alignment where needed.

The gadget offsets are resolved against a hardcoded libc base
(`libc_base1 = 0x7ffff7c00000`), which is only stable because **ASLR is disabled**
on the lab VM:

```sh
echo 0 | sudo tee /proc/sys/kernel/randomize_va_space
```

From level 06 up, the stack canary is first leaked with a `%N$p` format-string
primitive, then replayed verbatim in the overflow so the canary check passes
before control reaches the saved return address.

---

## Running an exploit

Each PoC lives in `levelNN/resources/` and expects to be run from a directory that
contains the matching binary (the scripts reference it by relative path, e.g.
`./tessier`). The binaries are **not** in the repo (subject rule), so at evaluation
time download the target from the VM and run the PoC next to it:

```sh
# from inside the VM, next to the target binary
# normal run (spawns an interactive shell as the next level on success)
python3 /path/to/levelNN/resources/lvNNsol.py

# drop into gdb for the levels that support it
python3 /path/to/levelNN/resources/lvNNsol.py GDB
```

Level 04 additionally brute-forces one byte of the saved base pointer:

```sh
# OO = the saved-rbp low byte to try, 0x00–0xff
python3 level04/resources/lv04sol.py OO=0x<byte>
```

---

## Per-level notes

### level00 — `case`
Executable stack with ASLR disabled. A libc `jmp rsp` trampoline
(`0x7ffff7c3f916`) is used as the return address so the payload does not need to
leak or guess a stack address. 88 bytes fill the buffer and saved `rbp`, the
return address becomes `jmp rsp`, and execution falls straight into the inline
`setresuid` + `execve("/bin//sh")` shellcode placed right after it.

### level01 — `ono`
Straight stack buffer overflow. 72 bytes fill the buffer and saved `rbp`, then the
saved return address is overwritten with `0x401292` (a target function in the
binary), sent after the `"[ONO-SENDAI VII] Waiting for operator ID:"` prompt. No
shellcode or libc is needed — control is redirected into existing code.

### level02 — `dixie`
Off-by-one overflow that corrupts only the low byte of `store_record`'s saved
`rbp`. On `leave`/`ret` the single controlled byte shifts `rbp` within the same
`0x100` window; when `main` runs its own `leave`, the stack pivots onto the
attacker-controlled buffer, so the outer `ret` jumps into injected shellcode
(`setresgid`/`setresuid` + `execve("/bin//sh")`). Because only the low byte is
controlled, the pivot target must sit in the same page and the stack address must
be stable (no/weak ASLR). See `level02/resources/README` for the pivot walkthrough.

### level03 — `armitage`
Plain stack overflow after the `"...yourself: "` prompt. 128+ bytes of filler
(prefixed with a `"JOB"` tag) reach the saved return address, followed by the
standard `setresuid(1020,…)` + one-gadget ROP chain. The payload is also dumped to
`payload.bin`.

### level04 — `riviera`
Format-string vulnerability. `fmtstr_payload` is used to overwrite a saved
code/return target so execution loops back into `handle_input`, and the ROP chain
is spliced into the same buffer. Because the exact write target depends on the
saved base pointer, the script takes `OO=<byte>` and is run in a loop until the
right `rbp` low byte is hit (see `level04/resources/README`).

### level05 — `wintermute`
Stack overflow with a stack pivot: 112 bytes of filler, a stack address to pivot
to, then the ROP chain.

### level06 — `3jane`
Canary present. First send `%15$p` to leak the canary from the
`"[3JANE] Logging: "` output, then overflow with `A*136 + canary + saved_rbp +
ROP`.

### level07 — `sprawl`
Canary leaked with `%23$p` after the `"Route tag: "` prompt. The overflow is
delivered through the binary's `fread` into a 500-byte relay buffer:
`A*72 + canary + saved_rbp + ROP`, zero-padded to 500 bytes. One of the project's
"gotchas" is that `fread` (unlike `gets`/`scanf`) reads a fixed byte count, so the
payload must be padded to exactly the requested length.

### level08 — `maelcum`
Canary leaked with `%17$p`. A multi-stage interaction: the first `send` plants a
tag + canary + a pivot target, and the second `sendline` places the ROP chain at
the pivoted stack/heap address, ending in a one-gadget.

### level09 — `neuromancer`
Canary leaked with `%15$p` from the `"Trace echo: "` output, then the familiar
`A*136 + canary + saved_rbp + ROP` overflow.

### level10 — `tessier`
Canary leaked with `%11$p` from the `"Tag accepted: "` output, then
`A*72 + canary + saved_rbp + ROP`.

---

## Recovered flags

These are the contents of each `levelNN/flag` file (sourced from `../pass.txt`,
authoritative for this lab). Each flag is the password for the *next* level.

| Level | Flag                                 |
|-------|--------------------------------------|
| 00    | `czugaihitjx0lys47blkh0qwtzz1c9g6`   |
| 01    | `3309s5bx9kagi0z0qt0erxvivievlh86`   |
| 02    | `qeplvibynup98phqb312dkvhtpdkklac`   |
| 03    | `8c33zqo7hytqnsx9h3nb4juf3rdjbd80`   |
| 04    | `x0w8xdgapz3tjopq2s11a27yro7krazm`   |
| 05    | `67aaawdq0zcaaf3x57yh6irhvyjv3vs5`   |
| 06    | `c1t0kg9pklac7x4c7sn7iqgfppkz4usq`   |
| 07    | `s3cgzrg5q78t6xx73ljvm3m2zfwk02ix`   |
| 08    | `l3w1pdvtlapo1nmo8uttd1m0pen4iiuk`   |
| 09    | `kl9th7ox72218n3jlf554eymtlaynogo`   |
| 10    | `6lhi9nnjkxeye0p1jh1qniao8e89f4mq`   |

---

## Status / known issues

Structure is subject-compliant: `level00`–`level10`, each with a `flag` file and a
`resources/` folder, and no binary files in the repo. Remaining gaps before the
mandatory part is "PERFECT":

- **`level06/resources/lv06sol.py`** has two bugs: it ends with `pp.interactive()`
  (`pp` is undefined — should be `p`), and it requires an undocumented `CMD=`
  argument (`p.sendline(args.CMD.encode())`). It will raise before giving a shell.
- All level 03–10 scripts hardcode `libc_base1 = 0x7ffff7c00000` and gadget
  offsets, so they **require ASLR to be disabled** and the exact lab libc.
- Two cruft files remain in the tree and should be removed for a clean submission:
  `.gdb_history` and `level00/.lv00sol.py.swp` (a leftover Vim swap file).
- **Bonus** (`bonus01`–`bonus05`): no `bonusNN/` folders or PoCs exist yet. Bonus is only assessed if the mandatory part is perfect.
