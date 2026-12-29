# proc-guard

Small Linux user-mode monitoring experiment. I built this to understand how
`/proc` can be used to watch a process's executable memory regions and log
changes when something looks off. I wrote it while getting into CTF / game
security basics.

> Note: this is only for testing on processes **you started yourself** (or
> ones you have explicit permission to inspect). Don't use it on other people's
> processes or software you don't own. The red-team scenarios under `tests/`
> are just self-tests against the included `target` binary.

## What it does

- reads `/proc/<pid>/maps` and collects `r-xp` regions
- builds an FNV-1a hash baseline from those regions
- scans again and logs JSON events when hashes/perms/maps change
- also checks a few other signals: `TracerPid`, RWX mappings, suspicious fds
  like `memfd:` / deleted files, and `LD_PRELOAD` / `LD_AUDIT`
- runs a small watchdog thread; if the main loop stalls it emits
  `HEARTBEAT_TIMEOUT`

Logs are one-line JSON objects:

```json
{"ts_ms":12345,"pid":1000,"event":"HASH_CHANGED","severity":"crit","region":"55...-55... r-xp /path/target","detail":"hash changed old=... new=..."}
```

## Build

```bash
make
```

## Run

The easiest way is to let guard spawn the target itself:

```bash
./build/guard --interval-ms 400 --jitter-ms 80 \
  --heartbeat-timeout-ms 1200 --heartbeat-file build/heartbeat.ts \
  --target-log build/target.log \
  --spawn ./build/target
```

`--spawn` is handy because on systems with Yama `ptrace_scope=1`, reading
another process's `/proc/<pid>/mem` can be annoying/blocked depending on setup.

If you just want to monitor an existing PID:

```bash
./build/guard --pid <pid>
```

## Self-test

```bash
./tests/run_selftest.sh
```

The script tries a few cases:

- `SIGUSR1` makes the target patch/restore its own `.text` page
  (expects `HASH_CHANGED` / `PERMS_CHANGED`)
- `SIGUSR2` does an anonymous RWX mmap/munmap
- passive read with `process_vm_readv` (hash should stay the same)
- freezes guard with `SIGSTOP` to create a heartbeat gap

## Files

- `src/target.c` - small test target
- `src/maps.c/h` - `/proc/<pid>/maps` parser
- `src/hash.c/h` - baseline + diff logic
- `src/util.c/h` - time/log/file helpers
- `src/guard.c` - main loop + watchdog + checks
- `tests/redteam_patch.c` - ptrace/vm_readv/sigstop test tool
- `tests/run_selftest.sh` - automated self-test script

## Known limits (important)

- Passive reads like `process_vm_readv` don't change bytes, so hash checks
  won't catch them. This is an integrity monitor, not a privacy/leak detector.
- There's a TOCTOU window: maps are read first, then memory is hashed, and
  things can change in between.
- It's user-mode only. A same-privilege attacker can stop/tamper with the
  guard. Real protection needs kernel/eBPF + server-side checks.
- Baseline is rolled forward after each scan (to avoid spamming the same
  event). If you want drift relative to the first baseline, change that in
  `guard.c`.
- Only `r-xp` regions are hashed right now. RW/data/heap are not covered.
- `TracerPid != 0` is not always malicious by itself; context matters.

## License

MIT
