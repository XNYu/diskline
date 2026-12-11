# Headroom for builds

Builds, test suites and agent runs fill the disk halfway through and free it again before they end. The five-minute samples miss such a peak. `diskline run` records it, and checks before the next run whether it fits.

```sh
~/diskline/diskline run --label ios-app -- xcodebuild -scheme App build
~/diskline/diskline run --need auto -- ./gradlew assemble   # warn first when it may not fit
~/diskline/diskline run --strict -- cargo build --release    # do not start when it does not fit
~/diskline/diskline run --need 40 -- make                   # check against 40 GiB instead
```

## What a run records

The command runs as it would without Diskline: same terminal, environment, working folder, umask, open files (a make jobserver, `flock 9`, `exec 3>file`) and ignored signals (`nohup`), and its exit code is Diskline's. Diskline's own trouble, such as a busy or broken database, a volume that does not answer or a folder name a label cannot hold, is reported on stderr and never changes that code or keeps the command from starting. While it runs, a thread reads free space with `statvfs` every 0.5 s on Diskline's volume, and on the working folder's volume when that is another one (not for two volumes of one APFS container, which share their free space). It does not need the monitor service.

Each run keeps its label, the folder, a short form of the command, start and end, exit code, and free space at the start, at its lowest (and when) and at the end. **Peak need** is start minus lowest: what the run needed at its worst. **Net** is start minus end: what it left behind. A series of at most 200 points keeps the lowest and highest point of each time bucket, so downsampling never loses the low-water mark. Runs are kept for 180 days, at most 100 per label.

The default label is the command's name, the folder's name and four hex digits of a hash of the folder's full path, like `make@myapp-3f2a`, so two folders both called `myapp` stay apart; characters a label cannot hold are left out. The short form of the command keeps only the program's name, its subcommand when the first plain word is a known subcommand or common target of a tool that has them (git, npm, cargo, make, xcodebuild, gradle, docker, helm and similar, each with a short list), and option names. Every other word becomes `…`: an unknown first word (`git hunter2` is `git …`), option values, the word after an option, everything after the subcommand or after `--`, and all words of any other program, whose words may be a password (`mysql -u root hunter2`, `sshpass hunter2 ssh host`). Nothing after `-c` or `-e` (a shell's or interpreter's script) is kept: `make -j… all`, `npm run …`, `cargo build --release`, `mysql -u …`, `sh -c …`.

Recording takes at most 3 seconds once the command has ended. When the database stays busy longer, or another signal arrives meanwhile, Diskline prints `run not recorded`, ends with the command's code and writes nothing later.

A run is **measured** when it has at least 4 samples and no other recorded run overlapped it, otherwise an **estimate**. Limits:

- A dip shorter than the sampling interval can fall between two samples. Timers can run late on a busy or sleeping Mac; `mean_interval` says how far apart the samples really were.
- The whole volume is measured, so anything else writing at the same time counts too. Two recorded runs at the same time are marked **overlap** on both: their numbers are upper bounds.
- A run whose lowest free space was under 256 MiB may have stopped because the disk was full; its real need may be larger.

## The check

The need for a label comes from its counted runs: a run ended by a signal (stopped partway) or with under 4 samples is left out. The need is the largest peak of the last 10 counted runs, raised to the 95th percentile of up to 100 once there are 20 (so a recent large peak is never dropped), and never below the peak of a run that nearly filled the disk; then × 1.15. When such a run exists, the need is a lower bound and the check says "needs at least". It is compared with free space now and the alert reserve (10 GiB by default, Cleanup › Alerts). When the runs also recorded the working folder's volume, the worse of the two volumes gives the answer and its numbers:

- **Go**: free space minus the need stays above the reserve.
- **Tight**: it fits, but dips into the reserve; shows what to free to keep it.
- **Free first**: it does not fit; shows what to free to keep the reserve and the least to fit, with the largest known cleanup targets by recorded size. Or run it on another machine.

Confidence is low with 1–2 runs, medium with 3–19 and high from 20. `--need auto` prints one line before starting when the answer is not Go, or when the label has no runs yet; `--strict` (which implies the check) exits with 75 (`EX_TEMPFAIL`) instead of starting when the answer is Free first. A command that cannot be found exits with 127, one that cannot run with 126. With a need given (`--need 40`) and the working folder on another volume, that volume is checked too and the worse answer shown. When stderr was closed before Diskline started (`2>&-`), its messages are dropped rather than written anywhere else.

## Signals

With a terminal, in front or started in the background (`&`), the command stays in Diskline's process group, as `/usr/bin/time` leaves it, and Diskline never moves the terminal. Ctrl-C, Ctrl-\ and Ctrl-Z reach the whole group from the terminal, the command and everything else in the job alike: a pager the output goes to (`diskline run -- make | less`), a script around Diskline and its `trap … INT`, the loop it runs in. The shell's job control works on all of them together: a background job stops when it reads the terminal, and `fg` or `bg` continue it. So Diskline passes none of these on: it waits through SIGINT, SIGQUIT and SIGHUP (which a hangup or the shell sends the whole job) and stops and continues with the job. SIGTERM, SIGUSR1 and SIGUSR2 sent to Diskline alone (`kill PID`, `timeout --foreground`) go on to the command. Two things follow, as with `/usr/bin/time`, in front and in the background alike:

- `kill %1` and `timeout` (without `--foreground`) at a terminal send SIGTERM to the whole job, so the command gets it twice: from them and from Diskline.
- If Diskline is killed with SIGKILL, the command keeps running; the terminal and a script around Diskline stay usable, and Ctrl-C (or `kill %1`) still reaches the command.

Without a terminal (a CI runner, launchd, `ssh host cmd`), the command runs in a process group of its own, led by a small guard process that ends it if Diskline is killed with SIGKILL, rather than leave it running unseen. SIGINT, SIGTERM, SIGHUP and SIGQUIT sent to Diskline or to its group (`kill`, `kill -INT -PGID`, `timeout`) go on to the command's group once; SIGUSR1 and SIGUSR2 go to the command. SIGTSTP and SIGCONT sent to Diskline or its group (a supervisor pausing the job) pause and continue the command's group too: on SIGTSTP Diskline pauses the command, then stops itself. SIGSTOP cannot be caught, so sent to Diskline or its group it stops Diskline alone and the command keeps running.

A signal the caller ignores, as `nohup` ignores SIGHUP, stays ignored for the command, and SIGINT, SIGTERM, SIGHUP or SIGQUIT before the command started keeps it from starting. When a signal ends the command, the run records exit code 128 + N, and Diskline then ends by the same signal (any signal that ends a process, SIGKILL, SIGQUIT and SIGSEGV included, with no core dump of its own), so a calling shell or script sees what it would see without Diskline and stops its loop on Ctrl-C.

## Where it shows

- **Overview › Builds**: recent runs, each with its free-space curve below the start on one shared scale, the lowest point marked, the peak need and the exit status. Click one to check its label.
- **Overview › Headroom**: for the chosen label, free space now as a bar with the reserve hatched and the predicted need taken from its end, the verdict, and the last runs' peaks against the need.
- **MCP**: `check_headroom(label, need_gib?)` and `headroom_runs(label?, limit)`, both read-only.

On Linux the volume is the file system that holds the home folder, and free space is what `statvfs` gives you (the root reserve does not count).

## Background

- `/usr/bin/time -l` and GNU time report a process's maximum resident size; this is the same idea for free space: [GNU time](https://www.gnu.org/software/time/), [statvfs(3)](https://pubs.opengroup.org/onlinepubs/9699919799/functions/statvfs.html).
- A sampler sees only what lasts at least one interval ([Nyquist–Shannon sampling theorem](https://en.wikipedia.org/wiki/Nyquist%E2%80%93Shannon_sampling_theorem)).
- A high percentile of observed peaks plus a safety margin is how the [Kubernetes Vertical Pod Autoscaler](https://github.com/kubernetes/autoscaler/blob/master/vertical-pod-autoscaler/docs/) recommends memory; its [defaults](https://github.com/kubernetes/autoscaler/blob/master/vertical-pod-autoscaler/docs/flags.md) are the 95th percentile for the upper bound and a 0.15 margin.
- Min/max bucketing as in [M4 (Jugel et al., VLDB 2014)](https://www.vldb.org/pvldb/vol7/p797-jugel.pdf); [LTTB (Steinarsson 2013)](https://github.com/sveinn-steinarsson/flot-downsample) keeps the shape but not always the minimum.
- Exit codes from [sysexits(3)](https://man.freebsd.org/cgi/man.cgi?query=sysexits) and the [shell](https://www.gnu.org/software/bash/manual/html_node/Exit-Status.html); Ctrl-C goes to the terminal's [foreground process group](https://pubs.opengroup.org/onlinepubs/9699919799/basedefs/V1_chap11.html), the whole job, so a wrapper in front keeps its command in its own group and ignores SIGINT and SIGQUIT while it waits, as [/usr/bin/time](https://pubs.opengroup.org/onlinepubs/9699919799/utilities/time.html) does, rather than move the terminal with [tcsetpgrp(3)](https://pubs.opengroup.org/onlinepubs/9699919799/functions/tcsetpgrp.html) (which only a job-control shell does, as in the [GNU C Library's example](https://www.gnu.org/software/libc/manual/html_node/Implementing-a-Shell.html)); ending by the same signal follows [Proper handling of SIGINT/SIGQUIT](https://www.cons.org/cracauer/sigint.html).
