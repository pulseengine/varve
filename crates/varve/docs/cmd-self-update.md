# varve self-update [--check] [--to <path>]

Updates varve itself: the running binary verifies its successor against the pinned trust root before replacement (old-verifies-new). Decides on artifact identity, not version strings, so a stale version degrades to a no-op instead of a loop. --check reports without changing anything.

On Linux it takes the statically linked musl build, which starts whatever the glibc, and the gnu build only when a release has no other. Before anything is replaced it starts the new varve once (`--version`); if that fails, the update stops, names the reason and leaves the installed varve as it is. The start happens in the directory of the target, so `--to` a path on a noexec mount fails.

The varve that runs makes this choice. v0.48.4 and earlier fetch the newest release's gnu build and replace themselves without trying it. In v0.48.4 that build needs glibc 2.38 on x86_64 and 2.39 on aarch64. On an older system (Ubuntu 22.04, Debian 12, RHEL 9) update those with `install.sh`, not with `self-update`.
