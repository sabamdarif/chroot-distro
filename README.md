# Chroot-Distro

[![Repo Size](https://img.shields.io/github/repo-size/sabamdarif/chroot-distro)](https://github.com/sabamdarif/chroot-distro)
[![GitHub License](https://img.shields.io/github/license/sabamdarif/chroot-distro)](https://github.com/sabamdarif/chroot-distro/blob/main/LICENSE)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/chroot-distro?period=monthly&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=GREEN&left_text=downloads%2Fmonth)](https://pepy.tech/projects/chroot-distro)

Chroot-Distro lets you run real Linux systems (Ubuntu, Debian, Alpine, Arch, and more) on any Linux host: a regular Linux machine, or `Termux` on a rooted Android device.

It works in three simple steps: it downloads an image from Docker Hub (or extracts a tarball you give it), unpacks it into a folder, and enters it using the Linux kernel's own `chroot` and `mount` features. Because it talks to the kernel directly, everything runs at native speed. It can also build images from a Dockerfile and push them to a registry.

**Root access is required.**

## Table of contents

1. [Introduction](#introduction)
2. [Commands reference](#commands-reference)
    - [`install`](#install)
    - [`login`](#login)
    - [`run`](#run)
    - [`list`](#list)
    - [`ps`](#ps)
    - [`copy`](#copy)
    - [`sync`](#sync)
    - [`rename`](#rename)
    - [`unmount`](#unmount)
    - [`kill`](#kill)
    - [`reset`](#reset)
    - [`backup`](#backup)
    - [`restore`](#restore)
    - [`diff`](#diff)
    - [`search`](#search)
    - [`info`](#info)
    - [`help`](#help)
    - [`build`](#build)
    - [`push`](#push)
    - [`clear-cache`](#clear-cache)
    - [`remove`](#remove)
3. [JSON output](#json-output)
4. [Storage layout](#storage-layout)
5. [Environment variables](#environment-variables)
6. [Limitations](#limitations)
7. [Donate](#donate)

## Introduction

Chroot-Distro needs Python 3.10 or newer. It has no third-party dependencies, apart
from `backports-zstd` for below Python 3.14, which is what gives the zstd support.

### Install on regular Linux

```sh
sudo apt install python3-pip   # Debian/Ubuntu example
sudo pip install chroot-distro --break-system-packages --root-user-action=ignore
```

Commands that need root use the first available tool in this order: `sudo`,
`doas`, `pkexec`, `su`. Chroot-Distro checks the installed `sudo` for a
set-home option and sets `HOME` during root re-entry if the option is unavailable.
Help, version and `search` run without elevation.
Elevated commands use the caller's working directory for relative paths. Builds
also read bare build arguments, environment-backed secrets and the SSH agent
socket from the caller's environment.

### Install on Termux (Android)

1. Root your device (Magisk, KernelSU, APatch, or similar).
2. Install Termux from [F-Droid](https://f-droid.org/en/packages/com.termux/) or [GitHub Releases](https://github.com/termux/termux-app/releases).
3. Run:

```sh
pkg install python
pip install chroot-distro
```

The root manager's `su` is used directly. Elevated commands keep the caller's
working directory and build inputs as on regular Linux.

### Quick start

```sh
chroot-distro install ubuntu:24.04     # download and install Ubuntu
chroot-distro login ubuntu             # open a shell inside it
chroot-distro list                     # see what is installed
chroot-distro remove ubuntu            # delete it
```

## Commands reference

An optional standalone `--` can appear before the command name.
Every command accepts `-h` and `--help` before its own first standalone `--`.
These flags show help before validating command arguments.
Warnings and errors remain visible when `--quiet` hides progress and informational output.
Run `chroot-distro -V` or `chroot-distro --version` to print the version.

### install

```
chroot-distro install [OPTIONS] IMAGE
Aliases: add, i, in, ins
```

Create a container. `IMAGE` can be:

| Source           | Example                              |
| ---------------- | ------------------------------------ |
| Docker Hub image | `ubuntu:24.04`, `alpine`             |
| Other registry   | `ghcr.io/foo/bar:latest`             |
| Local file       | `./rootfs.tar.gz`, `./image.oci.tar` |
| Web link         | `https://example.com/rootfs.tar.xz`  |

References follow Docker's own grammar, so `localhost:5000/foo` names a registry on
this machine. An explicit registry tag can end in `.tar.gz` or another archive
suffix. Use `./` to select a local file with an ambiguous name. Pinning an image
by digest (`debian@sha256:...`) is not supported yet.

OCI archives must provide matching sizes and SHA-256 digests for the manifests,
configs and layers used during install. A verified cached layer can supply a
layer missing from the archive. Install selects a supported Linux image for
the host CPU or the CPU given with `--architecture`. Without that flag, an
archive containing a single supported Linux image can also install that image
on a different CPU.

Archives and image layers must contain a complete tar stream. Install detects
uncompressed tar, gzip, bzip2, xz, legacy LZMA and zstd. Compressed archives
must also have a complete compression stream.

When fetching an image from a registry, install and build look for the requested
Linux architecture in the index, including nested indexes. An exact CPU variant
takes precedence over an omitted variant. They verify the selected manifest
and image config against the declared sizes and SHA-256 digests before caching
them. Fresh layer downloads are also verified before their cache files become
visible.

When installing a backup, `install` extracts only its container's rootfs tree.
It uses the matching manifest when it contains valid metadata and is at most
16 MiB. Backups without usable metadata still install their rootfs.

Failed or interrupted installs retain marked partial data. `list` reports these
as incomplete, and `login` and `run` refuse them. Repeat the install command to
clear the partial rootfs and stale image metadata before trying again, or use
`remove NAME` to discard an incomplete container with a rootfs. Unmount any
mounts at or below the rootfs before retrying. An install only reports success
after removing and syncing its incomplete marker.

On Termux, install adds Android account and network groups inside the guest.
Shadow files remain private (mode 0600). Account and configuration fixups skip
unsafe files, and apt ownership changes skip symlinks and multiply linked files.

The default container name for an archive comes from its filename, with the
recognized extension removed. For a URL, the filename comes from its path.
Use `--name` if the URL path has no filename.

Archive downloads use the supplied URL for the request only. Install saves an
archive's source reference for reset if it is a valid registry tag. Download
failures can show the original endpoint and HTTP status without displaying
the request path, credentials, or server error text.

| Option                      | Description                                                                                                                                                              |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `-n`, `--name NAME`         | Give the container a custom name. Needed to install the same image twice. `--override-alias` is an accepted alias. |
| `-a`, `--architecture ARCH` | Install for a different CPU type (`aarch64`, `x86_64`, `linux/arm64`, ...). Default is your host's CPU.                                                                  |
| `--allow-insecure`          | Permit insecure transport when downloading: an untrusted certificate, or a redirect from HTTPS to plain HTTP. Only for sources you trust; Docker Hub is always verified. |
| `-q`, `--quiet`             | Hide progress and informational output.                                                                                                                                                        |

For private images, set `CD_DOCKER_AUTH` first:

```sh
export CD_DOCKER_AUTH=myuser:mypassword
chroot-distro install myuser/private-image:tag
```

The password half can also be a personal access token (`myuser:ghp_xxxxxxxx`).
Credentials are checked before the download starts and go only to that registry
and its login service.

**Pull rate limits.** Anonymous Docker Hub pulls are limited per IP address, so
shared networks often hit them. A "too many requests" error (HTTP 429) names the
limit and when to retry; logging in with `CD_DOCKER_AUTH` gets a limit of its
own. Proxies like `docker.n8n.io` share Docker Hub's anonymous limit, so install
the image straight from Docker Hub instead:

```sh
# Instead of docker.n8n.io/n8nio/n8n:latest
chroot-distro install n8nio/n8n:latest
```

A container for another CPU needs an enabled `binfmt_misc` dispatcher. For
automatic registration, install a statically linked QEMU user-mode emulator for
the guest architecture on the host. On Linux this is commonly packaged as
`qemu-user-static`. Termux packages may supply a dynamically linked emulator
whose Android loader and libraries are unavailable after chroot.

Login and build reuse matching fixed-interpreter registrations. The kernel pins
the interpreter at registration time, so its path may have disappeared. For an
administrator-installed dynamic interpreter, its loader and libraries must also
be available inside the guest. `chroot-distro info` lists architectures with
matching handlers. Automatic registration supersedes the older project-owned
`cd-qemu-ARCH` entry. If an administrator recreates the old entry afterward,
remove it before retrying.

### login

```
chroot-distro login [OPTIONS] CONTAINER [-- COMMAND ...]
Aliases: sh
```

Open a shell inside a container. Put a command after `--` to run it instead.
Bare command words before `--` are passed first. Put guest options after `--`.

Login setup updates an existing guest `/etc/hosts` and writes environment
overrides when the guest has `etc/profile.d`. Guest links in those paths
resolve within the opened rootfs. The profile snippet replaces its final
entry with a mode 0600 file; hostname updates skip hardlinked or non-regular
files. Missing directories are left alone.

When stdin is a terminal, `login` forwards guest terminal output to stdout.
An unexpected terminal closure sends SIGHUP to the guest command and its
process group. After a grace period, the launcher kills a command that is
still running. It also stops descendants left behind when the foreground
command exits, including those in a separate session. Other foreground and
detached sessions keep running. An output failure returns status 1 after
the guest wait and cleanup.

```sh
chroot-distro login ubuntu
chroot-distro login ubuntu -- uname -a
```

| Option                              | Description                                                                                                                                                                                                                                     |
| ----------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-u`, `--user USER`                 | Log in as this user instead of root. Accepts a name, `name:group`, a numeric `uid`, or `uid:gid`.                                                                                                                                               |
| `--isolated`                        | Maximum isolation: request separate mount, PID, UTS and IPC namespaces and skip sharing flags, custom binds and USB mounts. `--isolate` is an alias.                                                                               |
| `--minimal`                         | Bare minimum mode: fresh `/dev`, `/proc`, `/sys` and `/dev/shm` and a stripped environment, nothing else. Cannot be combined with `--isolated` or `CD_USE_ISOLATION=1`. Overrides `CD_USE_NS`.                                                                                                 |
| `--no-new-privs`                    | Prevent guest programs from gaining privileges through setuid binaries or file capabilities.                                                                                                                                                    |
| `--shared-home`                     | Make your host home folder available inside the container.                                                                                                                                                                                      |
| `--shared-tmp`                      | Share the host `/tmp` with the container. By default the container gets its own empty `/tmp`.                                                                                                                                                   |
| `--shared-display`                  | Share the host screen (X11/Wayland), audio, and D-Bus, so GUI apps work. `--shared-x11` is an accepted alias.                                                                                                                                   |
| `-b`, `--bind SRC[:DEST[:OPTIONS]]` | Make any host folder available inside the container, with optional mount options like `ro,nosuid`. A single device node under `/dev` is also allowed, e.g. `--bind /dev/ttyUSB0` (Docker's `--device` equivalent). Can be given more than once. |
| `-w`, `--work-dir PATH`             | Start in this folder instead of the user's home.                                                                                                                                                                                                |
| `-e`, `--env VAR=VALUE`             | Set an environment variable inside the container. Can be given more than once.                                                                                                                                                                  |
| `--get-chroot-cmd`                  | Print a shell command that repeats this request through chroot-distro.                                                                                                                                                                          |

Run the command printed by `--get-chroot-cmd` from the same directory and
environment to repeat relative paths and environment defaults. chroot-distro
checks the container and sets up mounts and namespaces when you run it.

Set `CD_USE_NS=1` for namespace isolation with the normal login bind set. `--isolated`
and `CD_USE_ISOLATION=1` take precedence over `CD_USE_NS`. Builds use the minimal
bind set in either namespace mode. A minimal login cannot join a session with
the regular bind set.

Set `--no-new-privs` on each `login` or `run` that needs it, including when joining an active session.

On Linux, `--shared-display` forwards X11, Wayland, PulseAudio, PipeWire and
D-Bus. A local X11 cookie must come from the invoking user's home or runtime
directory. Each guest session receives its own owner-only copy for the selected
display. The copy lives on the guest's private `/dev` until its mounts are removed.

A private `XDG_RUNTIME_DIR` is shared as a directory, so sockets recreated inside
it remain visible. Filesystem sockets outside it are shared individually. If an
external server recreates its socket, close or unmount the existing sessions
and start a new one. Host permissions still apply. A guest account with the
desktop user's UID may be needed for Wayland, audio or the D-Bus session bus.
An explicit `--env` value controls the guest environment. Use `--bind` to expose
an endpoint chosen only in the guest configuration.

On Termux, `--shared-display` shares the Termux:X11 socket directory and forwards
`DISPLAY` into a normal Linux guest. `--shared-tmp` also exposes the socket through
the Termux temporary directory. When using only `--shared-tmp`, set the guest's
display with `--env DISPLAY=:0`, using the number your server listens on. Guest
PulseAudio defaults to the host loopback address.

When matching a named guest account to a home owner, `login` and `run` update only the guest's `/etc/passwd` on the installed rootfs mount. Numeric user selections keep their specified identity. Account changes are skipped if mount IDs are unavailable or a bind covers the account file or rootfs, including a live Termux exec self-bind. Start a fresh session if a running Termux container needs a different account mapping.

A name and its numeric UID select the same supplementary guest groups. An
explicit `:group` selects only that group, with Android network groups added
when required by the normal Termux mount mode. A Termux rootfs defaults to
the guest Termux home owner. Supply `--user` to select a different account.

A login starts in the requested directory or the selected user's home. When
the default home cannot be entered, login tries the image working directory
and then `/`. An unavailable explicit login directory falls back to `/`.

Hostname, DNS and environment profile updates require access to the installed rootfs mount. Mounts covering the update paths, including a live Termux exec self-bind over the rootfs, or unavailable mount IDs can cause updates to be skipped. A skipped profile update can leave the previous snippet in effect.

Every mode attempts a minimal `/dev`, fresh `/dev/pts`, `/dev/shm` and `/proc`, and a read-only `/sys`. The guest masks paths such as `/proc/kcore` and `/proc/keys` and makes `/proc/sys` read-only. If the kernel or SELinux refuses fresh mounts, `/sys` can use a recursive read-only host bind and `/dev/pts` can use the host instance. A refused `/dev` uses the host bind in default, minimal and namespace-only sessions or the guest's own directory in maximum isolation. Child targets on a host `/dev` bind must already exist. A login requires a fresh `/proc`. If mount namespaces
are unavailable, the command warns and continues with a chroot in the host PID and
mount namespaces. A maximum-isolation request still skips extra host binds and
USB mounts. On Android, some setup failures can retry with an unchrooted holder
while retaining those sharing restrictions.

Namespaced sessions keep their holder records in a private host runtime directory,
`/run/chroot-distro` on Linux and `/mnt/chroot-distro` on Android. Namespaced setup
requires access to that directory. Host binds that expose it are refused. Before
upgrading from a release that used only the container data directory for holder
records, stop existing namespaced sessions with that release.

Single-instance devpts kernels share the host's `/dev/pts` with the guest. When chroot-distro supplies the guest's `/dev`, it creates a legacy `/dev/ptmx` device so guest programs can allocate pseudoterminals.

On Termux, Android mounts `/data` with `nosuid`, so a default login binds the container's rootfs onto itself with `suid` and `exec` enabled, letting setuid binaries like `sudo` work without touching Android's mount flags. `--shared-tmp` binds `$PREFIX/tmp` as it is; make it world-writable yourself if a non-root guest user must write there.

On rooted Android, `login` and `run` prepare the app cache for Termux guests unless isolated. Cache creation stays on the installed rootfs mount and resolves links within the guest. Login and run continue if cache setup stops because a mount hides the rootfs or a cache path component, mount IDs are unavailable, or a directory cannot be created.

A second `login` to a busy container joins the running session and can add `--bind`, `--shared-*` and `--env` settings. A bind that conflicts with or would cover a live mount is skipped with a warning. The new session must use the running container's isolation mode. During setup, parent binds are mounted before child binds, and the last custom bind for a destination supplies its options. The guest root and protected pseudo-filesystem paths cannot be replaced with `--bind`.

Login can create a missing home, and the first `login` or `run` can create
missing image volume directories before session mounts. Creation stays on
the installed rootfs mount. Missing home parents are created with mode 0755
subject to the umask. Image volumes require an existing parent. The new home
or volume belongs to the selected user, with the group set by the filesystem's
inheritance rules.

Regular Linux sessions automatically share the host's DRM devices and, when
present, NVIDIA devices and compatible driver libraries and tools. Automatic
GPU sharing is disabled for emulated guests, Termux hosts and images, and
minimal or isolated sessions.

On WSL, automatic NVIDIA bindings add `/usr/lib/wsl/lib` to the guest loader
search path and create missing guest loader configuration for that directory.
An explicit `LD_LIBRARY_PATH` override takes precedence. Programs that run
with secure execution use the guest's loader configuration and cache.
If the guest needs a loader cache refresh, run `ldconfig` from inside that
session.

### run

```
chroot-distro run [OPTIONS] CONTAINER [-- ARG ...]
```

Run the start command (Entrypoint/Cmd) defined by the container's image, like `docker run`. Mainly for server images (nginx, nextcloud, databases). Only works for containers installed from Docker/OCI images.

`run` is the only way into an image that ships no shell (`scratch`, distroless): `login` refuses those and points here.

Foreground `run` uses the same [terminal output handling as `login`](#login).
Display forwarding uses the same account rules as [`login`](#login).
`run` uses the requested working directory, the image's working directory,
or `/` in that order. It reports a startup error if the chosen directory
cannot be entered. Its environment overrides apply to the command it starts.

`run` accepts all `login` options above, plus:

| Option                    | Description                                                                                                                             |
| ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `--entrypoint EXECUTABLE` | Run this program instead of the image's Entrypoint. Arguments after `--` become its arguments.                                          |
| `-d`, `--detach`          | Run in the background and return immediately. Output goes to a log file (path is printed). Stop it with `chroot-distro kill CONTAINER`. |

Detached runs append to the container's existing log. New logs have owner-only
permissions. A linked, non-regular, or untrusted log stops startup. The PID
printed on startup is the guest's host PID. The session disappears from `ps`
when the guest exits. Mounts left behind are cleaned by `kill`, `unmount`, or the
next launch when the container is idle.

```sh
chroot-distro run nextcloud
chroot-distro run -d nextcloud
```

### list

```
chroot-distro list [OPTIONS]
Aliases: li, ls
```

Show installed containers with their size, image source, and whether they are in use.
Rooted reports check live sessions and command locks. On Termux, unelevated
`list` can report visible command locks, and `ps` verifies live sessions.
Text and JSON report incomplete containers separately. Quiet output includes
only usable container names. If a manifest is damaged, the container stays in
the report. JSON puts the diagnostic in `metadata_error` on that row.

| Option            | Description                                                                                                                                   |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `-v`, `--verbose` | Also show image details: source URL, image type, default user, working directory, and exposed ports.                                          |
| `-q`, `--quiet`   | Print only container names, one per line.                                                                                                     |
| `--json`          | Print one JSON document on stdout instead of the table, with every field `-v` shows plus `size_bytes`. Mutually exclusive with `-v` and `-q`. |

### ps

```
chroot-distro ps [OPTIONS]
```

Show active sessions: host-visible guest PID, container, type (`login` or `run`),
user, uptime, and command. Detached sessions are marked with `*`. The command
elevates on Linux and Termux to verify session and process identities.

| Option          | Description                                                                                                                                         |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-q`, `--quiet` | Print only PIDs, one per line. Useful in scripts.                                                                                                   |
| `--json`        | Print one JSON document on stdout: every session record with `uptime_seconds`, plus orphaned processes per container. Mutually exclusive with `-q`. |

### copy

```
chroot-distro copy [OPTIONS] [CONTAINER:]SRC [CONTAINER:]DEST
Aliases: cp
```

Copy files between the host and a container, or between two containers. Container paths use the `name:path` form.
Both `copy` and `sync` accept a standalone `--` before a path that begins with a dash, for example `chroot-distro copy -- source --`.

Ownership (numeric uid/gid), permissions and timestamps are preserved; `--chown` sets the owner by name on the destination side instead. Symlinks are copied as symlinks; hardlinks become independent copies; device nodes, FIFOs and sockets are skipped with a warning.

Keep the source idle during a cross-filesystem move. The command publishes a complete copy before removing the source. If it detects a source change or removal fails, it reports the failure and gives the recovery path if it could not restore the source at its original name. A same-filesystem move with `--chown` returns an error if an entry cannot be changed safely, such as a file with multiple hardlinks or an entry on a nested mount. The rename has already happened at that point.

| Option                 | Description                                                                                                                                                                                                                          |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `-r`, `--recursive`    | Copy folders with everything inside them.                                                                                                                                                                                            |
| `-m`, `--move`         | Move instead of copy (source is deleted after).                                                                                                                                                                                      |
| `--chown USER[:GROUP]` | Give every transferred entry this owner instead of the source's ids. Names are looked up on the destination side, so `--chown arif` means whatever `arif` is there. Numbers are used as they stand; `:GROUP` changes only the group. |
| `-v`, `--verbose`      | Show each copied file.                                                                                                                                                                                                               |
| `-q`, `--quiet`        | Hide progress and informational output.                                                                                                                                                                                                                    |

```sh
chroot-distro copy ./file.txt ubuntu:/root/file.txt
chroot-distro copy -r ./project ubuntu:/home/user/ --chown user
```

### sync

```
chroot-distro sync [OPTIONS] [CONTAINER:]SRC [CONTAINER:]DEST
```

Like `copy`, but only transfers files that changed. Always recursive. Files are compared by size and modification time. Metadata-only changes (permissions, timestamps) are applied without rewriting the file.

If a directory conflicts with another entry type, sync reports the conflict and preserves the existing entry. `--delete` requires a complete source scan, transfer and destination scan. Pruning stays on the selected destination mount.

| Option                 | Description                                                                                                                                                                                                                          |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `-c`, `--checksum`     | Compare by checksum instead of modification time. Slower but more precise.                                                                                                                                                           |
| `-d`, `--delete`       | Also delete files at the destination that no longer exist at the source.                                                                                                                                                             |
| `--chown USER[:GROUP]` | Give every transferred entry this owner instead of the source's ids. Names are looked up on the destination side, so `--chown arif` means whatever `arif` is there. Numbers are used as they stand; `:GROUP` changes only the group. |
| `-v`, `--verbose`      | Show each synced or deleted file.                                                                                                                                                                                                    |
| `-q`, `--quiet`        | Hide progress and informational output.                                                                                                                                                                                                                    |

```sh
chroot-distro sync ./dotfiles/ ubuntu:/home/user/ --chown user:user
```

### rename

```
chroot-distro rename OLDNAME NEWNAME
```

Rename an idle container and move its runtime data, including the detached run
log, to the new name. Both destination names must be free. The kernel and
filesystem must support rename without replacement. If an interrupted rename
left runtime data under the new name and the container under the original name,
inspect the two locations before retrying.

| Option          | Description       |
| --------------- | ----------------- |
| `-q`, `--quiet` | Hide progress and informational output. |

### unmount

```
chroot-distro unmount CONTAINER
Aliases: umount, um
```

Send SIGTERM to the sessions of a container, then SIGKILL to processes that
survive the grace period. Remove mounts after the guest processes stop. If
cleanup fails, retry `unmount` or use `kill`.

### kill

```
chroot-distro kill [--name] (CONTAINER | PID)
Aliases: k, stop
```

Force-stop a running container. A verified guest PID from `chroot-distro ps`
takes precedence over a numeric container name. Pass `--name` to select a
numeric name explicitly. The command uses the image's stop signal when it is
valid, otherwise SIGTERM, then sends SIGKILL to survivors. Once the processes
stop, the command removes the mounts, with forced unmount as a last resort.
Container data is kept.

Stopping a live guest requires descriptor-based signaling from the kernel.
On kernels without it, let the guest exit before unmounting the container.
If signaling or mount verification fails, the command reports the failure
and retains the cleanup state for a retry.

### reset

```
chroot-distro reset CONTAINER
```

Wipe a container and reinstall it from the registry tag recorded in its manifest.
All data inside is lost. An archive install needs a recorded registry tag for
reset. Older installations can still have the download URL in `manifest.json`.
`list` and `info` show `URL archive` for those entries, and `reset` refuses them
before removing any data. A failed reset that started clearing the rootfs leaves
the container incomplete and retains the registry tag for retry with `reset`.

| Option          | Description       |
| --------------- | ----------------- |
| `-q`, `--quiet` | Hide progress and informational output. |

### backup

```
chroot-distro backup [OPTIONS] CONTAINER
Aliases: bak, bkp
```

Save an idle, unmounted container as a TAR archive. It includes the rootfs files,
directories, symlinks, hardlinks, numeric ownership and permissions, and the
optional image manifest. Backup skips device nodes, FIFOs and sockets.
Without `--output`, the archive goes to stdout so you can pipe it.
If stdout is unavailable or its pipe closes during the backup, the command exits with status 1.

| Option                  | Description                                                                                                                 |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `-o`, `--output FILE`   | Publish a complete archive outside the container directory. Compression is inferred from extensions such as `.tar.gz`, `.tar.xz` or `.tar.zst`. Existing files are preserved. |
| `-c`, `--compress TYPE` | Force `gzip`, `bzip2`, `xz` or `none` compression. |
| `-v`, `--verbose`       | Show each archived file.                                                                                                    |
| `-q`, `--quiet`         | Hide progress and informational output.                                                                                                           |

```sh
chroot-distro backup ubuntu -o ubuntu.tar.xz
chroot-distro backup ubuntu | gpg -c > ubuntu.tar.gpg
```

> A backup archive also works as an [`install`](#install) source, which lets you bring it in under a new name with `--name`. `restore` reuses the name baked into the archive.

### restore

```
chroot-distro restore [OPTIONS] [BACKUP_FILE]
```

Bring back a container from a backup archive. Without a file, it reads from stdin.
Restore detects gzip, bzip2, xz, zstd and uncompressed tar automatically. It
reuses the container name stored in the archive and refuses to overwrite an
installed container. Remove that container first, or install the archive
under a new name with `install --name`.

If restore fails or is interrupted after extraction starts, `list` shows the container as incomplete. Repeat `restore` to clear the partial rootfs and retry. Unmount any mounts at or below the rootfs before retrying.

Restore expects the layout written by `backup`, with files under `<name>/rootfs/` and an optional `<name>/manifest.json`. The first path component is the container name, including when it is `installed-rootfs`.

Restore warns and skips invalid JSON manifests and manifests larger than 16 MiB.
Hardlinks are restored as independent copies. Extracted files and directories
get new timestamps.

The tar archive must end with two zero blocks and may include zero padding. Restore reads through the end of the stream and checks for compression errors before marking the container installed. When piping a backup, the producer must close its output.

| Option            | Description               |
| ----------------- | ------------------------- |
| `-v`, `--verbose` | Show each extracted file. |
| `-q`, `--quiet`   | Hide progress and informational output.         |

```sh
chroot-distro restore ubuntu.tar.xz
gpg -d ubuntu.tar.gpg | chroot-distro restore
```

### diff

```
chroot-distro diff [OPTIONS] CONTAINER
```

Show what changed inside a container compared to its original image, like `docker diff`. `A` means added, `C` changed, `D` deleted. The comparison checks regular file contents, file and directory permissions, ownership and symlink targets. It ignores timestamps, extended attributes and special files. Files written during install or login can appear as differences.

The first comparison needs the original layers in the cache and temporary space on the container filesystem to rebuild the image. A saved baseline still works after `clear-cache`. Baselines made by older versions need a one-time rebuild from the original layers.

`diff` skips `/dev`, `/proc`, `/sys`, `/run`, `/tmp` and any other mounts visible in its mount namespace. It reads a live filesystem one entry at a time. Stop guest processes before comparing if you need a stable result.
The text output escapes backslashes and nonprintable characters in paths. The JSON document preserves the original paths.

| Option   | Description                                                                                                           |
| -------- | --------------------------------------------------------------------------------------------------------------------- |
| `--json` | Print one JSON document on stdout: the container name and its `added`, `modified` and `deleted` paths, each absolute. |

### search

```
chroot-distro search [OPTIONS] TERM
Aliases: find, se
```

Search Docker Hub. Shows image name, stars, official status, and a short description.

| Option            | Description                                 |
| ----------------- | ------------------------------------------- |
| `-l`, `--limit N` | Show up to N results (default 25, max 100). |
| `-q`, `--quiet`   | Hide progress and informational output.                           |

### info

```
chroot-distro info [OPTIONS]
Aliases: version-info, nf
```

| Option   | Description                                                                                      |
| -------- | ------------------------------------------------------------------------------------------------ |
| `--json` | Print the same report as one JSON document on stdout, one key per section the text report shows. |

Print a diagnostics report: versions, host details, capabilities, kernel support, installed containers, and basic health checks. Attach it when filing a bug report.

It always runs as root. The kernel support section is probed by trying each feature, not read from a kernel build config. A `scratch` or distroless image ships no shell, so its architecture is read from the image manifest instead.

### help

```
chroot-distro help [COMMAND]
Aliases: h, he, hel
```

Show detailed help for a command or alias, or general usage when no command is given.
For example, `chroot-distro help info` shows the same page as `chroot-distro info --help`.

### build

```
chroot-distro build [OPTIONS] [PATH]
```

Build an image from a Dockerfile, like `docker build` but without Docker. `PATH` is the folder with your Dockerfile (default: current folder). The result is stored locally, so `chroot-distro install <tag>` installs it offline.

| Option                            | Description                                                                                                                                                                            |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-f`, `--file PATH`               | Use a Dockerfile at a different location. Pass `-` to read it from stdin.                                                                                                              |
| `-t`, `--tag REF`                 | Name the image (like `myapp:1.0`), without a digest. Can be given more than once.                                                                                                      |
| `--build-arg K=V`                 | Set a build-time `ARG`. Can be given more than once.                                                                                                                                   |
| `--build-context name=VALUE`      | Give a name to another source the Dockerfile can use. `VALUE` is a local folder or an image reference. See [Named build contexts](#named-build-contexts). Can be given more than once. |
| `-a`, `--architecture ARCH`       | Build for a different CPU type. Default is your host's CPU. The one-platform spelling of `--platform`.                                                                                 |
| `--platform LIST`                 | Build one image per platform, comma-separated (`linux/amd64,linux/arm64`). Can be given more than once.                                                                                |
| `--target STAGE`                  | Stop at a named stage of a multi-stage build.                                                                                                                                          |
| `-o`, `--output FILE`             | Also save the image as an OCI tarball (`.oci.tar`, `.oci.tar.gz`, `.oci.tar.xz`). Can be given more than once.                                                                         |
| `--export type=...,dest=...`      | Export the rootfs itself: `type=local,dest=DIR` as a directory, `type=tar,dest=FILE` as a plain tarball. A platform runnable on the host is selected from a matrix. More than once.                                   |
| `--install-as NAME`               | Install the built image under a new container name after the build.                                                                                                                      |
| `--secret id=NAME[,src=PATH]`     | Mount a secret for a RUN step. Without `src=`, read it from the environment variable `NAME`. A step can copy that data into the image. |
| `--ssh ID[=SOCK]`                 | Give an SSH agent socket to `RUN --mount=type=ssh` steps. Default socket is `$SSH_AUTH_SOCK`.                                                                                          |
| `--no-cache`                      | Rebuild every step from scratch instead of reusing cached steps.                                                                                                                       |
| `--allow-insecure`                | Allow untrusted certificates and plain HTTP when importing or exporting registry build cache. Docker Hub always uses verified HTTPS. |
| `--cache-from type=local,src=DIR` | Reuse the cached steps a `--cache-to` saved in `DIR`. `type=registry,ref=REF` reads a registry instead. Can be given more than once.                                                   |
| `--cache-to type=local,dest=DIR`  | Save this build's cached steps into `DIR`. `type=registry,ref=REF` pushes them to a registry. Can be given more than once.                                                             |
| `--progress MODE`                 | Output style: `auto`, `plain`, `tty`, or `rawjson`.                                                                                                                                    |
| `-v`, `--verbose`                 | Show each instruction and full `RUN` output.                                                                                                                                           |
| `-q`, `--quiet`                   | Hide build progress and RUN stdout. RUN stderr remains visible. |

`RUN` steps need root because they execute inside the half-built image.

#### Dockerfile support

Every instruction is supported: `ADD`, `ARG`, `CMD`, `COPY`, `ENTRYPOINT`, `ENV`, `EXPOSE`, `FROM`, `HEALTHCHECK`, `LABEL`, `MAINTAINER`, `ONBUILD`, `RUN`, `SHELL`, `STOPSIGNAL`, `USER`, `VOLUME`, `WORKDIR`. So are multi-stage builds with named stages, `ARG` and `ENV` expansion, the `# escape` and `# check` parser directives, and here-docs.

| Feature              | What it does here                                                                                                                                                   |
| -------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `RUN --mount`        | `type=bind`, `cache`, `tmpfs`, `secret` and `ssh`. Every field is variable-expanded, so `target=$DIR` works.                                                        |
| `RUN --network`      | `host` and `default`. The container always shares your network.                                                                                                     |
| `COPY` / `ADD` flags | `--from`, `--chown`, `--chmod`, and `--parents` on `COPY`.                                                                                                          |
| `ADD` sources        | Files, folders, `http://` and `https://` URLs, and tar archives, which are unpacked as Docker unpacks them.                                                         |
| Here-docs            | On `RUN`, `COPY` and `ADD`. A `RUN` body starting with `#!` runs as a script under the interpreter it names; a `COPY <<EOF /etc/conf` writes the body to that file. |
| `ONBUILD`            | Recorded for whoever builds `FROM` your image. Triggers fire once, for the next build, and are not passed on again.                                                 |
| `HEALTHCHECK`        | Recorded in the image, options and all, for a runtime that runs checks. chroot-distro never runs one.                                                               |
| `SHELL`              | Sets what a shell-form `RUN`, `CMD` and `ENTRYPOINT` are wrapped in. JSON form only, like Docker.                                                                   |

These fail with a clear error rather than being ignored:

| Not supported                                             | Reason                                                                                                                                    |
| --------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `RUN --network=none`                                      | Needs network namespaces, which chroot-distro does not provide.                                                                           |
| `RUN --security`                                          | Comes after the isolation work.                                                                                                           |
| `COPY --link`                                             | A BuildKit-only way of rebasing layers.                                                                                                   |
| `COPY --checksum`, `ADD --keep-git-dir`                   | Not implemented.                                                                                                                          |
| `ADD` or `--build-context` from a git repository          | Not implemented. The error names the alternative: the host's archive URL for `ADD`, or a checkout passed as a local folder for a context. |
| `--cache-from`/`--cache-to` other than `local`/`registry` | Those two are what move a cache, see [Cache import and export](#cache-import-and-export).                                                 |
| Provenance, SBOM, and remote build contexts               | Not implemented.                                                                                                                          |

A `# syntax=` line naming anything but `docker/dockerfile` asks for a frontend program that this cannot fetch or run. The build warns and reads the file as an ordinary Dockerfile.

For raw JSON progress, stdout contains only JSON events. Guest stdout and stderr both go to stderr.
With `CD_JSON=1`, the other progress modes write JSON events to stderr and keep guest output on its usual streams.

A missing secret or SSH agent is skipped unless its mount declares `required=true`. Secret files are read-only and are removed after the step.

A `.dockerignore` file in the context excludes files from `COPY` and `ADD`: `*` and `?` stop at a `/`, `**` spans any number of folders, `!` puts a file back, the last matching line decides, and naming a folder covers everything inside it.

#### Named build contexts

`--build-context name=VALUE` lets the Dockerfile pull from somewhere other than the folder you passed to `build`, the way `docker buildx` does:

```sh
chroot-distro build -t myapp --build-context assets=../shared-assets .
```

A Dockerfile then refers to the name from `FROM` or from `COPY --from=`:

```dockerfile
FROM alpine
COPY --from=assets logo.png /usr/share/myapp/
FROM assets AS bundled
```

The value is a local folder or an image reference. A folder is read like the main build context, with its own `.dockerignore`; a stage `FROM` one starts empty and copies the folder in. An image reference is pulled and used as a base. A stage declared with `AS` in the same Dockerfile still wins over a same-named context, as in Docker. Git URLs are refused (there is no git client here): clone the repository yourself and pass the checkout as a local folder.

#### Platforms and output

`FROM --platform` picks one stage's platform, so `FROM --platform=$BUILDPLATFORM` builds that stage for your own CPU while the image stays on the build's platform. `TARGETPLATFORM`, `TARGETARCH` and the other `BUILD*`/`TARGET*` names are set automatically; a bare `ARG TARGETARCH` inside a stage is what lets a `RUN` there read one.

`--platform linux/amd64,linux/arm64` builds one image per platform, one after another, in the order you asked. Two spellings of one platform (`linux/arm64` and `linux/aarch64`) are one image. Each platform is built on its own; if one fails, the build stops and publishes nothing.

Where those images end up:

- `--output` writes one archive holding an OCI image index over every platform, sharing common layers. `docker load` reads the first platform out of it; `chroot-distro install FILE` picks the one matching your CPU.
- Every `--tag` records every platform in the local cache: `install myapp:1.0` installs yours, `install myapp:1.0 -a arm64` the other.
- `--install-as` installs one container, so it takes the platform your host can run and refuses a set with nothing your host runs.

Each output is published separately after all platform builds succeed. If a later
export or install fails, earlier outputs and published tags remain available.

```sh
chroot-distro build -t myapp:1.0 --install-as myapp .
chroot-distro build -t myapp:1.0 --platform linux/amd64,linux/arm64 -o myapp.oci.tar .
```

#### Exporting the rootfs

`--output` writes the image: the manifest, config and layers a registry or `docker load` reads. To get the filesystem alone, use `--export`, which writes the rootfs for your own CPU's platform:

```sh
chroot-distro build -t myapp:1.0 --export type=tar,dest=rootfs.tar.gz .
chroot-distro build -t myapp:1.0 --export type=local,dest=./rootfs .
```

`type=tar` writes a plain tarball (compression picked from the extension), `type=local` a plain directory. Both hold the rootfs the image describes and nothing else: no manifest, no layer blobs. Ownership stays numeric, so an image built for a non-root user extracts correctly. Neither destination may already exist. A zero-layer image exports an empty directory or tarball.

#### Cache import and export

RUN steps with bind mounts or requested namespace isolation execute again on
each build. Other RUN steps can reuse cache entries whose execution inputs and
layer bytes match.

`build` remembers every `RUN` it executed, but only on the machine that ran it. `--cache-to` writes what this build's steps produced somewhere else, and `--cache-from` reads it back, so a fresh CI runner can start with the cache the last one finished with.

```sh
# A folder on disk
chroot-distro build -t myapp:1.0 \
    --cache-from type=local,src=.buildcache \
    --cache-to type=local,dest=.buildcache .

# A registry, for a cache shared across machines
chroot-distro build -t myapp:1.0 \
    --cache-from type=registry,ref=ghcr.io/me/myapp-cache:latest \
    --cache-to type=registry,ref=ghcr.io/me/myapp-cache:latest .
```

Both backends hold the same document with a `build-cache.json` listing the steps and one blob per layer. `type=local` keeps it in a folder (`src=` or `dest=`). `type=registry` stores it as a single OCI artifact at `ref=`. Use a tag reference such as `ghcr.io/me/cache:latest`. Omitting the tag selects `latest`. Set `CD_DOCKER_AUTH` for a private registry. You can repeat either backend and import what the other exported.

- Only the steps this build ran are exported, and an export only adds to what the target already holds; delete the target to start over.
- A folder that is not there yet imports nothing (no error); one that is there and is not a cache folder stops the build.
- Layers are checksum-checked on the way in, but the source can still lie about which step a layer belongs to, so point `--cache-from` only at one you trust.
- `--no-cache` skips the import; the export still runs.

### push

```
chroot-distro push [OPTIONS] IMAGE
```

Upload an image you built with `build -t` to Docker Hub or another registry.
Layers already on the registry are skipped. Images built from `scratch` with
no filesystem layers can be pushed too.

Each push publishes one platform to the tag. For a multi-platform build, use
`--architecture` to choose the platform. Pushing another platform to the same
tag replaces that tag's manifest. Use `build -o` to write an OCI archive with
the multi-platform index.

| Option                      | Description                                                                                                                                                |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-a`, `--architecture ARCH` | Push the image built for that CPU type. Default is your host's CPU.                                                                                        |
| `--allow-insecure`          | Permit insecure transport: an untrusted certificate, or a redirect from HTTPS to plain HTTP. Only for registries you trust; Docker Hub is always verified. |
| `-q`, `--quiet`             | Hide progress and informational output.                                                                                                                                          |

Set `CD_DOCKER_AUTH=username:password` before pushing to a private repository. The password half can be a personal access token, which is what GHCR wants. A "too many requests" answer (HTTP 429) stops the push with a message saying whose limit it is; a short wait the registry asks for is waited out automatically.

### clear-cache

```
chroot-distro clear-cache [OPTIONS]
Aliases: clear, cl
```

Delete all cached downloads (image layers, manifests, build cache). The space estimate counts allocated blocks from cache files whose last link was removed. The command refuses to clear the cache while another command is using it. Registry installs fetch the image again after clearing. Containers with a recorded, verified `diff` baseline can still be compared.

| Option            | Description                                                                                     |
| ----------------- | ----------------------------------------------------------------------------------------------- |
| `--build-cache`   | Drop the build cache index and the layer blobs only it was pinning.                             |
| `--keep SIZE`     | With `--build-cache`, evict least-recently-used entries past `SIZE` instead of dropping it all. |
| `-v`, `--verbose` | Show each deleted file.                                                                         |
| `-q`, `--quiet`   | Hide progress and informational output.                                                                               |

Every `RUN` a build executes is recorded against the layer it produced, so a later build with the same inputs reuses it. Without a cap nothing evicts these entries, so the build cache only grows.

```sh
# Reclaim the build cache, keep the downloaded images
chroot-distro clear-cache --build-cache

# Or trim it to 500 MiB, dropping the least-recently-used steps first
chroot-distro clear-cache --build-cache --keep 500M
```

Without `--keep` this removes the index and then deletes the layers nothing else points at; the layers of images you still have are kept, and the next `build` re-runs every step. With `--keep`, only the least-recently-used entries past `SIZE` are evicted. It refuses to run while another `chroot-distro` command holds a lock. To skip cache lookups for a single build without deleting anything, use `build --no-cache`.

Set `CD_BUILD_CACHE_MAX` (for example `CD_BUILD_CACHE_MAX=1G`) and every `build` prunes itself against that cap when it finishes, so the cache stays bounded without a manual `clear-cache`.

A folder written by `build --cache-to` is yours, not part of this cache; delete it yourself when you want it gone.

### remove

```
chroot-distro remove [OPTIONS] CONTAINER
Aliases: rm
```

Delete a container and all its data. There is no confirmation and no undo. Active sessions are unmounted first.

Removal refuses symlinks in storage below the configured Linux data directory
or Termux prefix. Runtime data is deleted before the container tree. If runtime
cleanup fails, the container is kept so you can correct the error and retry.
Once container deletion starts, a partial tree appears as incomplete in
`list`. Run `remove` again to clear it.

| Option            | Description             |
| ----------------- | ----------------------- |
| `-v`, `--verbose` | Show each deleted file. |
| `-q`, `--quiet`   | Hide progress and informational output.       |

## JSON output

`list`, `ps`, `diff` and `info` take `--json` and write one JSON document to stdout. Human output, progress and warnings stay on stderr, so `chroot-distro list --json | jq .` works without filtering.

Set `CD_JSON=1` to enable JSON for output produced by chroot-distro across
commands. Put `export CD_JSON=1` in your shell session or set it for one command.

```sh
CD_JSON=1 chroot-distro list 2>diagnostics.jsonl | jq .
```

The four reporting commands use their existing stdout schemas. Quiet `list` and
`ps` put their results in `names` and `pids` arrays. `--version` returns `program`
and `version`, and `--get-chroot-cmd` returns `argv` and `shell_command`.

Help, messages, warnings, errors and progress are JSON lines on stderr. Each
diagnostic has `schema`, `level` and `message`. Build events have their own
fields, including `kind`, and go to stderr unless `--progress=rawjson` sends
them to stdout. Other commands may only produce diagnostics or an exit status.

Guest output, elevation tool output and streamed backup archives keep their
formats. Guest output can share a descriptor with CLI diagnostics, so a combined
stream can contain both JSON and raw bytes. To return to human output, unset
`CD_JSON` or set it to `0`.

Every document, success or failure, is an object carrying the schema version and the command that produced it:

```jsonc
{"schema": 1, "command": "list", "containers": [ ... ], "incomplete": []}

// on failure, exit code 1
{"schema": 1, "command": "diff", "error": "container 'nope' is not installed."}
```

If an elevation tool fails before starting chroot-distro as root, that tool
controls the diagnostic and exit status. In that case stdout may be empty.
Failures handled by chroot-distro, including failure to launch the elevation
tool, use the JSON error document.

Human `list` and `ps` tables, backup messages, and plain and TTY build events
escape control characters in names and other values they display. Displayed
container names and filesystem paths also escape literal backslashes.
JSON output and tar archives preserve the original values.

Error diagnostics on stderr escape control characters and remain visible when
the JSON error document cannot be written. If stdout is unavailable or
its pipe closes while writing a JSON document, the version line, quiet `list`
or `ps` output, `--get-chroot-cmd` output, or raw JSON build events,
chroot-distro exits with status 1.

`schema` is bumped only when a key is renamed, removed or changes type, so a consumer can ignore keys it does not know and keep working. Field rules: a byte count is an integer named `*_bytes` with its formatted twin beside it, a duration is `*_seconds`, a path is absolute, a flag is a real `true`/`false`, an unknown value is `null`, and a list is always present even when empty.

```sh
chroot-distro list --json | jq -r '.containers[] | "\(.name) \(.status)"'
chroot-distro ps --json | jq '.sessions[] | select(.detached)'
chroot-distro diff ubuntu --json | jq -r '.added[]'
```

## Storage layout

Everything lives in one data folder, plus a cache folder that is separate on Linux
and nested inside the data folder on Termux:

| Platform      | Data folder                      | Cache folder                           |
| ------------- | -------------------------------- | -------------------------------------- |
| Termux        | `$PREFIX/var/lib/chroot-distro/` | `$PREFIX/var/lib/chroot-distro/cache/` |
| Regular Linux | `~/.local/share/chroot-distro/`  | `~/.cache/chroot-distro/`              |

On regular Linux, commands that access the store run as root. The default
folders are usually under `/root/`. Set `XDG_DATA_HOME` and `XDG_CACHE_HOME`
to use other base directories. If a previous sudo invocation used your home
directory, point those variables to the previous bases, typically your
`.local/share` and `.cache`, to reopen that store.

Shell completion reads container names with your shell's permissions. On
regular Linux, an unelevated shell uses the root account's data directory
unless you set `XDG_DATA_HOME` to another base. If your shell cannot read the
store, run `chroot-distro list --quiet` to see the installed names.

Inside the data folder:

| Path                              | Contents                                   |
| --------------------------------- | ------------------------------------------ |
| `containers/<name>/rootfs/`       | The container's filesystem                 |
| `containers/<name>/manifest.json` | Image info used by `reset` and `run`       |
| `locks/`                          | Legacy locks and advisory command details  |

Container lock files remain after `remove` and are reused if you reinstall
with the same name. Separate `.info` files provide advisory holder details.
If a command reports an unexpected lock entry, stop other `chroot-distro`
commands and inspect the entry before removing it.

Container and session coordination, saved mount options, namespace holder
records, build targets and locked RUN caches use protected host storage under
`/run/chroot-distro` on Linux and `/mnt/chroot-distro` on Termux. Container
and lifecycle locks are host-wide per name. Build and push share a lock per
canonical image reference and architecture. A `RUN --mount=type=cache,sharing=locked`
step waits for any build holding the same cache ID, or target if no ID is set.
These locks also coordinate across separate data directories. Commands that
use the image cache share one host-wide lock for cache cleanup. Stop older
running commands before changing versions so every command uses the same
lock identity. Only live reservations for the same mount
generation allow another login to inherit its sharing flags, binds and
environment. If an older release left running guest processes, `ps` can show
them as untracked. Stop them before starting a new session to refresh its
mount options.

Inside the cache folder:

| Path             | Contents                   |
| ---------------- | -------------------------- |
| `oci_layers/`    | Downloaded image layers    |
| `oci_manifests/` | Downloaded image manifests |

## Environment variables

All of these are optional.

| Variable                          | Effect                                                                                                                                                                                                                             |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CD_DOCKER_AUTH`                  | Registry login as `username:password`, where the password is a personal access token on most registries. The colon is required, so a bare token is refused. Used by `install`, `build`, and `push`.                                |
| `CD_DOWNLOAD_WORKERS`             | Maximum parallel download workers (default 4, max 10). They can fetch layers or byte ranges.                                                                                                                                                                           |
| `CD_DOWNLOAD_RATE_LIMIT`          | Download speed limit, like `5M` for 5 MiB/s. Default is unlimited.                                                                                                                                                                 |
| `CD_DOWNLOAD_MAX_RETRIES`         | Retries per failed download (default 3, max 20).                                                                                                                                                                                   |
| `CD_BUILD_CACHE_MAX`              | Build-cache size cap, like `1G`. A `build` prunes least-recently-used steps past it once it finishes. Default is no cap.                                                                                                           |
| `CD_USER`                         | Default user for `login`/`run` when `--user` is not given.                                                                                                                                                                         |
| `CD_WORKDIR`                      | Default working directory for `login`/`run` when `--work-dir` is not given.                                                                                                                                                        |
| `CD_ENV`                          | Extra guest environment variables, one `VAR=VALUE` per line. `--env` wins on conflict.                                                                                                                                             |
| `CD_ENTRYPOINT`                   | Default entrypoint for `run` when `--entrypoint` is not given.                                                                                                                                                                     |
| `CD_USE_NS`                       | Set to `1` to request namespaces for `login`, `run` and build `RUN` steps. Login and run keep their normal bind set. Build uses the minimal set.                                                                                                          |
| `CD_USE_ISOLATION`                | Set to `1` to force maximum isolation, same as `--isolated`. For `build`, which has no flag, it isolates the `RUN` steps; wins over `CD_USE_NS` when both are set.                                                                 |
| `CD_NO_NEW_PRIVS`                 | Set to `1` to require `PR_SET_NO_NEW_PRIVS` for guest commands, including build `RUN`. Login and run also accept `--no-new-privs`. Kernel refusal stops the guest command.                                                                                |
| `CD_NO_SECCOMP`                   | Set to `1` to skip the guest seccomp denylist. It blocks calls such as `io_uring`, `bpf`, module loading, `keyctl`, raw I/O and x32 on x86-64. Kernel refusal warns and continues. |
| `CD_FORCE_NO_COLORS`              | Disable colored output.                                                                                                                                                                                                            |
| `CD_JSON`                        | Set to `1` for [JSON CLI output](#json-output).                                                                                                                                                                                    |
| `TERMUX__PREFIX`                  | Override the Termux prefix path.                                                                                                                                                                                                   |
| `TERMUX__HOME`                    | Override the Termux home path used by `--shared-home`.                                                                                                                                                                             |
| `TERMUX_APP__PACKAGE_NAME`        | Termux app package name (default `com.termux`).                                                                                                                                                                                    |
| `XDG_DATA_HOME`, `XDG_CACHE_HOME` | Move the data and cache folders on regular Linux.                                                                                                                                                                                  |

## Limitations

- **No full init systems.** `systemd` and similar will not work inside containers. Individual long-running programs are fine.
- **Isolation is partial.** `--isolated` covers mount, PID, UTS, and IPC namespaces (no network isolation). It is not a full container runtime like Docker or Podman.
- **`--isolated` writes land as the container UID.** On Linux, idmapping requires a shared range of at least 65,536 IDs assigned to root in the host's local `/etc/subuid` and `/etc/subgid` files and support on the rootfs filesystem. With idmapping, guest processes run under subordinate host IDs and files carry the IDs shown inside the guest. Android uses identity mapping by default when user namespaces work.
- **Default mode has no boundary.** Without `--isolated` or `CD_USE_NS` the guest runs as host root: `/proc` lists host processes, and `/proc/<pid>/root` reaches the host filesystem of any listed process. Check the reported namespace and mount fallbacks before relying on isolation.
- **The capability drop spares what desktop programs need.** The bounding set keeps `CAP_SYS_ADMIN` (mounts, FUSE) and `CAP_SYS_CHROOT` (the setuid sandbox helpers of Chromium and Electron). When a user namespace is unavailable, the guest retains these capabilities in the host user namespace.
- **Builds are not full BuildKit.** `RUN` steps execute under chroot, few BuildKit features are not supported so they are rejected with an error.
- **`push` is single-architecture.** `build --platform` produces several platforms at once, but each is pushed on its own with `push -a`.
- **Foreign architectures need the kernel's help.** Emulation goes through `binfmt_misc`, so a kernel built without `CONFIG_BINFMT_MISC` cannot run an image for another CPU. `chroot-distro info` reports it.
- **Backups capture files only.** Running programs are not saved by `backup`/`restore`.
- **Registry login is env-var only.** Set `CD_DOCKER_AUTH`. Docker's `config.json` credential helpers are not read.

## Donate

If this project is useful to you, tips in cryptocurrency are welcome:

**Bitcoin**

```
13Q7xf3qZ9xH81rS2gev8N4vD92L9wYiKH
```

**Ethereum / USDT (BEP20, ERC20)**

```
0x1d216cf986d95491a479ffe5415dff18dded7e71
```

**USDT (TRC20)**

```
TCjRKPLG4BgNdHibt2yeAwgaBZVB4JoPaD
```

**Dogecoin**

```
DJkMCnBAFG14TV3BqZKmbbjD8Pi1zKLLG6
```

---

## Issues and contributing

- **Bug reports**: https://github.com/sabamdarif/chroot-distro/issues
- **License**: GPL-3.0-only. See [LICENSE](LICENSE).

### Acknowledgments

- [proot-distro](https://github.com/termux/proot-distro) - cli design, inspiration, and a lot more. Commands and syntax are intentionally
  kept close to proot-distro's so the experience feels familiar, and substantial
  parts of the implementation are ported directly from it and adapted to fit
  this project.
- [pyLoad](https://github.com/pyload/pyload) - downloader improvements.
- [distrobox](https://github.com/89luca89/distrobox/) - shared-display option improvements.
- [Magisk-Modules-Alt-Repo/chroot-distro](https://github.com/Magisk-Modules-Alt-Repo/chroot-distro) - some info about chroot on android.
- [ravindu644/Ubuntu-Chroot](https://github.com/ravindu644/Ubuntu-Chroot) - some info about chroot on android.
