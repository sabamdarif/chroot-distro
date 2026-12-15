# Chroot-Distro

[![Repo Size](https://img.shields.io/github/repo-size/sabamdarif/chroot-distro)](https://github.com/sabamdarif/chroot-distro)
[![GitHub License](https://img.shields.io/github/license/sabamdarif/chroot-distro)](https://github.com/sabamdarif/chroot-distro/blob/main/LICENSE)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/chroot-distro?period=monthly&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=GREEN&left_text=downloads%2Fmonth)](https://pepy.tech/projects/chroot-distro)

Run Ubuntu, Debian, Alpine and other Linux distributions, on **Linux** or in **Termux**.
Open a shell, run a service such as Nginx, or build an image
from a Dockerfile. You do not need Docker or Podman.

**Needs root (administrator access) and Python 3.10 or newer.** By default,
programs in a container run as root and can access your device's files and
running programs. Use trusted images and Dockerfiles. See
[limitations](#limitations).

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

### Install on regular Linux

On Debian or Ubuntu:

```sh
sudo apt install python3-pip
sudo pip install chroot-distro --break-system-packages --root-user-action=ignore
```

Chroot-Distro asks for root access when needed. It tries `sudo`, `doas`,
`pkexec` and `su` in that order. Help, `version` and `search` do not need root.

### Install on Termux (Android)

Install Termux from [F-Droid](https://f-droid.org/en/packages/com.termux/) or
[GitHub Releases](https://github.com/termux/termux-app/releases/latest) on a rooted
Android device. Chroot-Distro gets root access through your root manager's `su`.

```sh
pkg install python
pip install chroot-distro
```

### Quick start

```sh
chroot-distro install ubuntu
chroot-distro login ubuntu
```

Type `exit` to leave the Ubuntu shell. Use `chroot-distro list` to see your
containers and `chroot-distro remove ubuntu` to delete this container.
Use [`run`](#run) to start a service such as Nginx.

## Commands reference

Use `chroot-distro COMMAND --help` (or `-h`) for command help and
`chroot-distro --version` (or `-V`) to see the version. Commands that support
`--quiet` hide progress and status messages. Warnings and errors still appear.

### install

```text
chroot-distro install [OPTIONS] IMAGE
Aliases: add, i, in, ins
```

Install an image such as `ubuntu:24.04` from Docker Hub or
`ghcr.io/org/image:tag` from another image registry. You can also use an archive
file (`./rootfs.tar.gz`) or a download link. Start local file paths with `./`
so the command reads them as files. A bare image name uses the `latest` tag.
Use `ubuntu@sha256:<digest>` to pin an image. If you also give a tag, the digest
selects the image. Pinned installs fetch metadata and reuse cached layers.

| Option                                       | What it does                                                                                                                       |
| -------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `-n`, `--name NAME`, `--override-alias NAME` | Set the container name. For archives, the default is the filename without its extension. Use `--name` if the link has no filename. |
| `-a`, `--architecture ARCH`                  | Choose a CPU type, such as `arm64` or `amd64`. Uses your device's CPU type by default.                                             |
| `--allow-insecure`                           | Allow downloads with untrusted HTTPS certificates or redirects to HTTP. Docker Hub still needs verified HTTPS.                     |
| `-q`, `--quiet`                              | Hide progress and status messages.                                                                                                 |

- To sign in for private images or after reaching Docker Hub's download limit,
  set [`CD_DOCKER_AUTH`](#environment-variables).
- An existing name accepts only the same registry/repository and CPU type.
  Change its tag to upgrade, for example `install -n ubuntu ubuntu:26.04`.
  **Reinstallation replaces the rootfs and loses local changes and packages.**
  Stop its sessions first. A different source requires `remove` or another name.
- Registry tags refresh before container state is created; digest requests stay
  pinned. Failed image lookups leave no new container or per-container lock.
- Retry an unfinished registry install with its saved source after unmounting,
  or use `remove`. Missing source metadata and archive retries require removal.

```sh
chroot-distro install --name alpine-dev alpine:latest
```

#### Emulators

To run an image for another CPU type, you need `binfmt_misc` kernel support
and an emulator for that CPU. Chroot-Distro can set up QEMU for you if you
install a static version, often called `qemu-user-static` on Linux.
Use `chroot-distro info` to check your setup.

### login

```text
chroot-distro login [OPTIONS] CONTAINER [-- COMMAND ...]
Aliases: sh
```

Open a shell inside the container. To run one command, put it and its options
after `--`. The second example shares your current folder read-only at `/work`.

```sh
chroot-distro login ubuntu -- uname -a
chroot-distro login ubuntu --bind "$PWD:/work:ro" --work-dir /work
```

| Option                              | What it does                                                                                                                                         |
| ----------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-u`, `--user USER`                 | Choose a container user by name or numeric ID. You can also give a group, such as `alice:staff`.                                                     |
| `-w`, `--work-dir PATH`             | Start in this container folder. If `login` cannot open it, it starts in `/`.                                                                         |
| `-e`, `--env VAR=VALUE`             | Set an environment variable inside the container. Repeat for more variables.                                                                         |
| `-b`, `--bind SRC[:DEST[:OPTIONS]]` | Share a folder or a single device under `/dev` with the container. Add `:ro` after the destination for read-only access. Repeat to share more paths. |
| `--shared-home`                     | Share your home folder with the container.                                                                                                           |
| `--shared-tmp`                      | Share your device's temporary folder. The container has its own `/tmp` by default.                                                                   |
| `--shared-display`, `--shared-x11`  | Let container apps open windows on your device through X11 or Wayland.                                                                               |
| `--isolated`, `--isolate`           | Ask Linux to separate mounts, process IDs, the hostname and communication between processes. Skip shared host folders, custom binds and USB mounts.  |
| `--minimal`                         | Use only basic mounts and a few environment variables. Cannot be used with `--isolated` or `CD_USE_ISOLATION=1`. Overrides `CD_USE_NS`.              |
| `--no-new-privs`                    | Stop programs from gaining extra permissions through setuid files or file capabilities. Use it for each session that needs it.                       |
| `--get-chroot-cmd`                  | Print a command to repeat this session's options. Run it from the same folder with the same shell environment.                                       |

- **Apps with windows.** `--shared-display` uses the host's `DISPLAY` and
  `WAYLAND_DISPLAY`. For an unset value, it checks local sockets in the X11
  socket directory and the user's Wayland runtime directory, including the
  standard Termux temporary directory. It uses the lowest display number that
  accepts a connection. Set `--env DISPLAY=:1` or `--env WAYLAND_DISPLAY=...`
  to choose a display yourself. Use `--bind` if its socket is outside the
  shared paths. Detection can start an on-demand Xwayland server.
- **Desktop permissions.** On Linux, `--shared-display` also shares sound and
  D-Bus. For permission errors with Wayland, sound or D-Bus, the guest user may
  need the same numeric user ID as your desktop account. If a connection stops
  working after a desktop service restarts, close and reopen the guest session.
- **Graphics on Linux.** Normal sessions can use your GPU and matching
  NVIDIA drivers. GPU sharing is off for containers that use an emulator and
  when you use `--minimal` or `--isolated`.
- **Opening another shell.** Use the same isolation settings as the running
  session. You can add folders or variables. Chroot-Distro skips folders that
  conflict with mounts already in use.
- **Guest commands on Termux.** Programs use paths inside the container
  independently of the host's `termux-exec` preload.
- **Legacy Android file-based encryption.** A guest gets a link to Android's
  keyring if its v1 rootfs needs it. On encrypted storage with a hidden policy,
  login looks up the ring by name if the key status query is unsupported. If
  Android denies both queries, the ring must contain a legacy fscrypt logon key.
  Use trusted guests here. The ring can hold keys for other Android storage.

### run

```text
chroot-distro run [OPTIONS] CONTAINER [-- ARG ...]
```

Start the default program in an installed Docker or OCI image. Use this
for services such as Nginx or images without a shell. Put any new
arguments after `--` to replace the image's default arguments (`Cmd`).

Use the [`login` options](#login), plus:

| Option                    | What it does                                                   |
| ------------------------- | -------------------------------------------------------------- |
| `--entrypoint EXECUTABLE` | Start a different program. Put its arguments after `--`.       |
| `-d`, `--detach`          | Run in the background. Print the process ID and log file path. |

`run` starts in the image's chosen folder, or `/` if none is set.
Use `--work-dir` to choose another folder. If `run` cannot open the folder,
it stops without starting the program.

```sh
chroot-distro install nginx:alpine
chroot-distro run -d nginx
chroot-distro ps
chroot-distro kill nginx
```

### list

```text
chroot-distro list [OPTIONS]
Aliases: li, ls
```

See installed containers, sizes and busy status (root required on Termux).
Unfinished installs/removals appear separately; Termux `-q` stays unprivileged.

| Option            | What it does                                                               |
| ----------------- | -------------------------------------------------------------------------- |
| `-v`, `--verbose` | Show image details, such as the default user and ports.                    |
| `-q`, `--quiet`   | Print one name per line. Skip unfinished containers.                       |
| `--json`          | Show details and sizes in bytes as JSON. Cannot be used with `-v` or `-q`. |

### ps

```text
chroot-distro ps [OPTIONS]
```

See running container commands, their users and how long they have been running.
Give `kill` a process ID (PID) to stop that process's container.
A `*` marks a background session started with `run --detach`.

| Option          | What it does                                                                                                  |
| --------------- | ------------------------------------------------------------------------------------------------------------- |
| `-q`, `--quiet` | Print one PID per line.                                                                                       |
| `--json`        | Show session details and processes still running without a tracked session as JSON. Cannot be used with `-q`. |

### copy

```text
chroot-distro copy [OPTIONS] [CONTAINER:]SRC [CONTAINER:]DEST
Aliases: cp
```

Copy files between your device and a container, or between two containers.
For a container file, use `name:path`, such as `ubuntu:/root/file.txt`.
Copies keep owners, permissions, timestamps and symbolic links.
Hard-linked files become separate copies.

| Option                 | What it does                                                                                        |
| ---------------------- | --------------------------------------------------------------------------------------------------- |
| `-r`, `--recursive`    | Copy a folder and everything inside it.                                                             |
| `-m`, `--move`         | Move files. When moving between filesystems, wait for the move to finish before changing the files. |
| `--chown USER[:GROUP]` | Set the owner by name or numeric ID from the destination. Use `:GROUP` to change only the group.    |
| `-v`, `--verbose`      | Show each copied file.                                                                              |
| `-q`, `--quiet`        | Hide progress and status messages.                                                                  |

With `--move` and `--chown` on the same filesystem, a file may move even if
the owner change fails. Check the destination before trying again.

```sh
chroot-distro copy ./file.txt ubuntu:/root/file.txt
chroot-distro copy -r ./project ubuntu:/home/user/ --chown user
```

### sync

```text
chroot-distro sync [OPTIONS] [CONTAINER:]SRC [CONTAINER:]DEST
```

Copy new and changed files from one folder to another, including subfolders.
Use `name:path` for container files. By default, `sync` checks each file's
size and last change time.

| Option                 | What it does                                                                                    |
| ---------------------- | ----------------------------------------------------------------------------------------------- |
| `-c`, `--checksum`     | Check file contents for changes, even when sizes and timestamps match.                          |
| `-d`, `--delete`       | After a successful sync, delete destination files and folders that are missing from the source. |
| `--chown USER[:GROUP]` | Set the owner as in [`copy`](#copy).                                                            |
| `-v`, `--verbose`      | Show each synced or deleted file.                                                               |
| `-q`, `--quiet`        | Hide progress and status messages.                                                              |

```sh
chroot-distro sync ./dotfiles/ ubuntu:/home/user/ --chown user:user
```

For `copy` or `sync`, put `--` before the paths if either starts with `-`.

### rename

```text
chroot-distro rename [-q] OLDNAME NEWNAME
```

Stop the container before renaming it. Choose a name that is not in use. The log
from `run --detach` moves with the container. Use `-q` or `--quiet` to hide
progress and status messages.

### unmount

```text
chroot-distro unmount CONTAINER
Aliases: umount, um
```

Ask the container's programs to stop, then force any remaining programs to stop.
Detach the guest mount trees and check that they are gone. If cleanup fails,
retry with `unmount` or `kill`.

### kill

```text
chroot-distro kill [--name] (CONTAINER | PID)
Aliases: k, stop
```

Ask programs to stop using the image's stop signal, or SIGTERM by default.
Force any programs still running to stop, then unmount the folders. You can
use a process ID from `ps`. Add `--name` if the container's name is a number.
If an older kernel cannot stop programs safely, wait for them to exit
before using `unmount`.

### reset

```text
chroot-distro reset [-q] [--allow-insecure] CONTAINER
```

**Delete local changes and packages** and reinstall the saved tag or digest.
Stop sessions first. Resolve metadata and download layers before clearing files.
Archive installs need a saved registry tag. Retry a failed reset with `reset`.
Use `-q` or `--quiet` to hide status messages. `--allow-insecure` permits HTTP
or untrusted certificates for a custom registry. Docker Hub requires verified
HTTPS.

### backup

```text
chroot-distro backup [OPTIONS] CONTAINER
Aliases: bak, bkp
```

Save a container's files and image settings in a tar archive. Stop and unmount
the container first. The backup skips device files, named pipes and sockets.
Use `--output` to save a file, or send the archive to another command with `|`.

| Option                  | What it does                                                                                               |
| ----------------------- | ---------------------------------------------------------------------------------------------------------- |
| `-o`, `--output FILE`   | Save to a new file outside the container. Use an extension such as `.tar.xz` or `.tar.zst` to compress it. |
| `-c`, `--compress TYPE` | Choose `gzip`, `bzip2`, `xz` or `none` instead of using the file extension.                                |
| `-v`, `--verbose`       | Show each file added to the archive.                                                                       |
| `-q`, `--quiet`         | Hide progress and status messages.                                                                         |

```sh
chroot-distro backup ubuntu -o ubuntu.tar.xz
chroot-distro backup ubuntu | gpg -c > ubuntu.tar.gpg
```

### restore

```text
chroot-distro restore [OPTIONS] [BACKUP_FILE]
```

Restore a backup with its original container name. Give a backup file
or pipe the archive into `restore` with `|`. If the name is in use, use
`install --name NEWNAME BACKUP_FILE` to install the files under a new name.

| Option            | What it does                           |
| ----------------- | -------------------------------------- |
| `-v`, `--verbose` | Show each file taken from the archive. |
| `-q`, `--quiet`   | Hide progress and status messages.     |

```sh
chroot-distro restore ubuntu.tar.xz
gpg -d ubuntu.tar.gpg | chroot-distro restore
```

If a restore stops before finishing, unmount any folders still mounted inside
the container and run `restore` again. When using a pipe, `restore` waits for
the other command to finish sending the archive.

### diff

```text
chroot-distro diff [--json] CONTAINER
```

See file changes since you installed the image. The text output marks files
with `A` for added, `C` for changed and `D` for deleted. `--json` lists full
container paths under `added`, `modified` and `deleted`.

The first check needs the original image layers in the cache and enough disk
space to unpack them. `diff` saves a copy for later checks, so it still works
after `clear-cache`. Stop container programs that might change files during
the check. `diff` skips mounted folders, timestamps, extended attributes
and special files.

### search

```text
chroot-distro search [OPTIONS] TERM
Aliases: find, se
```

Search Docker Hub with retries for temporary rate limits. `-l N` or `--limit N`
sets the limit (default 25, max 100). `-q` or `--quiet` hides status messages.

### info

```text
chroot-distro info [--json]
Aliases: version-info, nf
```

Show the program version, device details and available kernel features.
Include this report when reporting a bug. Use `--json` for scripts.

### help

```text
chroot-distro help [COMMAND]
Aliases: h, he, hel
```

Show basic help or help for a command or alias. For example,
`chroot-distro help login`.

### build

```text
chroot-distro build [OPTIONS] [PATH]
```

Build an image from a Dockerfile. `PATH` is the folder with the build files,
usually including the Dockerfile. The build uses your current folder by default.
After building with `-t myapp:1.0`, use `chroot-distro install myapp:1.0`
to install the image without downloading it again.

```sh
chroot-distro build -t myapp:1.0 --install-as myapp .
chroot-distro build -t myapp:1.0 --platform linux/amd64,linux/arm64 -o myapp.oci.tar .
```

| Option                                 | What it does                                                                                                    |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `-f`, `--file PATH`                    | Choose a Dockerfile. Use `-` to read it from a pipe.                                                            |
| `-t`, `--tag REF`                      | Set an image name and tag, such as `myapp:1.0`. Repeat for more names.                                          |
| `--build-arg KEY[=VALUE]`              | Set a Dockerfile `ARG`. Give just `KEY` to use the matching environment variable's value.                       |
| `--build-context name=VALUE`           | Let the Dockerfile read from [another folder or image](#named-build-contexts).                                  |
| `-a`, `--architecture ARCH`            | Build for one CPU type. Uses your device's CPU type by default.                                                 |
| `--platform LIST`                      | Build for each platform in a comma-separated list, such as `linux/amd64,linux/arm64`.                           |
| `--target STAGE`                       | Stop at the named build stage.                                                                                  |
| `-o`, `--output FILE`                  | Save an OCI image archive (`.oci.tar`, `.oci.tar.gz` or `.oci.tar.xz`).                                         |
| `--export type=...,dest=...`           | [Save the image's files](#exporting-the-rootfs) as a folder or tar archive.                                     |
| `--install-as NAME`                    | Install the built image as a new container.                                                                     |
| `--secret id=NAME[,src=PATH]`          | Give a build step a secret from a file or environment variable `NAME`. A step can copy it into the final image. |
| `--ssh [ID[=SOCK]]`                    | Let `RUN --mount=type=ssh` use your SSH agent. Uses `$SSH_AUTH_SOCK` by default.                                |
| `--cache-from SPEC`, `--cache-to SPEC` | [Load or save build results](#cache-import-and-export) to reuse them.                                           |
| `--no-cache`                           | Build without reusing saved steps.                                                                              |
| `--allow-insecure`                     | Allow untrusted certificates or HTTP for registry build caches. Docker Hub still needs verified HTTPS.          |
| `--progress MODE`                      | Choose automatic (`auto`), plain text (`plain`), terminal (`tty`) or JSON (`rawjson`) output.                   |
| `-v`, `--verbose`                      | Show each instruction and all `RUN` output.                                                                     |
| `-q`, `--quiet`                        | Hide build progress and standard output from `RUN`.                                                             |

#### Dockerfile support

- Supports Dockerfile instructions, builds with several stages, here-docs,
  `.dockerignore` and the `escape` and `check` parser directives.
- `RUN --mount` supports `bind`, `cache`, `tmpfs`, `secret` and `ssh`. Missing
  secrets or SSH agents stop the build only if `required=true` is set.
- `COPY` and `ADD` support `--from`, `--chown` and `--chmod`. `COPY` supports
  `--parents` too. `ADD` can read HTTP(S) links and local archives.
- Builds use your device's network. `RUN --network=none`, `RUN --security`,
  `COPY --link`, `COPY --checksum`, `ADD --keep-git-dir`, Git sources,
  remote build contexts, SBOM and provenance are not supported.
- Chroot-Distro saves `HEALTHCHECK` in the image but does not run the check.
  A custom `# syntax` line causes a warning. The built-in Dockerfile builder
  still builds the image.

#### Named build contexts

Give another folder or image a name so the Dockerfile can read from it.
This example names `../shared-assets` as `assets`, then copies `logo.png`
from that folder.

```sh
chroot-distro build -t myapp --build-context assets=../shared-assets .
```

```dockerfile
FROM alpine
COPY --from=assets logo.png /usr/share/myapp/
```

You can also use the name in `FROM`. Each local folder can have its own
`.dockerignore`. If a stage has the same name, the Dockerfile uses that stage.
Dockerfile image sources and named image contexts accept pins such as
`alpine@sha256:<digest>`.

#### Platforms and output

`FROM --platform=$BUILDPLATFORM` builds a stage for your device's CPU type.
Add `ARG TARGETARCH` to a stage if a `RUN` command needs the final image's CPU
type. To run programs for another CPU during a build,
[set up an emulator](#emulators).

When building for several platforms, each tag and OCI archive contains all
of them. Use `install -a ARCH IMAGE` to choose one. File exports and
`--install-as` use one platform your device can run. The build saves results
only after every platform finishes. If a later export fails, the files
already saved are still usable.

#### Exporting the rootfs

The rootfs is the container's filesystem, seen inside it as `/`. Use `--export`
to save just these files. Choose a path that does not exist yet.
For tar archives, the file extension sets the compression type.

```sh
chroot-distro build --export type=tar,dest=rootfs.tar.gz .
chroot-distro build --export type=local,dest=./rootfs .
```

#### Cache import and export

Save build steps so later builds can reuse the results. This example loads
saved results from `.buildcache` and saves new results in the same folder.
The folder does not need to exist on the first build. To share the cache
through an image registry, use `type=registry,ref=IMAGE:TAG` with either option.

```sh
chroot-distro build -t myapp:1.0 \
    --cache-from type=local,src=.buildcache \
    --cache-to type=local,dest=.buildcache .
```

Only load trusted caches. `--no-cache` skips loading saved steps, but still
exports the cache if you ask for it. A `RUN` step that uses a bind mount or
requests namespaces runs again on every build.

### push

```text
chroot-distro push [OPTIONS] IMAGE
```

Upload a built, tagged image to an image registry such as Docker Hub.
Each push uploads one platform. Pushing another platform with the same tag
replaces the platform that tag points to. Use
[`build -o`](#platforms-and-output) to save all platforms in one archive.

| Option                      | What it does                                                                                                 |
| --------------------------- | ------------------------------------------------------------------------------------------------------------ |
| `-a`, `--architecture ARCH` | Choose the CPU type to upload. Uses your device's CPU type by default.                                       |
| `--allow-insecure`          | Allow uploads with untrusted HTTPS certificates or redirects to HTTP. Docker Hub still needs verified HTTPS. |
| `-q`, `--quiet`             | Hide progress and status messages.                                                                           |

For private registries, set [`CD_DOCKER_AUTH`](#environment-variables).

### clear-cache

```text
chroot-distro clear-cache [OPTIONS]
Aliases: clear, cl
```

Free disk space by deleting saved image downloads and build results.
Wait for any command using the cache to finish first.

| Option            | What it does                                                                                           |
| ----------------- | ------------------------------------------------------------------------------------------------------ |
| `--build-cache`   | Delete saved build results and layers used only by those results.                                      |
| `--keep SIZE`     | With `--build-cache`, delete results unused for the longest time first until the cache fits in `SIZE`. |
| `-v`, `--verbose` | Show each deleted file.                                                                                |
| `-q`, `--quiet`   | Hide progress and status messages.                                                                     |

```sh
chroot-distro clear-cache --build-cache --keep 500M
```

Set `CD_BUILD_CACHE_MAX=1G` to limit the cache to 1 GiB after each build.
Clean up files saved with `--cache-to` separately.

### remove

```text
chroot-distro remove [OPTIONS] CONTAINER
Aliases: rm
```

**Permanently delete a container and its data, with no confirmation.**
Stopping or unmounting failure prevents deletion: exit sessions or use `kill`,
then retry. For an unfinished removal shown by `list`, run `remove` again.
Successful removal frees the name for any image and clears its legacy locks.

Use `-v` or `--verbose` to show each deleted file, or `-q` or `--quiet` to hide
status messages.

## JSON output

`list`, `ps`, `diff` and `info` support `--json`. Each writes one JSON document
to standard output (stdout). Warnings and progress use standard error (stderr).
Reports include `schema` and `command`. Errors handled by Chroot-Distro include
`error` and return exit status 1.

```sh
chroot-distro list --json | jq -r '.containers[].name'
chroot-distro ps --json | jq '.sessions[] | select(.detached)'
```

Set `CD_JSON=1` to write command-line messages as JSON lines on stderr. It also
gives JSON results for `--version`, quiet `list` and `ps`, and
`--get-chroot-cmd`. Container output, root access tools and piped backups keep
their own formats. If root access fails, stdout may be empty.
`build --progress=rawjson` writes only build events to stdout and container
output to stderr. Scripts should ignore JSON keys they do not know.

## Storage layout

| Platform      | Data                             | Cache                                  |
| ------------- | -------------------------------- | -------------------------------------- |
| Regular Linux | `~/.local/share/chroot-distro/`  | `~/.cache/chroot-distro/`              |
| Termux        | `$PREFIX/var/lib/chroot-distro/` | `$PREFIX/var/lib/chroot-distro/cache/` |

On Linux, `~` is the invoking user's home. `XDG_DATA_HOME` and `XDG_CACHE_HOME`
override these defaults. Automatic elevation preserves both locations for all
commands, including `login --isolated`; it does not switch to root's folders.

In the data folder, `containers/<name>/rootfs/` contains the container's files.
`containers/<name>/manifest.json` saves image details. `data/<name>/` holds
session hints and the background log, `run.log`. Successful removal deletes
that name's old `locks/*.lock` and `locks/*.info`. The cache uses `oci_layers/` and
image manifests in `oci_manifests/`. Its `build_cache_index.json` tracks
saved build steps.

Only protected locks coordinate commands: `/run/chroot-distro` on Linux and
`/mnt/chroot-distro` on Termux. Lock files remain reusable after release and
removal; their existence does not mean busy. Legacy locks are ignored. Stop all
sessions and commands before upgrading; never run old and new versions together.

## Environment variables

| Variable                          | What it does                                                                                                                 |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `CD_DOCKER_AUTH`                  | Sign in to a registry for `install`, `build` and `push`. Use `username:password` or `username:token`.                        |
| `CD_DOWNLOAD_WORKERS`             | Download workers across layers and file ranges (default 4, maximum 10). Idle range workers help finish slower ranges.        |
| `CD_DOWNLOAD_RATE_LIMIT`          | Limit download speed, such as `5M` for 5 MiB/s. No limit by default.                                                         |
| `CD_DOWNLOAD_MAX_RETRIES`         | Times to retry each failed download (default 3, maximum 20).                                                                 |
| `CD_BUILD_CACHE_MAX`              | Limit the build cache size, such as `1G`. Remove old results after each build.                                               |
| `CD_USER`                         | Default user for `login` and `run`.                                                                                          |
| `CD_WORKDIR`                      | Default starting folder for `login` and `run`.                                                                               |
| `CD_ENV`                          | Extra container variables, one `VAR=VALUE` per line. `--env` overrides these values.                                         |
| `CD_ENTRYPOINT`                   | Choose a different default program for `run`.                                                                                |
| `CD_USE_NS`                       | Set to `1` to request namespaces for `login`, `run` and build `RUN`. Login and run still share their usual host folders.     |
| `CD_USE_ISOLATION`                | Set to `1` to use `--isolated` behavior, also for build `RUN`. Overrides `CD_USE_NS`.                                        |
| `CD_NO_NEW_PRIVS`                 | Set to `1` to prevent extra permissions for container commands, also for build `RUN`. Stops if the kernel refuses.           |
| `CD_NO_SECCOMP`                   | Set to `1` to disable the container's system-call filter. If the kernel refuses the filter, the command warns and continues. |
| `CD_ANDROID_FSCRYPT_KEYRING`      | If Android denies the policy query, `1` forces [keyring lookup by name](#login), `0` disables it. Default is auto.           |
| `CD_FORCE_NO_COLORS`              | Turn off colored output.                                                                                                     |
| `CD_JSON`                         | Set to `1` for [JSON output](#json-output).                                                                                  |
| `TERMUX__PREFIX`                  | Use a different Termux installation folder.                                                                                  |
| `TERMUX__HOME`                    | Use a different Termux home folder for `--shared-home`.                                                                      |
| `TERMUX_APP__PACKAGE_NAME`        | Use a different Termux package name (default `com.termux`).                                                                  |
| `XDG_DATA_HOME`, `XDG_CACHE_HOME` | Change the Linux data and cache folders.                                                                                     |

### Advanced settings

Change these only when needed. Some weaken security or affect host mounts.

| Variable             | What it does                                                                                                    |
| -------------------- | --------------------------------------------------------------------------------------------------------------- |
| `CD_NO_CAP_DROP`     | Set to `1` to keep all Linux capabilities. Weakens protection for your device.                                  |
| `CD_NO_BINFMT`       | Set to `1` to skip automatic emulator registration. Existing handlers still work.                               |
| `CD_SU_PATH`         | Termux only: path to the `su` program used for root access.                                                     |
| `CD_SU_MOUNT_MASTER` | Termux only: set to `1` to use the device's global mount namespace. Stops if `su` does not support it.          |
| `CD_SUBID_BASE`      | Override the starting host ID for user namespaces. Reserve 65,536 user and group IDs from this positive number. |
| `CD_PUSH_CHUNK_SIZE` | Upload chunk size in bytes (default `10485760`, or 10 MiB). Use a positive whole number.                        |

## Limitations

- **Isolation is limited.** `--isolated` requests separate mounts, process IDs,
  hostname and process communication (mount, PID, UTS and IPC namespaces).
  Containers still use your device's network. Check startup warnings for kernel
  or SELinux limits. Without user namespaces, a container may keep host-level
  `CAP_SYS_ADMIN` and `CAP_SYS_CHROOT` permissions.
- **ID mapping needs host support.** On Linux, the filesystem must support it.
  Root also needs the same range of at least 65,536 IDs in `/etc/subuid` and
  `/etc/subgid`. Android uses unchanged IDs by default.
- **No full init systems.** Run services directly. Init systems such as
  `systemd` are not supported.
- **Backups save files and metadata.** They do not save running programs.
- **Registry logins use `CD_DOCKER_AUTH`.** Docker credential helpers
  are not supported.

## Donate

| Currency                       | Address                                      |
| ------------------------------ | -------------------------------------------- |
| Bitcoin                        | `13Q7xf3qZ9xH81rS2gev8N4vD92L9wYiKH`         |
| Ethereum / USDT (BEP20, ERC20) | `0x1d216cf986d95491a479ffe5415dff18dded7e71` |
| USDT (TRC20)                   | `TCjRKPLG4BgNdHibt2yeAwgaBZVB4JoPaD`         |
| Dogecoin                       | `DJkMCnBAFG14TV3BqZKmbbjD8Pi1zKLLG6`         |

## Issues and contributing

Report bugs in [GitHub Issues](https://github.com/sabamdarif/chroot-distro/issues).
Licensed under [GPL-3.0-only](LICENSE).

### Acknowledgments

- [proot-distro](https://github.com/termux/proot-distro) for the CLI design and ported code.
- [pyLoad](https://github.com/pyload/pyload) for downloader improvements.
- [distrobox](https://github.com/89luca89/distrobox/) for display sharing improvements.
- [Magisk-Modules-Alt-Repo/chroot-distro](https://github.com/Magisk-Modules-Alt-Repo/chroot-distro)
  and [ravindu644/Ubuntu-Chroot](https://github.com/ravindu644/Ubuntu-Chroot) for Android chroot references.
