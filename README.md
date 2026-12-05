# Chroot-Distro

[![Repo Size](https://img.shields.io/github/repo-size/sabamdarif/chroot-distro)](https://github.com/sabamdarif/chroot-distro)
[![GitHub License](https://img.shields.io/github/license/sabamdarif/chroot-distro)](https://github.com/sabamdarif/chroot-distro/blob/main/LICENSE)
[![PyPI Downloads](https://static.pepy.tech/personalized-badge/chroot-distro?period=monthly&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=GREEN&left_text=downloads%2Fmonth)](https://pepy.tech/projects/chroot-distro)

Run Ubuntu, Debian, Alpine and other Linux distributions on Linux or in Termux
on rooted Android. Open a shell, start a service such as Nginx, or build an
image from a Dockerfile without Docker or Podman.

**Requires root and Python 3.10 or newer.** By default, programs inside the
container run as root on your device and can access its files and running
programs. Use images and Dockerfiles you trust. See [limitations](#limitations).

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

Chroot-Distro asks for root access when it needs it. It tries `sudo`, `doas`,
`pkexec` and `su` in that order. Help, version and `search` work without root.

### Install on Termux (Android)

Install Termux from [F-Droid](https://f-droid.org/en/packages/com.termux/) or
[GitHub Releases](https://github.com/termux/termux-app/releases) on a rooted
device. Chroot-Distro uses your root manager's `su`.

```sh
pkg install python
pip install chroot-distro
```

### Quick start

```sh
chroot-distro install ubuntu:24.04
chroot-distro login ubuntu
```

Type `exit` to leave the Ubuntu shell. Use `chroot-distro list` to see installed
containers and `chroot-distro remove ubuntu` to delete the example container.
To start a service such as Nginx, use [`run`](#run).

## Commands reference

Use `chroot-distro COMMAND --help` (or `-h`) for command help and
`chroot-distro --version` (or `-V`) for the version. Where supported,
`--quiet` hides progress and informational messages. Warnings and errors
stay visible.

### install

```text
chroot-distro install [OPTIONS] IMAGE
Aliases: add, i, in, ins
```

Install from an image name such as `ubuntu:24.04` (Docker Hub) or
`ghcr.io/org/image:tag` (another image registry). You can also use an archive
on disk (`./rootfs.tar.gz`) or a link to an archive. Start local filenames
with `./` so they are read as files. Omit the tag to use the default tag.
References with `@sha256:...` are unsupported.

| Option                                       | Effect                                                                                                                                        |
| -------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `-n`, `--name NAME`, `--override-alias NAME` | Choose a container name. For an archive, the default is its filename without the extension. Use `--name` if the download URL has no filename. |
| `-a`, `--architecture ARCH`                  | Choose a CPU type such as `arm64` or `amd64`. Defaults to your device's CPU type.                                                             |
| `--allow-insecure`                           | Allow a download with an untrusted HTTPS certificate or one that redirects to HTTP. Docker Hub still requires verified HTTPS.                 |
| `-q`, `--quiet`                              | Hide progress and informational messages.                                                                                                     |

- To sign in for private images or when you hit Docker Hub's download limit,
  set [`CD_DOCKER_AUTH`](#environment-variables).
- If `list` says an install is incomplete, unmount any folders still mounted
  inside the container. Then repeat `install` or delete it with `remove`.

```sh
chroot-distro install --name alpine-dev alpine:latest
```

#### Emulators

To run an image for a different CPU type, your device needs kernel support
called `binfmt_misc` and a matching emulator. Chroot-Distro can set up QEMU
automatically if you install a static build, often packaged as
`qemu-user-static` on Linux. Check your setup with `chroot-distro info`.

### login

```text
chroot-distro login [OPTIONS] CONTAINER [-- COMMAND ...]
Aliases: sh
```

Open a shell inside the container. To run one command, put it and its options
after `--`. The second example lets Ubuntu read your current folder at `/work`.

```sh
chroot-distro login ubuntu -- uname -a
chroot-distro login ubuntu --bind "$PWD:/work:ro" --work-dir /work
```

| Option                              | Effect                                                                                                                                                          |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `-u`, `--user USER`                 | Run as a user inside the container. Use a name or numeric user ID, with an optional group such as `alice:staff`.                                                |
| `-w`, `--work-dir PATH`             | Start in this folder inside the container. `login` starts in `/` if it cannot open the requested folder.                                                        |
| `-e`, `--env VAR=VALUE`             | Set a variable for programs inside the container. Repeat for each variable.                                                                                     |
| `-b`, `--bind SRC[:DEST[:OPTIONS]]` | Make a folder or a single device under `/dev` available inside the container. Add `:ro` after the destination for read-only access. Repeat to share more paths. |
| `--shared-home`                     | Make your home folder available inside the container.                                                                                                           |
| `--shared-tmp`                      | Share your device's temporary folder. The container gets its own `/tmp` by default.                                                                             |
| `--shared-display`, `--shared-x11`  | Let apps in the container open windows on your device. See [Termux setup](#graphical-apps-on-termux).                                                           |
| `--isolated`, `--isolate`           | Ask Linux to separate mounts, process IDs, hostname and communication between processes. Skips shared host folders, custom binds and USB mounts.                |
| `--minimal`                         | Start with only basic mounts and a few environment variables. Incompatible with `--isolated` or `CD_USE_ISOLATION=1`. Overrides `CD_USE_NS`.                    |
| `--no-new-privs`                    | Keep programs from gaining extra permissions through setuid files or file capabilities. Set it for each session that needs it.                                  |
| `--get-chroot-cmd`                  | Print a command you can run again with the same options. Run it from the same folder and shell environment.                                                     |

- **Apps with windows on Linux.** `--shared-display` lets apps use X11 or
  Wayland, sound and D-Bus. If Wayland, sound or D-Bus gives a permission
  error, the user in the container may need the same numeric user ID as your
  desktop account. If a connection breaks after a desktop service restarts,
  close and reopen the container session.
- **Graphics hardware on Linux.** Normal sessions can use your GPU and
  compatible NVIDIA drivers. GPU sharing is off for emulated containers and
  when you use `--minimal` or `--isolated`.
- **Opening a second shell.** Use the same isolation settings as the session
  already running. You can add folders or variables. Chroot-Distro skips any
  folder that conflicts with a mount already in use.
- **Guest commands on Termux.** Programs use paths inside the container
  independently of the host's `termux-exec` preload.
- **Legacy Android file-based encryption.** On a rootfs with a v1 fscrypt
  policy, the kernel may already hold the key on the filesystem. Otherwise,
  Chroot-Distro searches the keyrings available to the launcher for Android's
  filesystem keyring. If it contains the rootfs key, the guest gets a link to
  that ring. It can also hold keys for other Android storage. Android controls
  when those keys are available.

### run

```text
chroot-distro run [OPTIONS] CONTAINER [-- ARG ...]
```

Start the program that an installed Docker or OCI image was made to run.
Use this for services such as Nginx and for images without a shell. Put
arguments after `--` to replace the image's default arguments (`Cmd`).

Accepts the [`login` options](#login), plus:

| Option                    | Effect                                                              |
| ------------------------- | ------------------------------------------------------------------- |
| `--entrypoint EXECUTABLE` | Start a different program. Add any arguments after `--`.            |
| `-d`, `--detach`          | Run in the background. Prints the process ID and the log file path. |

`run` starts in the folder set by the image, or in `/` if the image sets none.
Use `--work-dir` to choose a folder. If `run` cannot open the chosen folder,
it stops before starting the program.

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

See what's installed, how much space each container uses, and which ones are
in use. Containers that are only partly installed or removed appear separately.

| Option            | Effect                                                                   |
| ----------------- | ------------------------------------------------------------------------ |
| `-v`, `--verbose` | Show more about each image, such as its default user and ports.          |
| `-q`, `--quiet`   | Print one name per line and skip incomplete containers.                  |
| `--json`          | Report details and byte counts as JSON. Incompatible with `-v` and `-q`. |

### ps

```text
chroot-distro ps [OPTIONS]
```

See which container commands are running, which users they run as, and how long
they've been running. You can give `kill` a process ID (PID) to stop its container.
A `*` marks a session started with `run --detach`.

| Option          | Effect                                                                                                             |
| --------------- | ------------------------------------------------------------------------------------------------------------------ |
| `-q`, `--quiet` | Print PIDs, one per line.                                                                                          |
| `--json`        | Print JSON with session details and any processes still running without a tracked session. Incompatible with `-q`. |

### copy

```text
chroot-distro copy [OPTIONS] [CONTAINER:]SRC [CONTAINER:]DEST
Aliases: cp
```

Copy files between your device and a container, or between two containers.
To name a file in a container, write the container name followed by a colon
and the path, as in `ubuntu:/root/file.txt`. Copies keep owners, permissions,
timestamps and symbolic links. Hard-linked files become separate copies.

| Option                 | Effect                                                                                                    |
| ---------------------- | --------------------------------------------------------------------------------------------------------- |
| `-r`, `--recursive`    | Copy a directory tree.                                                                                    |
| `-m`, `--move`         | Move the files. If moving between filesystems, wait for the move to finish before changing the files.     |
| `--chown USER[:GROUP]` | Set the new owner using a name or numeric ID from the destination. Use `:GROUP` to change only the group. |
| `-v`, `--verbose`      | Show each copied file.                                                                                    |
| `-q`, `--quiet`        | Hide progress and informational messages.                                                                 |

When moving within the same filesystem with `--chown`, the file can reach
its new location even if changing the owner fails. Check the destination
before trying again.

```sh
chroot-distro copy ./file.txt ubuntu:/root/file.txt
chroot-distro copy -r ./project ubuntu:/home/user/ --chown user
```

### sync

```text
chroot-distro sync [OPTIONS] [CONTAINER:]SRC [CONTAINER:]DEST
```

Copy new and changed files from one folder to another, including subfolders.
Use `name:path` for files inside a container. By default, `sync` checks a
file's size and when it was last changed.

| Option                 | Effect                                                                                                 |
| ---------------------- | ------------------------------------------------------------------------------------------------------ |
| `-c`, `--checksum`     | Read file contents to check for changes. Useful if the size and timestamps match.                      |
| `-d`, `--delete`       | After a successful sync, delete files and folders in the destination that are missing from the source. |
| `--chown USER[:GROUP]` | Set ownership as in [`copy`](#copy).                                                                   |
| `-v`, `--verbose`      | Show each synced or deleted file.                                                                      |
| `-q`, `--quiet`        | Hide progress and informational messages.                                                              |

```sh
chroot-distro sync ./dotfiles/ ubuntu:/home/user/ --chown user:user
```

For `copy` or `sync`, put `--` before the paths if either starts with a dash.

### rename

```text
chroot-distro rename [-q] OLDNAME NEWNAME
```

Stop the container before renaming it, and pick a name that is free. The log
from `run --detach` moves with the container. Use `-q` or `--quiet` to hide
progress and informational messages.

### unmount

```text
chroot-distro unmount CONTAINER
Aliases: umount, um
```

Ask the container's programs to stop. After a short wait, force any remaining
programs to stop and disconnect the mounted folders. If cleanup fails, retry
`unmount` or use `kill`.

### kill

```text
chroot-distro kill [--name] (CONTAINER | PID)
Aliases: k, stop
```

Stop the container using the image's stop signal, or SIGTERM by default.
Force any remaining programs to stop, then remove the mounts. You can use
a process ID from `ps`. If the container's name is a number, add `--name`.
If an older kernel cannot stop the programs safely, wait for them to exit
before running `unmount`.

### reset

```text
chroot-distro reset [-q] CONTAINER
```

**Erase the container's files** and reinstall from the saved image name and
tag. Containers installed from an archive can be reset only if they have a
saved registry tag. If the reinstall fails after files have been deleted,
run `reset` again. Use `-q` or `--quiet` to hide informational messages.

### backup

```text
chroot-distro backup [OPTIONS] CONTAINER
Aliases: bak, bkp
```

Save a container's files and image settings in a tar archive. Stop and unmount
the container first. Device files, named pipes and sockets are skipped.
Use `--output` to save a file, or pipe the archive into another command.

| Option                  | Effect                                                                                                                  |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `-o`, `--output FILE`   | Save the archive to a new file outside the container. Use an extension such as `.tar.xz` or `.tar.zst` for compression. |
| `-c`, `--compress TYPE` | Force `gzip`, `bzip2`, `xz` or `none`.                                                                                  |
| `-v`, `--verbose`       | Show each archived file.                                                                                                |
| `-q`, `--quiet`         | Hide progress and informational messages.                                                                               |

```sh
chroot-distro backup ubuntu -o ubuntu.tar.xz
chroot-distro backup ubuntu | gpg -c > ubuntu.tar.gpg
```

### restore

```text
chroot-distro restore [OPTIONS] [BACKUP_FILE]
```

Restore a backup under the original container name. Pass the backup file
or pipe the archive into `restore`. If the name is taken, use
`install --name NEWNAME BACKUP_FILE` to install the files under a new name.

| Option            | Effect                                    |
| ----------------- | ----------------------------------------- |
| `-v`, `--verbose` | Show each extracted file.                 |
| `-q`, `--quiet`   | Hide progress and informational messages. |

```sh
chroot-distro restore ubuntu.tar.xz
gpg -d ubuntu.tar.gpg | chroot-distro restore
```

If a restore is interrupted, unmount any folders still mounted inside the
container and run `restore` again. When reading from a pipe, `restore` waits
for the other command to finish sending the archive.

### diff

```text
chroot-distro diff [--json] CONTAINER
```

See which files changed since you installed the image. Text uses `A` for added,
`C` for changed and `D` for deleted. `--json` lists full paths inside the
container in `added`, `modified` and `deleted`.

The first comparison needs the original image layers in the cache and disk
space to unpack them. Once `diff` saves a copy to compare against, it still
works after `clear-cache`. Stop the container's programs if they might change
files during the check. `diff` skips mounted folders, timestamps, extended
attributes and special files.

### search

```text
chroot-distro search [OPTIONS] TERM
Aliases: find, se
```

Find Docker Hub images. Use `-l` or `--limit N` to set the result count
(default 25, max 100), and `-q` or `--quiet` to hide informational messages.

### info

```text
chroot-distro info [--json]
Aliases: version-info, nf
```

Show the program version, details about your device and which kernel features
are available. Attach the report when filing a bug. Use `--json` if a script
needs to read it.

### help

```text
chroot-distro help [COMMAND]
Aliases: h, he, hel
```

Show general usage or help for a command or alias. For example,
`chroot-distro help login`.

### build

```text
chroot-distro build [OPTIONS] [PATH]
```

Build an image from a Dockerfile. `PATH` is the folder your build reads from,
usually the folder with your Dockerfile. It defaults to your current folder.
After building with `-t myapp:1.0`, you can run `chroot-distro install myapp:1.0`
without downloading the image again.

```sh
chroot-distro build -t myapp:1.0 --install-as myapp .
chroot-distro build -t myapp:1.0 --platform linux/amd64,linux/arm64 -o myapp.oci.tar .
```

| Option                                 | Effect                                                                                                                      |
| -------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- |
| `-f`, `--file PATH`                    | Use a different Dockerfile. Pass `-` to read it from a pipe.                                                                |
| `-t`, `--tag REF`                      | Give the image a name and tag, such as `myapp:1.0`. Repeat to give it more names.                                           |
| `--build-arg KEY[=VALUE]`              | Set a Dockerfile `ARG`. With just `KEY`, read the value from the matching environment variable.                             |
| `--build-context name=VALUE`           | Give the Dockerfile [another folder or image](#named-build-contexts) to read from.                                          |
| `-a`, `--architecture ARCH`            | Build for one CPU type. Defaults to your device's CPU type.                                                                 |
| `--platform LIST`                      | Build an image for each platform in a comma-separated list, such as `linux/amd64,linux/arm64`.                              |
| `--target STAGE`                       | Stop the build at the stage you name.                                                                                       |
| `-o`, `--output FILE`                  | Save an OCI archive (`.oci.tar`, `.oci.tar.gz` or `.oci.tar.xz`).                                                           |
| `--export type=...,dest=...`           | [Save the image's files](#exporting-the-rootfs) as a folder or tar archive.                                                 |
| `--install-as NAME`                    | Install the result as a new container.                                                                                      |
| `--secret id=NAME[,src=PATH]`          | Give a build step a secret from a file or the environment variable `NAME`. A step can copy the secret into the final image. |
| `--ssh [ID[=SOCK]]`                    | Let a `RUN --mount=type=ssh` step use your SSH agent. Defaults to `$SSH_AUTH_SOCK`.                                         |
| `--cache-from SPEC`, `--cache-to SPEC` | [Load or save build results](#cache-import-and-export) for reuse.                                                           |
| `--no-cache`                           | Run the build again without reusing saved steps.                                                                            |
| `--allow-insecure`                     | Allow untrusted certificates or HTTP for registry build caches. Docker Hub still requires verified HTTPS.                   |
| `--progress MODE`                      | Choose automatic output (`auto`), plain text (`plain`), terminal output (`tty`) or JSON (`rawjson`).                        |
| `-v`, `--verbose`                      | Show each instruction and full `RUN` output.                                                                                |
| `-q`, `--quiet`                        | Hide build progress and `RUN` stdout.                                                                                       |

#### Dockerfile support

- Supports standard Dockerfile instructions, multi-stage builds, here-docs,
  `.dockerignore` and the `escape` and `check` parser directives.
- `RUN --mount` supports `bind`, `cache`, `tmpfs`, `secret` and `ssh`. A missing
  secret or SSH agent stops the build only if you set `required=true`.
- `COPY` and `ADD` accept `--from`, `--chown` and `--chmod`. `COPY` also supports
  `--parents`, and `ADD` handles HTTP(S) URLs and local archives.
- Builds share the host network. `RUN --network=none`, `RUN --security`,
  `COPY --link`, `COPY --checksum`, `ADD --keep-git-dir`, Git sources,
  remote build contexts, SBOM and provenance are unsupported.
- The image records `HEALTHCHECK`, but Chroot-Distro does not run the check.
  A custom `# syntax` line gives a warning and the normal Dockerfile builder
  still runs.

#### Named build contexts

Use this when the Dockerfile needs files from another folder or image. The
example gives `../shared-assets` the name `assets` so the Dockerfile can
copy `logo.png` from it.

```sh
chroot-distro build -t myapp --build-context assets=../shared-assets .
```

```dockerfile
FROM alpine
COPY --from=assets logo.png /usr/share/myapp/
```

The Dockerfile can also use the name in `FROM`. A local folder can have its own
`.dockerignore`. If a build stage has the same name, the stage takes priority.

#### Platforms and output

`FROM --platform=$BUILDPLATFORM` builds a stage for the computer running
the build. Add `ARG TARGETARCH` to a stage if a `RUN` command needs to know
which CPU the final image is for. To run programs built for a different CPU
during the build, [set up an emulator](#emulators).

When you build for several platforms, each tag and OCI archive includes all
of them. Use `install -a ARCH IMAGE` to pick one. A filesystem export or
`--install-as` uses one platform your device can run. The build starts saving
outputs only after all platforms finish. If a later export fails, you can
still use the files it already saved.

#### Exporting the rootfs

The rootfs is the filesystem the container sees as `/`. Use `--export` when
you need those files by themselves. Choose a path that doesn't exist yet.
The file extension sets the compression for a tar archive.

```sh
chroot-distro build --export type=tar,dest=rootfs.tar.gz .
chroot-distro build --export type=local,dest=./rootfs .
```

#### Cache import and export

Save the results of build steps so a later build can reuse them. The example
reads previous results from `.buildcache` and writes new results back to
that folder. A missing folder is fine on the first build. To share the cache
through a registry, use `type=registry,ref=IMAGE:TAG` with either option.

```sh
chroot-distro build -t myapp:1.0 \
    --cache-from type=local,src=.buildcache \
    --cache-to type=local,dest=.buildcache .
```

Load caches only from sources you trust. `--no-cache` skips loading the cache
and still saves it if you asked for an export. A `RUN` step that uses a bind
mount or asks for namespaces runs again on each build.

### push

```text
chroot-distro push [OPTIONS] IMAGE
```

Upload an image you built and tagged to a registry such as Docker Hub.
Each push uploads one platform. If you push a different platform under the
same tag, that tag points to the new platform. Use
[`build -o`](#platforms-and-output) to save all platforms in one archive.

| Option                      | Effect                                                                                                                       |
| --------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `-a`, `--architecture ARCH` | Pick which version to push. Defaults to your device's CPU type.                                                              |
| `--allow-insecure`          | Allow an upload with an untrusted HTTPS certificate or one that redirects to HTTP. Docker Hub still requires verified HTTPS. |
| `-q`, `--quiet`             | Hide progress and informational messages.                                                                                    |

For private registries, set [`CD_DOCKER_AUTH`](#environment-variables).

### clear-cache

```text
chroot-distro clear-cache [OPTIONS]
Aliases: clear, cl
```

Free disk space by deleting saved image downloads and build results. If another
command is using the cache, wait for it to finish.

| Option            | Effect                                                                                              |
| ----------------- | --------------------------------------------------------------------------------------------------- |
| `--build-cache`   | Clear saved build results and any layers used only by those results.                                |
| `--keep SIZE`     | With `--build-cache`, remove the longest-unused build results first until the cache fits in `SIZE`. |
| `-v`, `--verbose` | Show each deleted file.                                                                             |
| `-q`, `--quiet`   | Hide progress and informational messages.                                                           |

```sh
chroot-distro clear-cache --build-cache --keep 500M
```

Set `CD_BUILD_CACHE_MAX=1G` to trim the cache after each build. Files you save
with `--cache-to` need separate cleanup.

### remove

```text
chroot-distro remove [OPTIONS] CONTAINER
Aliases: rm
```

**Permanently delete a container and its data without asking for confirmation.**
The command stops running programs and removes mounts first. If `list` shows
the container as incomplete after a failed removal, run `remove` again.

Use `-v` or `--verbose` to show each deleted file, or `-q` or `--quiet` to hide
informational messages.

## JSON output

`list`, `ps`, `diff` and `info` accept `--json` and write one document to stdout.
Warnings and progress go to stderr. Reports include `schema` and `command`.
Failures handled by Chroot-Distro include `error` and exit with status 1.

```sh
chroot-distro list --json | jq -r '.containers[].name'
chroot-distro ps --json | jq '.sessions[] | select(.detached)'
```

Set `CD_JSON=1` to emit CLI diagnostics as JSON lines on stderr. It also enables
structured results for `--version`, quiet `list` and `ps`, and `--get-chroot-cmd`.
Guest output, elevation tools and streamed backups keep their own formats.
An elevation failure can leave stdout empty.
`build --progress=rawjson` sends only build events to stdout and routes guest
output to stderr. Consumers should ignore unknown JSON keys.

## Storage layout

| Platform      | Data                             | Cache                                  |
| ------------- | -------------------------------- | -------------------------------------- |
| Regular Linux | `~/.local/share/chroot-distro/`  | `~/.cache/chroot-distro/`              |
| Termux        | `$PREFIX/var/lib/chroot-distro/` | `$PREFIX/var/lib/chroot-distro/cache/` |

On Linux, `~` is root's home by default. Set `XDG_DATA_HOME` and
`XDG_CACHE_HOME` to change the bases or reopen a store under your previous
home. If shell completion cannot read the store, use `chroot-distro list -q`.

Under the data folder, `containers/<name>/rootfs/` holds guest files and
`containers/<name>/manifest.json` holds image metadata. Lock files in `locks/`
can remain after removal. The cache keeps image blobs in `oci_layers/` and
manifests in `oci_manifests/`.

Session records and host-wide locks use `/run/chroot-distro` on Linux or
`/mnt/chroot-distro` on Termux. Stop active sessions and commands before upgrading.

## Environment variables

| Variable                          | Effect                                                                                                               |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| `CD_DOCKER_AUTH`                  | Registry login for `install`, `build` and `push`. Use `username:password` or `username:token`.                       |
| `CD_DOWNLOAD_WORKERS`             | Parallel download workers (default 4, max 10).                                                                       |
| `CD_DOWNLOAD_RATE_LIMIT`          | Download rate cap, e.g. `5M` for 5 MiB/s. Unlimited by default.                                                      |
| `CD_DOWNLOAD_MAX_RETRIES`         | Retries per failed download (default 3, max 20).                                                                     |
| `CD_BUILD_CACHE_MAX`              | Build cache cap, e.g. `1G`. Pruned after each build.                                                                 |
| `CD_USER`                         | Default `login` and `run` user.                                                                                      |
| `CD_WORKDIR`                      | Default `login` and `run` working directory.                                                                         |
| `CD_ENV`                          | Extra guest variables, one `VAR=VALUE` per line. `--env` takes precedence.                                           |
| `CD_ENTRYPOINT`                   | Default `run` entrypoint override.                                                                                   |
| `CD_USE_NS`                       | Set to `1` to request namespaces for `login`, `run` and build `RUN`. Login and run keep their normal binds.          |
| `CD_USE_ISOLATION`                | Set to `1` for `--isolated` behavior, including build `RUN`. Takes precedence over `CD_USE_NS`.                      |
| `CD_NO_NEW_PRIVS`                 | Set to `1` to require no-new-privileges for guest commands, including build `RUN`. Kernel refusal stops the command. |
| `CD_NO_SECCOMP`                   | Set to `1` to disable the guest syscall denylist. Kernel refusal to install the filter warns and continues.          |
| `CD_FORCE_NO_COLORS`              | Disable colored output.                                                                                              |
| `CD_JSON`                         | Set to `1` for [JSON output](#json-output).                                                                          |
| `TERMUX__PREFIX`                  | Override the Termux prefix.                                                                                          |
| `TERMUX__HOME`                    | Override the Termux home used by `--shared-home`.                                                                    |
| `TERMUX_APP__PACKAGE_NAME`        | Override the Termux package name (default `com.termux`).                                                             |
| `XDG_DATA_HOME`, `XDG_CACHE_HOME` | Change the Linux storage bases.                                                                                      |

## Limitations

- **Partial isolation.** `--isolated` requests mount, PID, UTS and IPC
  namespaces. The guest still shares the host network. Check startup warnings
  for kernel or SELinux fallbacks. A guest can retain `CAP_SYS_ADMIN` and
  `CAP_SYS_CHROOT` in the host user namespace when user namespaces are
  unavailable.
- **ID mapping depends on the host.** On Linux it needs filesystem support and
  a shared range of at least 65,536 IDs assigned to root in `/etc/subuid` and
  `/etc/subgid`. Android defaults to identity mapping.
- **No full init systems.** Run individual services. Init systems such as
  `systemd` are unsupported.
- **Backups save files and metadata.** Running processes are outside the archive.
- **Registry credentials come from `CD_DOCKER_AUTH`.** Docker credential
  helpers are unsupported.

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
