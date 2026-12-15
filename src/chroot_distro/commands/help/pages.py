# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2025-2026 Md Arif
"""The text of every help page, written by hand because argparse's is never shown.

`cli.main` intercepts exact help flags before parsing host arguments.
The sub-parsers in `parser.py` carry no user-visible help. Update these pages
when adding or changing a command option.

`HELP_PAGES` is keyed by canonical command name, the same keys
`parser.ALIAS_TO_CANONICAL` resolves to, and every value is data for
`render.render_page`: `usage`, optional `aliases`, `summary`, `options` as
`(name, description)` pairs, `examples` as shell lines, and `footer` blocks of
`title`/`intro`/`bullets`/`examples`. Nothing here formats or wraps; widths are
`render.py`'s business. `TOP_COMMANDS` is the command list on the front page, in
the order a user meets them rather than alphabetically, and a third element in a
row is the red warning shown beside it.
"""

import typing

from chroot_distro.constants import (
    CANONICAL_PROGRAM_NAME,
    IS_TERMUX,
    PROGRAM_NAME,
    TERMUX_APP_PACKAGE,
)

_ISOLATED_OPT = (
    "--isolated",
    "Request separate mount, PID, UTS and IPC namespaces and a chrooted "
    "holder. Sharing flags (--shared-home, --shared-tmp, --shared-display, "
    "--bind) are ignored. USB mounts are skipped. "
    "Sysfs and devpts can fall back to host mounts. A missing mount "
    "namespace falls back to a chroot with restricted sharing and a "
    "warning. Use CD_USE_NS=1 to keep the regular bind set with namespaces. "
    "--isolate is an alias. There is no network namespace.",
)
_MINIMAL_OPT = (
    "--minimal",
    "Use only the pseudo-filesystem mount set and a stripped guest "
    "environment. Kernel refusals can require host pseudo-filesystem binds. "
    "Overrides CD_USE_NS. Cannot be combined with --isolated or CD_USE_ISOLATION=1.",
)
_NO_NEW_PRIVS_OPT = (
    "--no-new-privs",
    "Require PR_SET_NO_NEW_PRIVS to block privileges gained through setuid "
    "binaries or file capabilities. Kernel refusal stops the command. "
    "CD_NO_NEW_PRIVS=1 is the environment equivalent.",
)

HELP_PAGES: dict[str, dict[str, typing.Any]] = {
    "help": {
        "usage": "help [COMMAND]",
        "aliases": ("h", "he", "hel"),
        "summary": "Show detailed help for a command or alias, or general usage when no command is given.",
        "options": [("-h, --help", "Show this help.")],
        "examples": [f"{PROGRAM_NAME} help", f"{PROGRAM_NAME} help info"],
    },
    "build": {
        "usage": "build [OPTIONS] [PATH]",
        "summary": (
            "Build an OCI/Docker-compatible image from a Dockerfile."
            "\n\n"
            "PATH is the build context directory containing the "
            "Dockerfile (default: '.'). All COPY/ADD source paths "
            "resolve relative to it. A '.dockerignore' file in the "
            "context excludes patterns from COPY/ADD."
            "\n\n"
            "By default the image is stored in the local manifest "
            "cache under the tag given by --tag (default: the "
            "basename of PATH plus ':latest'). Once stored, "
            f"'{PROGRAM_NAME} install <tag>' resolves the tag against "
            "the cache first and installs entirely offline."
            "\n\n"
            "Use --output FILE to additionally write a standalone "
            "OCI image-layout tarball that 'docker load' or "
            f"'{PROGRAM_NAME} install FILE' also understands."
            "\n\n"
            "Use --install-as NAME to turn the freshly built image "
            "into a container in one step. Dockerfile image sources accept "
            "SHA-256 pins such as 'alpine@sha256:<digest>'."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            (
                "-f, --file [PATH]",
                "Use a Dockerfile at PATH instead of <PATH>/Dockerfile. "
                "Pass '-' to read the Dockerfile from standard input.",
            ),
            (
                "-t, --tag [REF]",
                "Image reference to assign, without a digest. Repeatable. Defaults to "
                "'<basename(PATH)>:latest', adjusted to Docker's name rules.",
            ),
            (
                "--build-arg [K=V]",
                "Set a build-time ARG. Only ARGs declared in the Dockerfile are honoured. Repeatable.",
            ),
            (
                "--build-context [name=VALUE]",
                "Define a named build context the Dockerfile refers to by "
                "name, from FROM or COPY --from=name. VALUE is a local "
                "directory (read like the main build context, with its own "
                ".dockerignore; FROM name stands the stage up from scratch "
                "with the tree copied in) or an image reference (pulled). "
                "Repeatable. A git source is not supported: clone the "
                "repository and pass the checkout instead.",
            ),
            (
                "-a, --architecture [ARCH]",
                "Target CPU architecture (default: host architecture). "
                f"Accepts {PROGRAM_NAME} names (aarch64, arm, i686, "
                "riscv64, x86_64) or Docker platform strings "
                "(linux/arm64, linux/amd64, ...). The single-platform "
                "spelling of --platform; passing both is only allowed "
                "when they name the same platform.",
            ),
            (
                "--platform [LIST]",
                "Build one image per platform, as a comma-separated list "
                "(linux/amd64,linux/arm64). Repeatable. An --output "
                "archive then carries an OCI image index over all of "
                "them, every --tag records every platform in the local "
                "cache, and --install-as installs the one platform this "
                "host can run. A platform that fails ends the build.",
            ),
            ("--target [STAGE]", "Stop after the named stage of a multi-stage build."),
            (
                "-o, --output [FILE]",
                "Write the built image as an OCI tarball to FILE. "
                "Compression is inferred from the extension "
                "(.oci.tar, .oci.tar.gz, .oci.tar.xz). Repeatable.",
            ),
            (
                "--export [type=local,dest=DIR | type=tar,dest=FILE]",
                "Export the rootfs itself, not the image: a directory "
                "(type=local) or a plain tarball (type=tar, compression from "
                "the extension). One platform, this host's own. Repeatable.",
            ),
            ("--install-as [NAME]", "Install the built image as a container named NAME after the build completes."),
            (
                "--secret [id=NAME[,src=PATH]]",
                "Expose a secret to RUN --mount=type=secret steps. Without "
                "src=, the value is read from the environment variable NAME. "
                "Secret contents never enter image layers or the build cache "
                "key. Repeatable.",
            ),
            (
                "--ssh [ID[=SOCK]]",
                "Expose an SSH agent socket to RUN --mount=type=ssh steps "
                "(default id 'default', socket $SSH_AUTH_SOCK). Repeatable.",
            ),
            ("--no-cache", "Disable build-step caching. Each instruction is executed fresh."),
            (
                "--allow-insecure",
                "Allow untrusted certificates and plain HTTP for registry build caches. "
                "Docker Hub always uses verified HTTPS.",
            ),
            (
                "--cache-from [type=local,src=DIR | type=registry,ref=REF]",
                "Import cached steps before building, from a directory "
                "(type=local) or a tagged registry artifact (type=registry). A "
                "directory that is not there yet imports nothing and is not an "
                "error; one that is there and is not a cache directory ends the "
                "build. Every layer is verified against its own digest and "
                "diff_id on the way in. Skipped under --no-cache. Repeatable.",
            ),
            (
                "--cache-to [type=local,dest=DIR | type=registry,ref=REF]",
                "Export the steps this build dispatched, to a directory "
                "(type=local) or a tagged registry artifact (type=registry), so another "
                "machine can serve them with --cache-from. Only this build's "
                "steps, added to whatever the target already holds. Repeatable.",
            ),
            (
                "--progress [auto|plain|tty|rawjson]",
                "Build output style: plain one-line-per-step, tty live "
                "redraw, or rawjson (one JSON event per line on stdout). "
                "Default 'auto' picks tty when stderr is a terminal.",
            ),
            ("-v, --verbose", "Echo each instruction and stream RUN output to the terminal."),
            ("-q, --quiet", "Hide progress and informational output. Mutually exclusive with --verbose."),
        ],
        "examples": [
            f"{PROGRAM_NAME} build -t myapp:1.0 .",
            f"{PROGRAM_NAME} build -t myapp:1.0 --output myapp.oci.tar.gz .",
            f"{PROGRAM_NAME} build -t myapp --install-as myapp .",
            f"{PROGRAM_NAME} build -f Dockerfile.arm --architecture aarch64 .",
            f"{PROGRAM_NAME} build -t myapp:1.0 --platform linux/amd64,linux/arm64 -o myapp.oci.tar .",
            f"{PROGRAM_NAME} build -t myapp --cache-to type=local,dest=.buildcache .",
            f"{PROGRAM_NAME} build -t myapp --build-context assets=../assets .",
        ],
        "footer": [
            {
                "title": "ROOT REQUIREMENT",
                "intro": (
                    "Since chroot-distro uses the host's native chroot "
                    "mechanism, running 'build' with 'RUN' instructions "
                    "executes commands against the in-progress rootfs "
                    "using chroot, which requires root privileges."
                ),
            },
            {
                "title": "AFTER BUILD",
                "intro": (
                    "Without --output and --install-as, the image is "
                    "stored only in the local cache. "
                    f"'{PROGRAM_NAME} install <tag>' resolves the "
                    "tag against the cache first; install proceeds "
                    "without network access when the manifest and "
                    "all layers are cached."
                ),
            },
            {
                "title": "ENVIRONMENT",
                "intro": (
                    "CD_USE_ISOLATION=1 runs each RUN step under maximum "
                    "isolation: a Linux namespace holder chrooted into the "
                    "in-progress rootfs (mount, PID, UTS, IPC via "
                    "unshare/nsenter), binding no host paths. The container's "
                    "/etc/resolv.conf is written so package installs keep DNS. "
                    "CD_USE_NS=1 runs RUN steps with the same namespaces but "
                    "the default mount set (holder not chrooted); "
                    "CD_USE_ISOLATION wins when both are set. Both accept "
                    "1/true/yes/on; build has no equivalent CLI flag. "
                    "Forwarded across privilege elevation automatically."
                ),
            },
            {
                "title": "LIMITATIONS",
                "intro": (
                    "RUN steps run under chroot, not a fully isolated container "
                    "runtime. BuildKit-only features (RUN --network, "
                    "RUN --security; COPY --link, --parents) are rejected with "
                    "an error. A multi-platform image index is written to an "
                    "--output archive only; 'push' uploads one platform at a "
                    "time, chosen with its own --architecture. Cache import and "
                    "export cover 'type=local' and 'type=registry' and no other; "
                    "provenance, SBOM and remote or git build contexts are not "
                    "implemented."
                ),
            },
        ],
    },
    "push": {
        "usage": "push [OPTIONS] IMAGE",
        "summary": (
            "Push a locally built image to a Docker/OCI registry. The "
            "image must have been produced by '"
            f"{PROGRAM_NAME} build -t IMAGE' first; the manifest and "
            "blobs are read straight from the local cache."
            "\n\n"
            "IMAGE is the same reference passed to 'build -t', for "
            "example 'myuser/myapp:1.0' (Docker Hub) or "
            "'ghcr.io/myorg/myapp:1.0' (custom registry). When no tag "
            "component is present, ':latest' is appended. A digest "
            "reference cannot be pushed."
            "\n\n"
            "By default the architecture matches the host. Use "
            "--architecture to push an image built for a different "
            "target arch. Each push publishes one platform to IMAGE's tag. "
            "Pushing another platform to the same tag replaces that manifest."
            "\n\n"
            "Layers and the image config blob that are already present "
            "on the registry are detected via HEAD requests and "
            "skipped, so re-pushing an unchanged image transfers only "
            "the small manifest."
            "\n\n"
            "Private repositories require authentication. Set "
            'CD_DOCKER_AUTH="user:password" (or '
            '"user:personal-access-token") before running push. '
            "The credentials are checked before anything is uploaded. "
            "Self-hosted registries that allow anonymous push do not "
            "need CD_DOCKER_AUTH set. Docker Hub is always reached over "
            "verified HTTPS, whatever --allow-insecure says."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            (
                "-a, --architecture [ARCH]",
                "Push the manifest built for the given architecture. "
                f"Accepts {PROGRAM_NAME} names (aarch64, arm, i686, "
                "riscv64, x86_64) or Docker platform strings "
                "(linux/arm64, linux/amd64, ...). Default: host "
                "architecture.",
            ),
            (
                "--allow-insecure",
                "Allow untrusted certificates and plain HTTP for a registry you trust. "
                "Docker Hub always uses verified HTTPS.",
            ),
            ("-q, --quiet", "Hide progress and informational output."),
        ],
        "examples": [
            f"{PROGRAM_NAME} push myuser/myapp:1.0",
            f"{PROGRAM_NAME} push ghcr.io/myorg/myapp:1.0",
            f"{PROGRAM_NAME} push --architecture aarch64 myuser/myapp:1.0",
        ],
        "footer": [
            {
                "title": "AUTHENTICATION",
                "intro": (
                    "Set CD_DOCKER_AUTH in 'username:password' format "
                    "before running push. The colon is mandatory; "
                    "bare tokens without a username cannot be used "
                    "because registry auth requires a token exchange "
                    "with Basic credentials. For GitHub Container "
                    "Registry, use a personal access token with the "
                    "'write:packages' scope as the password."
                ),
                "examples": [
                    "export CD_DOCKER_AUTH=user:password",
                    f"{PROGRAM_NAME} push ghcr.io/myorg/myapp:1.0",
                ],
            },
        ],
    },
    "backup": {
        "usage": "backup [OPTIONS] CONTAINER",
        "aliases": ("bak", "bkp"),
        "summary": (
            "Back up an idle, unmounted container into a TAR archive. "
            "Compression is determined by the output file extension or "
            "by the --compress option. Output to stdout is "
            "uncompressed by default."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            (
                "-c, --compress [TYPE]",
                "Force a specific compression algorithm, overriding the "
                "file extension. Supported values: gzip, bzip2, xz, none.",
            ),
            (
                "-o, --output [FILE]",
                "Write a new archive outside the container directory. When "
                "--compress is not given, compression is inferred from "
                "the file extension, such as .tar.gz, .tar.xz or .tar.zst.",
            ),
            ("-v, --verbose", "Log each file name as it is added to the archive."),
            ("-q, --quiet", "Hide progress and informational output. Mutually exclusive with --verbose."),
        ],
        "examples": [
            f"{PROGRAM_NAME} backup ubuntu --output ~/ubuntu.tar.xz",
        ],
    },
    "clear-cache": {
        "usage": "clear-cache [OPTIONS]",
        "aliases": ("clear", "cl"),
        "summary": ("Remove cached downloads and build data. Refuses while another command is using the cache."),
        "options": [
            ("-h, --help", "Show this help."),
            (
                "--build-cache",
                "Drop the build cache instead: the per-instruction index "
                "and the layer blobs only it was holding on to. The "
                "downloaded base images stay where they are.",
            ),
            (
                "--keep SIZE",
                "With --build-cache, prune least-recently-used entries until "
                "the pinned layers fit under SIZE (a number, optionally with "
                "a K, M or G suffix) instead of dropping the whole index.",
            ),
            ("-v, --verbose", "Log each removed file."),
            ("-q, --quiet", "Hide progress and informational output. Mutually exclusive with --verbose."),
        ],
        "examples": [
            f"{PROGRAM_NAME} clear-cache --build-cache",
        ],
        "footer": [
            {
                "title": "BUILD CACHE",
                "intro": (
                    "Each RUN a build executes is recorded in "
                    "build_cache_index.json against the layer it produced, "
                    "so a later build with the same parent, instruction and "
                    "inputs applies that layer instead of running the step "
                    "again. Nothing ever evicts those entries, and every "
                    "edit to a Dockerfile strands the ones before it, so "
                    "the index and its layers are the part of the cache "
                    "that only grows. --build-cache removes the index and "
                    "then sweeps the layer cache with the index no longer "
                    "counted as a reference: the layers of images you still "
                    "have are kept, and the build's own intermediates go "
                    "along with any blob nothing points at. The next build "
                    "re-runs every step. It refuses to run while another "
                    f"{PROGRAM_NAME} command holds a lock, since a build in "
                    "progress has recorded steps whose layers this would "
                    "unpin. --keep SIZE instead evicts only the "
                    "least-recently-used entries past SIZE, leaving the rest "
                    "for the next build. A build also prunes itself against "
                    "CD_BUILD_CACHE_MAX when that is set. To skip cache "
                    "lookups for one build without discarding anything, use "
                    f"'{PROGRAM_NAME} build --no-cache' instead."
                ),
            },
        ],
    },
    "copy": {
        "usage": "copy [OPTIONS] [DIST:]SRC [DIST:]DEST",
        "aliases": ("cp",),
        "summary": (
            "Copy files between the host filesystem and a chroot "
            "container. Both source and destination may be a local "
            "path or a 'container:path' reference."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            ("-m, --move", "Move the source. Keep it idle during a cross-filesystem move."),
            ("-r, --recursive", "Recursive mode for copying directories."),
            (
                "--chown USER[:GROUP]",
                "Give every transferred entry this owner instead of the "
                "source's numeric one. Names are resolved on the "
                "destination side: in the container's /etc/passwd and "
                "/etc/group for a 'container:path' destination, on the "
                "host otherwise. Numbers are taken as they stand, and "
                "':GROUP' changes only the group.",
            ),
            ("-v, --verbose", "Log each copied file."),
            ("-q, --quiet", "Hide progress and informational output. Mutually exclusive with --verbose."),
        ],
        "examples": [
            f"{PROGRAM_NAME} copy ./file.txt ubuntu:/root/file.txt",
            f"{PROGRAM_NAME} copy -r ./project ubuntu:/home/user/ --chown user",
        ],
        "footer": [
            {
                "title": "NOTES",
                "intro": (
                    "Numeric ownership, permissions and timestamps are "
                    "preserved; symlinks are copied as symlinks and "
                    "hardlinks become independent copies. Device nodes, "
                    "FIFOs and sockets are skipped with a warning. Glob "
                    "patterns are not supported."
                ),
            },
        ],
    },
    "install": {
        "usage": "install [OPTIONS] (IMAGE or URL or FILE)...",
        "aliases": ("add", "i", "in", "ins"),
        "summary": (
            "Create a chroot container from a given source: Docker image, "
            "OCI image archive, rootfs tarball or a web URL providing "
            "either of supported archive file formats."
            "\n\n"
            "Use a tag such as 'ubuntu:24.04' or pin the image with "
            "'ubuntu@sha256:<digest>'. When both are present, the digest "
            "selects the image. A pin requires registry access to verify "
            "metadata. You can use an official image's name alone ('ubuntu') "
            "or 'user/image' for other Docker Hub images. A bare name uses 'latest'."
            "\n\n"
            "By default Docker images will be pulled from Docker Hub. Custom "
            "registry needs to be specified as part of image reference. "
            "Example: 'ghcr.io/foo/bar:tag' or 'localhost:5000/foo'. A "
            "reference Docker would refuse is refused here too. Use './' "
            "to select a local archive whose name also parses as a tagged image."
            "\n\n"
            "Layers are cached locally and reused on subsequent "
            "installs of the same image. Registry tags refresh before creating "
            "container state; a failed image lookup creates no container or per-container lock."
            "\n\n"
            "An existing name accepts only the same registry/repository and architecture. "
            "Change the tag to upgrade. Reinstallation replaces the rootfs and loses "
            "local changes and installed packages. Stop sessions first. Use another name "
            "or remove the container for a different source. Unverifiable metadata "
            "and unfinished archive installs require removal before installing again."
            "\n\n"
            "The default name comes from the image name or the archive filename "
            "with its recognized extension removed. For a URL, the filename "
            "comes from its path. Use --name if the URL path has no filename "
            "or to install under a different name."
            "\n\n"
            "Archive download URLs are used only for the request. An archive "
            "can supply a registry tag for reset."
            "\n\n"
            "Private images require authentication. Set the environment "
            'variable CD_DOCKER_AUTH="user:password" before running '
            "the install command. Some registries use a personal access "
            "token instead of password. The credentials are checked "
            "before the download starts. Docker Hub is always reached "
            "over verified HTTPS, whatever --allow-insecure says."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            (
                "-n, --name [NAME]",
                "Set a custom name for the container. Must start with "
                "alphanumeric character and then may contain only latin "
                "letters, numbers and special symbols dot, minus, underscore. "
                "--override-alias is an alias.",
            ),
            (
                "-a, --architecture [ARCH]",
                "Override the target CPU architecture. Accepts native "
                "names (aarch64, arm, i686, riscv64, x86_64) or Docker "
                "platform strings (linux/arm64, linux/amd64, linux/arm/v7, "
                "linux/386, linux/riscv64). Running a foreign guest needs "
                "an enabled binfmt_misc dispatcher. Login can register "
                "a static QEMU user-mode emulator installed on the host.",
            ),
            (
                "--allow-insecure",
                "Allow untrusted certificates or redirects from HTTPS to plain HTTP when downloading. "
                "Docker Hub always uses verified HTTPS.",
            ),
            ("-q, --quiet", "Hide progress and informational output."),
        ],
        "examples": [
            f"{PROGRAM_NAME} install ubuntu:24.04",
            f"{PROGRAM_NAME} install -a x86_64 debian",
            f"{PROGRAM_NAME} install -n dist https://example.com/rootfs.tar",
            f"{PROGRAM_NAME} install -n dist ~/rootfs.tgz",
        ],
    },
    "list": {
        "usage": "list [OPTIONS]",
        "aliases": ("li", "ls"),
        "summary": (
            "List installed chroot containers with rootfs size, image "
            "source (from manifest.json when available), and busy/idle status."
            " On Termux, full reports need root; names-only list -q stays unprivileged."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            ("-v, --verbose", "Also show the image config: source URL, image type, default user, working directory and exposed ports."),
            ("-q, --quiet", "Print only container names, one per line."),
            (
                "--json",
                "Print one JSON document on stdout instead of the table, carrying every field -v shows plus size in bytes. Mutually exclusive with -v and -q.",
            ),
        ],
        "examples": [
            f"{PROGRAM_NAME} list",
            f"{PROGRAM_NAME} list -q",
            f"{PROGRAM_NAME} list --json",
        ],
    },
    "login": {
        "usage": "login [OPTIONS] CONTAINER [-- COMMAND ...]",
        "aliases": ("sh",),
        "summary": (
            "Start the login shell configured for the guest account. "
            "Put a command after '--' to run it instead. Bare command words "
            "before '--' are passed first."
            "\n\n"
            "Since chroot-distro runs real chroot processes, root permissions "
            "are required to mount directories and perform chroot."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            (
                "-u, --user [USER]",
                "User identity to switch to instead of root. Accepted forms: "
                "'name' (username from /etc/passwd), "
                "'name:group' (username and group name from /etc/passwd and /etc/group), "
                "'uid' (numeric UID), "
                "'uid:gid' (numeric UID and GID).",
            ),
            _ISOLATED_OPT,
            _MINIMAL_OPT,
            _NO_NEW_PRIVS_OPT,
            (
                "--shared-home",
                "Bind host home directory into the container. Ignored under --isolated.",
            ),
            (
                "--shared-tmp",
                "Bind host tmp directory to /tmp. Ignored under --isolated.",
            ),
            (
                "--shared-display",
                (
                    "Detect and share X11 and Wayland displays with a Linux guest."
                    if IS_TERMUX
                    else "Share X11, Wayland, sound (PulseAudio/PipeWire), and D-Bus with the container."
                )
                + " Ignored under --isolated. --shared-x11 accepted as an alias.",
            ),
            (
                "-b, --bind [SRC[:DEST[:OPTIONS]]]",
                "Custom filesystem binding. The optional third field OPTIONS "
                "is a comma-separated list of mount options applied via "
                "remount (e.g. 'ro', 'ro,nosuid'); SELinux relabel flags z/Z "
                "are accepted for docker-compat but ignored in a plain "
                "chroot. Can be specified multiple times. Ignored under --isolated.",
            ),
            ("-w, --work-dir [PATH]", "Set the initial working directory."),
            ("-e, --env VAR=VALUE", "Set an environment variable. Can be specified multiple times."),
            ("--get-chroot-cmd", "Print a shell command that repeats this request through chroot-distro."),
        ],
        "examples": [
            f"{PROGRAM_NAME} login ubuntu",
            f"{PROGRAM_NAME} login -u user ubuntu",
            f"{PROGRAM_NAME} login ubuntu -- ls -la /",
            f"{PROGRAM_NAME} login --shared-display ubuntu",
            f"{PROGRAM_NAME} login -b ~/project:/mnt/project ubuntu",
        ],
        "footer": [
            *(
                [
                    {
                        "title": "HOST BINDINGS",
                        "intro": ("Without --isolated, the following host paths are bound inside the container:"),
                        "bullets": [
                            ("/apex", None),
                            ("/data/dalvik-cache", None),
                            (f"/data/data/{TERMUX_APP_PACKAGE}", None),
                            ("/linkerconfig/ld.config.txt", None),
                            ("/linkerconfig/com.android.art/ld.config.txt", None),
                            ("/mnt/sdcard", None),
                            ("/odm", None),
                            ("/product", None),
                            ("/sdcard", None),
                            ("/storage/emulated/0", None),
                            ("/storage/self/primary", None),
                            ("/system", None),
                            ("/system_ext", None),
                            ("/vendor", None),
                        ],
                    }
                ]
                if IS_TERMUX
                else []
            ),
            {
                "title": "MULTIPLE SESSIONS",
                "intro": (
                    "Sessions of one container share its options. A session "
                    "joining a container that already has one adopts its "
                    "--bind mounts, its --shared-* directories and its --env "
                    "values, and whatever it asks for beyond them is mounted "
                    "into the running container, so a second login no longer "
                    "needs an unmount to add a bind. A --bind whose "
                    "destination the running container already fills from "
                    "another source is reported and ignored. --isolated binds "
                    "nothing at all, so requesting it while a non-isolated "
                    "session runs is an error; CD_USE_NS cannot be added to a "
                    "running container either, and a mismatch is a warning."
                ),
            },
            {
                "title": "ENVIRONMENT",
                "intro": (
                    "CD_USE_NS=1 enables full Linux namespace isolation "
                    "(mount, PID, UTS, IPC via unshare/nsenter) by default for "
                    "every login, while still keeping all the default bind "
                    "mounts. Unlike --isolated, it does NOT skip the extra "
                    "Android system/storage/$PREFIX (or Linux /tmp and display) "
                    "mounts: the goal is only namespace isolation, not a "
                    "reduced mount set. Accepts 1/true/yes/on. Use --isolated "
                    "when you also want the reduced mount set. "
                    "CD_USE_ISOLATION=1 is the env-var equivalent of --isolated: "
                    "it forces maximum isolation on (bind nothing) even without "
                    "the flag. Both are forwarded across privilege elevation."
                ),
            },
            {
                "title": "NOTES",
                "intro": (
                    (
                        "If host utilities like termux-api do not work, "
                        "ensure that PATH includes Termux bin directory as "
                        "well as special environment variables such as "
                        "ANDROID_ART_ROOT, ANDROID_DATA, ANDROID_I18N_ROOT, "
                        "ANDROID_ROOT, ANDROID_TZDATA_ROOT, BOOTCLASSPATH, "
                        "EXTERNAL_STORAGE. Valid values can be retrieved "
                        "through Termux shell."
                        "\n\n"
                        "Host storage bindings such as /sdcard may be "
                        "disabled if Termux app does not have necessary "
                        "permissions."
                        "\n\n"
                        if IS_TERMUX
                        else ""
                    )
                    + f"{CANONICAL_PROGRAM_NAME} comes without any guarantee "
                    "that any user-selected distribution image will work "
                    "properly. Any kind of observed bugs could happen "
                    "because of incompatibilities with the host kernel."
                ),
            },
        ],
    },
    "remove": {
        "usage": "remove [OPTIONS] CONTAINER...",
        "aliases": ("rm",),
        "summary": (
            "Stop sessions, verify mount cleanup, then permanently delete the container "
            "and its runtime data. Cleanup failure prevents deletion. No confirmation "
            "is requested. Successful removal frees the name for any image and removes "
            "legacy lock files. Protected lock files remain reusable."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            ("-v, --verbose", "Log each deleted file."),
            ("-q, --quiet", "Hide progress and informational output. Mutually exclusive with --verbose."),
        ],
        "examples": [
            f"{PROGRAM_NAME} remove ubuntu",
            f"{PROGRAM_NAME} remove ubuntu debian",
        ],
    },
    "unmount": {
        "usage": "unmount CONTAINER",
        "aliases": ("umount", "um"),
        "summary": "Stop the active sessions of a container and remove its mounts after they exit.",
        "options": [
            ("-h, --help", "Show this help."),
        ],
        "examples": [
            f"{PROGRAM_NAME} unmount ubuntu",
        ],
    },
    "rename": {
        "usage": "rename OLDNAME NEWNAME",
        "summary": "Rename an idle container and move its runtime data to the new name.",
        "options": [
            ("-h, --help", "Show this help."),
            ("-q, --quiet", "Hide progress and informational output."),
        ],
        "examples": [
            f"{PROGRAM_NAME} rename ubuntu ubuntu-old",
        ],
    },
    "reset": {
        "usage": "reset [OPTIONS] CONTAINER",
        "summary": (
            "Rebuild the specified container from the registry reference stored "
            "in its manifest. All current data inside the container will be lost."
            "\n\n"
            "Stop sessions first. Metadata and layers are fetched before clearing files. "
            "Archive installs need a saved registry tag. "
            "Run reset again to retry an incomplete reset."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            ("-q, --quiet", "Hide progress and informational output."),
            (
                "--allow-insecure",
                "Allow HTTP or untrusted certificates for a custom registry for this reset. "
                "Docker Hub always uses verified HTTPS.",
            ),
        ],
        "examples": [
            f"{PROGRAM_NAME} reset ubuntu",
        ],
    },
    "restore": {
        "usage": "restore [OPTIONS] [BACKUP_FILE]",
        "summary": (
            "Restore container from a backup archive. When backup file "
            "is not specified, archive data is read from stdin."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            ("-v, --verbose", "Log each extracted file."),
            ("-q, --quiet", "Hide progress and informational output. Mutually exclusive with --verbose."),
        ],
        "examples": [
            f"{PROGRAM_NAME} restore ubuntu.tar.xz",
            f"{PROGRAM_NAME} restore ~/backups/ubuntu.tar.xz",
            f"{PROGRAM_NAME} restore /path/to/ubuntu.tar.xz",
            f"gpg -d ubuntu.tar.gpg | {PROGRAM_NAME} restore",
        ],
        "footer": [
            {
                "title": "NOTES",
                "intro": (
                    "Compression is detected automatically from the "
                    "file header. Supported: gzip, bzip2, xz, zstd, "
                    "uncompressed tar. Applies to both file and "
                    "stdin input."
                    "\n\n"
                    "Restore expects the layout written by backup, with files "
                    "under <name>/rootfs/ and an optional <name>/manifest.json. "
                    "The archive must contain one container rootfs. "
                    "Restore warns and skips invalid JSON manifests and manifests larger than 16 MiB."
                    "\n\n"
                    "Restore reuses the container name baked into the "
                    "archive and refuses to overwrite one that is already "
                    "installed; remove it first, or install the archive "
                    "under a new name with install --name."
                ),
            },
        ],
    },
    "run": {
        "usage": "run [OPTIONS] CONTAINER [-- ARG ...]",
        "summary": (
            "Run the Entrypoint and/or Cmd defined in the "
            "container's Docker image manifest. Arguments given "
            "after '--' are appended to Entrypoint (replacing the "
            "image-defined Cmd). If neither Entrypoint nor Cmd is "
            "defined and no arguments are given, an error is "
            "reported."
            "\n\n"
            "Primarily intended to be used with server images."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            (
                "-u, --user [USER]",
                "User identity to switch to instead of root. Accepted forms: "
                "'name' (username from /etc/passwd), "
                "'name:group' (username and group name from /etc/passwd and /etc/group), "
                "'uid' (numeric UID), "
                "'uid:gid' (numeric UID and GID).",
            ),
            _ISOLATED_OPT,
            _MINIMAL_OPT,
            _NO_NEW_PRIVS_OPT,
            (
                "--shared-home",
                "Bind host home directory into the container. Ignored under --isolated.",
            ),
            (
                "--shared-tmp",
                "Bind host tmp directory to /tmp. Ignored under --isolated.",
            ),
            (
                "--shared-display",
                (
                    "Detect and share X11 and Wayland displays with a Linux guest."
                    if IS_TERMUX
                    else "Share X11, Wayland, sound (PulseAudio/PipeWire), and D-Bus with the container."
                )
                + " Ignored under --isolated. --shared-x11 accepted as an alias.",
            ),
            (
                "-b, --bind [SRC[:DEST[:OPTIONS]]]",
                "Custom filesystem binding. The optional third field OPTIONS "
                "is a comma-separated list of mount options applied via "
                "remount (e.g. 'ro', 'ro,nosuid'); SELinux relabel flags z/Z "
                "are accepted for docker-compat but ignored in a plain "
                "chroot. Can be specified multiple times. Ignored under --isolated.",
            ),
            ("-w, --work-dir [PATH]", "Set the initial working directory."),
            ("-e, --env VAR=VALUE", "Set an environment variable. Can be specified multiple times."),
            (
                "--entrypoint EXECUTABLE",
                "Replace the image Entrypoint and clear the image Cmd. Pass arguments for the executable after '--'.",
            ),
            (
                "-d, --detach",
                "Run the command in the background and return immediately. "
                "Output is written to a per-container log file (its path is "
                "printed) and the container stays mounted. Stop the detached "
                f"command with '{PROGRAM_NAME} kill CONTAINER'.",
            ),
            ("--get-chroot-cmd", "Print a shell command that repeats this request through chroot-distro."),
        ],
        "examples": [
            f"{PROGRAM_NAME} run nextcloud",
            f"{PROGRAM_NAME} run --detach nextcloud",
            f"{PROGRAM_NAME} run ubuntu --isolated -- /bin/echo hi",
        ],
        "footer": [
            {
                "title": "ENVIRONMENT",
                "intro": (
                    "CD_USE_NS=1 enables full Linux namespace isolation "
                    "(mount, PID, UTS, IPC via unshare/nsenter) by default for "
                    "every run, while still keeping all the default bind "
                    "mounts. Unlike --isolated, it does NOT skip the extra "
                    "Android system/storage/$PREFIX (or Linux /tmp and display) "
                    "mounts. Accepts 1/true/yes/on. CD_USE_ISOLATION=1 is the "
                    "env-var equivalent of --isolated (maximum isolation, bind "
                    "nothing), forced on even without the flag."
                ),
            },
        ],
    },
    "kill": {
        "usage": "kill [--name] (CONTAINER | PID)",
        "aliases": ("k", "stop"),
        "summary": (
            "Forcibly stop a running container. The argument may be a container "
            "name or a PID shown by 'ps'. A verified PID takes precedence over "
            "a numeric container name. Processes receive the image stop signal "
            "or SIGTERM, then SIGKILL if needed. Mount cleanup follows."
        ),
        "options": [
            ("--name", "Treat the argument as a container name, even when it is numeric."),
            ("-h, --help", "Show this help."),
        ],
        "examples": [
            f"{PROGRAM_NAME} kill ubuntu",
            f"{PROGRAM_NAME} kill 111579",
        ],
    },
    "ps": {
        "usage": "ps [OPTIONS]",
        "summary": (
            "List every active container session (one row per live "
            "login or run). Shows PID, container name, session type "
            "(login or run), user, uptime, and command. Requires root."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            ("-q, --quiet", "Print only PIDs, one per line (for scripting)."),
            (
                "--json",
                "Print one JSON document on stdout: every session record with uptime in seconds, plus any orphaned processes found per container. Mutually exclusive with -q.",
            ),
        ],
        "examples": [
            f"{PROGRAM_NAME} ps",
            f"{PROGRAM_NAME} ps -q",
            f"{PROGRAM_NAME} ps --json",
        ],
    },
    "diff": {
        "usage": "diff [OPTIONS] CONTAINER",
        "summary": (
            "Inspect changes to files and directories in a container's "
            "filesystem relative to the OCI/Docker image it was installed "
            "from. Output uses Docker-style markers:"
            "\n\n"
            "  A  a file or directory was added\n"
            "  C  a file or directory was changed\n"
            "  D  a file or directory was deleted"
            "\n\n"
            "Skips /dev, /proc, /sys, /run, /tmp and other mounts visible "
            "to this command. The first comparison rebuilds the original image "
            "from cached layers and records a baseline for later comparisons."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            (
                "--json",
                "Print one JSON document on stdout instead of the marked list: the container name and its added, modified and deleted paths.",
            ),
        ],
        "examples": [
            f"{PROGRAM_NAME} diff ubuntu",
            f"{PROGRAM_NAME} diff ubuntu --json",
        ],
    },
    "search": {
        "usage": "search [OPTIONS] TERM",
        "aliases": ("find", "se"),
        "summary": (
            "Search Docker Hub for images matching TERM. Prints the image "
            "name, star count, whether it is an official image, and a short "
            "description. Requires network access; does not require root."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            ("-l, --limit [N]", "Maximum number of results to show (default: 25, max: 100)."),
            ("-q, --quiet", "Hide progress and informational output."),
        ],
        "examples": [
            f"{PROGRAM_NAME} search nextcloud",
            f"{PROGRAM_NAME} search --limit 50 ubuntu",
        ],
    },
    "info": {
        "usage": "info [OPTIONS]",
        "aliases": ("version-info", "nf"),
        "summary": (
            "Print a structured diagnostics report about the host and installed "
            "containers. Useful to attach when filing a bug report so issues can "
            "be reproduced and triaged faster."
            "\n\n"
            "The report covers six sections:"
            "\n\n"
            "  Program  chroot-distro version, Python version, data location.\n"
            "  Host     On Termux: Termux version, Android release/SDK, device. "
            "On Linux: distribution name/version, kernel, libc. Host CPU "
            "architecture and 32-bit support are shown in both cases.\n"
            "  Capabilities Host checks that affect launching containers: "
            "privilege-escalation tool (sudo/doas/pkexec/su), Termux /data "
            "suid/exec flags, binfmt_misc + QEMU for foreign architectures, "
            "unshare/nsenter and user-namespace support, free disk space on "
            "the data dir, download cache size, and SELinux/AppArmor mode.\n"
            "  Kernel   Which kernel features the program relies on actually "
            "work here, probed by trying them: the namespaces (created in a "
            "throw-away child), the pseudo-filesystems a login mounts, and "
            "cgroups. Nothing is read from a kernel build config, so a line "
            "says what this kernel does, not what its config claims.\n"
            "  Images   Every installed container with rootfs size, "
            "architecture, image source, busy/idle status, plus source URL and "
            "image type from manifest labels when available. A rootfs holding no "
            "shell to read an architecture out of is answered from the "
            "manifest.\n"
            "  Analysis Lightweight checks per image: architecture mismatch "
            "against the host, a missing manifest, an empty rootfs. An image with "
            "no base distribution at all, a scratch or distroless one, is "
            "reported under Images rather than flagged: it ships no shell by "
            "design and is started with 'run'."
            "\n\n"
            "Read-only, and always run as root: it elevates the way every other "
            "command does, and fails with an error rather than reporting less "
            "when root cannot be obtained."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            (
                "--json",
                "Print the same report as one JSON document on stdout, with every section the text report shows: program, host, capabilities, kernel support, containers, running count, and analysis findings.",
            ),
        ],
        "examples": [
            f"{PROGRAM_NAME} info",
            f"{PROGRAM_NAME} info --json",
        ],
    },
    "sync": {
        "usage": "sync [OPTIONS] [DIST:]SRC [DIST:]DEST",
        "summary": (
            "Efficiently synchronize directory between host and container "
            "by copying only modified files and deleting those which "
            "absent in the source. Files compared by size and modification "
            "timestamp, however it is possible to use more strict "
            "verification by checksum."
            "\n\n"
            "Both source and destination may be a local path or a "
            "'container:path' reference."
        ),
        "options": [
            ("-h, --help", "Show this help."),
            (
                "-c, --checksum",
                "Compare files by size and CRC32 checksum instead of "
                "size and modification time. Slower but with high precision.",
            ),
            (
                "-d, --delete",
                "After a complete sync and destination scan, remove entries "
                "that have no counterpart in the source. Requires a directory "
                "source and stays on the selected destination mount.",
            ),
            (
                "--chown USER[:GROUP]",
                "Give every transferred entry this owner instead of the "
                "source's numeric one. Names are resolved on the "
                "destination side: in the container's /etc/passwd and "
                "/etc/group for a 'container:path' destination, on the "
                "host otherwise. Numbers are taken as they stand, and "
                "':GROUP' changes only the group.",
            ),
            ("-v, --verbose", "Log each synced or deleted entry."),
            ("-q, --quiet", "Hide progress and informational output. Mutually exclusive with --verbose."),
        ],
        "examples": [
            f"{PROGRAM_NAME} sync ./dotfiles/ ubuntu:/root/",
            f"{PROGRAM_NAME} sync --delete ./app/ ubuntu:/opt/app/",
            f"{PROGRAM_NAME} sync ./dotfiles/ ubuntu:/home/user/ --chown user:user",
        ],
        "footer": [
            {
                "title": "NOTES",
                "intro": (
                    "Numeric ownership, permissions and timestamps are "
                    "preserved for directories as well as files, and a "
                    "change to any of them alone is applied without "
                    "rewriting the file. Device nodes, FIFOs and sockets "
                    "are skipped with a warning."
                ),
            },
        ],
    },
}


TOP_COMMANDS = [
    ("help", "Show general or command-specific help."),
    ("install", "Install distribution from OCI image or rootfs archive."),
    ("list", "List created containers."),
    ("login", "Start interactive shell inside a container."),
    ("run", "Run container entrypoint in server or distroless images."),
    ("remove", "Delete a container.", "Destroys data!"),
    ("unmount", "Safely unmount a container."),
    ("rename", "Rename a container."),
    ("reset", "Reinstall a container from scratch.", "Destroys data!"),
    ("backup", "Save container as a TAR archive."),
    ("restore", "Restore container from a TAR archive.", "Destroys data!"),
    ("clear-cache", "Delete cached downloads."),
    ("copy", "Copy files from/to container."),
    ("sync", "Sync files from/to container."),
    ("build", "Build an OCI image from a Dockerfile."),
    ("push", "Push a locally built image to a registry."),
    ("ps", "List active container sessions."),
    ("kill", "Forcibly stop a running container."),
    ("diff", "Inspect filesystem changes in a container."),
    ("search", "Search Docker Hub for images."),
    ("info", "Show host and container diagnostics for bug reports."),
]
