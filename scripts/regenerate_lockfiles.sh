#!/usr/bin/env bash
#
# Regenerate the resolved dependency lockfiles, with uv.
#
# Run this after changing any pin in requirements.txt or requirements-minimal.txt
# — including a Dependabot bump. `scripts/lockfile.py check` runs in the unit
# suite and in the image build, so forgetting is a failing check rather than a
# security patch that quietly does not ship.
#
# uv resolves for each published platform (linux x86_64 and aarch64, glibc
# wheels) and for the Python the Dockerfile's builder runs, read from the
# Dockerfile rather than repeated here. It needs no Docker and no emulation, and
# takes about a second a file where the pip-in-the-base-image version took
# minutes. Measured against the lock this replaced: the same 123 packages for
# both architectures.
#
# The existing lock is handed to uv as its output file, and uv treats the pins
# already in that file as preferences. A regeneration therefore moves what the
# change under review needs moved (the bumped pin, and whatever depends on it)
# and nothing else. The pip-based version re-resolved everything and moved
# transitive pins the change had nothing to do with (#1076 had four).
#
# Both platforms are resolved and compared. One lockfile is only correct while
# they agree; the moment they stop agreeing this refuses to write rather than
# silently pick the one it happened to run first.
#
# pip remains the judge of what pip installs: the image build runs `pip install
# -r` on the lock for both architectures, and CI resolves every requirements
# file with pip for both. A lock uv wrote and pip cannot install fails there.
#
# Arguments are handed to uv for the two locks the image installs from, so an
# advisory is a one-liner: `scripts/regenerate_lockfiles.sh --upgrade-package NAME`.
# The locks resolved under requirements.constraints follow the image's pin from
# there. The two that are not (publish and Galaxy) get the arguments too: without
# them a package they share with the image stays where their own lock holds it, as
# urllib3 2.8.0 did in requirements-publish.lock while the image moved to 2.8.1.
#
# Needs uv (https://docs.astral.sh/uv/): `pip install uv` or `brew install uv`.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v uv >/dev/null 2>&1; then
    echo "uv is required (https://docs.astral.sh/uv/): pip install uv, or brew install uv" >&2
    exit 1
fi

PYTHON_VERSION="$(sed -n 's/^FROM python:\([0-9][0-9]*\.[0-9][0-9]*\)[^ ]* AS builder$/\1/p' Dockerfile | head -1)"
if [ -z "$PYTHON_VERSION" ]; then
    echo "could not read the builder's Python version out of the Dockerfile" >&2
    exit 1
fi

# The platform tag CI resolves with (ci.yml, "Resolve the optional requirements
# for both published architectures"); the glibc of the base image is newer, and
# resolving for 2_28 and for 2_40 gave the same set.
PLATFORMS="x86_64-manylinux_2_28 aarch64-manylinux_2_28"

echo "uv:     $(uv --version)"
echo "python: $PYTHON_VERSION"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# resolve REQ LOCK [EXTRA uv ARGS...]: resolve REQ for both architectures, with
# the hashes of every file the index publishes for each pinned version, into
# $WORK/<platform>.txt, and refuse if the two architectures disagree.
resolve() {
    req="$1"; lock="$2"; shift 2
    for platform in $PLATFORMS; do
        echo "  resolving for $platform"
        # The current lock is the starting point: its pins are uv's preferences.
        if [ -f "$lock" ]; then cp "$lock" "$WORK/$platform.txt"; else : > "$WORK/$platform.txt"; fi
        uv pip compile "$req" "$@" --python-version "$PYTHON_VERSION" --python-platform "$platform" \
            --generate-hashes --no-header --no-annotate --quiet --output-file "$WORK/$platform.txt"
        # Only the pins, sorted, for the comparison that names a package.
        sed 's/ *#.*//; s/ *\\$//' "$WORK/$platform.txt" | grep -E '^[A-Za-z0-9._-]+==' | sort > "$WORK/$platform.pins"
    done

    first="$(echo "$PLATFORMS" | cut -d' ' -f1)"
    for platform in $PLATFORMS; do
        if ! diff -u "$WORK/$first.pins" "$WORK/$platform.pins" > "$WORK/skew.diff"; then
            echo "::error::$req resolves differently on the two published architectures." >&2
            echo "One lockfile can no longer speak for both. The difference:" >&2
            cat "$WORK/skew.diff" >&2
            exit 1
        fi
        # The hashes too: one lock serves both builds only while the set of
        # files it lists is the same whichever architecture resolved it. uv
        # lists every file of the version, so it is; this keeps it a check.
        if ! diff -q "$WORK/$first.txt" "$WORK/$platform.txt" > /dev/null; then
            echo "::error::$req resolves to the same versions but different hashes on the two architectures." >&2
            diff -u "$WORK/$first.txt" "$WORK/$platform.txt" | head -40 >&2
            exit 1
        fi
    done
    if [ "$first" = "$(echo "$PLATFORMS" | awk '{print $NF}')" ]; then
        echo "  resolved for $first only"
    else
        echo "  both architectures resolve identically, hashes included"
    fi
}

for req in requirements.txt requirements-minimal.txt; do
    lock="${req%.txt}.lock"
    echo
    echo "=== $req -> $lock (+ ${lock%.lock}.constraints) ==="
    resolve "$req" "$lock" "$@"
    python3 scripts/lockfile.py write "$req" "$WORK/$first.txt" "$lock" --constraints
done

# The builder's own tools: pip, setuptools, wheel and what they need. They used
# to be installed unpinned (`pip install pip==X -U setuptools wheel`), so they
# were the one part of the image that was build-day luck. Constrained by the
# main lock, so a package both need (setuptools) is the same version in both.
echo
echo "=== requirements-build.txt -> requirements-build.lock ==="
resolve requirements-build.txt requirements-build.lock -c requirements.constraints
python3 scripts/lockfile.py write requirements-build.txt "$WORK/$first.txt" requirements-build.lock

# The test requirements, for the jobs that run tests on the locked set: typecheck, the UI and
# real-certificate jobs on the self-hosted host, and the live jobs (CA endpoints, wiki, storage,
# acme-dns). Constrained by the main lock, so a package both need is the version the image ships,
# and the two install in one hashed pip command. The `-e` lines for the two clients have no file
# to hash: uv resolves them for their dependencies, and the lock leaves them out; the jobs
# install the clients after the lock with --no-deps --no-build-isolation.
echo
echo "=== requirements-test.txt -> requirements-test.lock ==="
resolve requirements-test.txt requirements-test.lock -c requirements.constraints
python3 scripts/lockfile.py write requirements-test.txt "$WORK/$first.txt" requirements-test.lock

# The storage-live job: the test requirements and the two optional backends it runs against.
# x86_64 only, the hosted runner it runs on: the Infisical SDK is a compiled core, and the
# release it is pinned to has no aarch64 Linux wheel, so one lock cannot speak for both.
echo
echo "=== requirements-storage-live.txt -> requirements-storage-live.lock (x86_64 only) ==="
ALL_PLATFORMS="$PLATFORMS"
PLATFORMS="x86_64-manylinux_2_28"
resolve requirements-storage-live.txt requirements-storage-live.lock -c requirements.constraints
python3 scripts/lockfile.py write requirements-storage-live.txt "$WORK/$first.txt" requirements-storage-live.lock
PLATFORMS="$ALL_PLATFORMS"

# The fuzzing job: Atheris, on top of the image's set. x86_64 only: Atheris publishes Linux
# x86_64 wheels and no source distribution, so there is nothing to resolve for aarch64.
echo
echo "=== requirements-fuzz.txt -> requirements-fuzz.lock (x86_64 only) ==="
PLATFORMS="x86_64-manylinux_2_28"
resolve requirements-fuzz.txt requirements-fuzz.lock -c requirements.constraints
python3 scripts/lockfile.py write requirements-fuzz.txt "$WORK/$first.txt" requirements-fuzz.lock
PLATFORMS="$ALL_PLATFORMS"

# What publish-clients.yml builds and uploads the clients to PyPI with: build, twine and the
# backend, since the job builds with --no-isolation. Not constrained by the main lock: that job
# installs nothing else.
echo
echo "=== requirements-publish.txt -> requirements-publish.lock ==="
resolve requirements-publish.txt requirements-publish.lock "$@"
python3 scripts/lockfile.py write requirements-publish.txt "$WORK/$first.txt" requirements-publish.lock

# Tools CI runs outside the image: flake8 for the lint job, and ansible-core in
# the job that publishes to Galaxy with the Galaxy API key. Locked with hashes
# for the same reason as the image: the version alone does not say which file.
#
# The Galaxy job runs the Python its own workflow names, not the image's, and its lock is
# resolved for that one: ansible-core 2.22 requires Python 3.13 while the image runs 3.12.
GALAXY_PYTHON_VERSION="$(sed -n "s/^ *python-version: '\([0-9][0-9]*\.[0-9][0-9]*\)'.*/\1/p" .github/workflows/publish-galaxy.yml | head -1)"
if [ -z "$GALAXY_PYTHON_VERSION" ]; then
    echo "could not read the Galaxy job's Python version out of publish-galaxy.yml" >&2
    exit 1
fi
IMAGE_PYTHON_VERSION="$PYTHON_VERSION"
for req in requirements-lint.txt requirements-galaxy.txt; do
    lock="${req%.txt}.lock"
    if [ "$req" = requirements-galaxy.txt ]; then PYTHON_VERSION="$GALAXY_PYTHON_VERSION"; fi
    echo
    echo "=== $req -> $lock (Python $PYTHON_VERSION) ==="
    # The lint lock is installed into the test environments (flake8, bandit), so a package it
    # shares with the image (PyYAML) is held to the image's version.
    if [ "$req" = requirements-lint.txt ]; then
        resolve "$req" "$lock" -c requirements.constraints
    else
        resolve "$req" "$lock" "$@"
    fi
    python3 scripts/lockfile.py write "$req" "$WORK/$first.txt" "$lock"
    PYTHON_VERSION="$IMAGE_PYTHON_VERSION"
done

echo
python3 scripts/lockfile.py check \
    requirements.txt:requirements.lock \
    requirements-minimal.txt:requirements-minimal.lock \
    requirements-build.txt:requirements-build.lock \
    requirements-lint.txt:requirements-lint.lock \
    requirements-galaxy.txt:requirements-galaxy.lock \
    requirements-test.txt:requirements-test.lock \
    requirements-storage-live.txt:requirements-storage-live.lock \
    requirements-publish.txt:requirements-publish.lock \
    requirements-fuzz.txt:requirements-fuzz.lock
