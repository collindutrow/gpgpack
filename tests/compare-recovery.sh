#!/usr/bin/env bash
# Compare a complete source to a fresh git-remote-gcrypt clone.
set -euo pipefail

source_repo=${1:?source repository}
restored=${2:?restored repository}

# Keep sorted comparison files outside both repositories.
scratch=$(mktemp -d)
trap 'rm -f "$scratch"/{source,restored}.{refs,objects}; rmdir "$scratch"' EXIT

export LC_ALL=C GIT_NO_LAZY_FETCH=1 GIT_NO_REPLACE_OBJECTS=1
unset GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_OBJECT_DIRECTORY GIT_DIR GIT_WORK_TREE

# Verify the restored object database without borrowing source objects.
test ! -e "$(git -C "$restored" rev-parse --path-format=absolute --git-path objects/info/alternates)"
git -C "$restored" fsck --full --strict

# Normalize remote-tracking names before comparing branches and tags.
git -C "$source_repo" for-each-ref --format='%(objectname) %(refname)' refs/heads refs/tags | sort > "$scratch/source.refs"
git -C "$restored" for-each-ref --format='%(objectname) %(refname)' refs/remotes/origin refs/tags |
    sed -e '/ refs\/remotes\/origin\/HEAD$/d' -e 's@ refs/remotes/origin/@ refs/heads/@' | sort > "$scratch/restored.refs"
test -s "$scratch/source.refs"
diff -u "$scratch"/{source,restored}.refs

# Compare every reachable object, including those absent from the checkout.
git -C "$source_repo" rev-list --objects --no-object-names --branches --tags | sort > "$scratch/source.objects"
git -C "$restored" rev-list --objects --no-object-names --remotes=origin --tags | sort > "$scratch/restored.objects"
diff -u "$scratch"/{source,restored}.objects

echo "Matched $(wc -l < "$scratch/source.refs") refs and $(wc -l < "$scratch/source.objects") objects"
