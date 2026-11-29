#!/usr/bin/env bash
# Download only released artifacts and verify the exact source and workflow.
set -euo pipefail
export LC_ALL=C
target=$1
mkdir -p "$target"
cd "$target"
repo=DenisGraffDenCorp/PAM-Manager
tag=$(gh api --paginate "repos/$repo/releases?per_page=100" --jq \
  '.[] | select(.draft == false and .prerelease == true) | .tag_name' |
  awk '/^v[0-9]+\.[0-9]+\.[0-9]+-rc\.[0-9]+$/' | sort -V | tail -n 1)
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+-rc\.[0-9]+$ ]]
sha=$(git -C "$GITHUB_WORKSPACE" rev-parse --verify "$tag^{commit}")
git -C "$GITHUB_WORKSPACE" merge-base --is-ancestor "$sha" HEAD
gh release download "$tag" -R "$repo" -p '*.deb' -p '*.pkg.tar.zst' -p SHA256SUMS
[[ $(find . -maxdepth 1 -name '*.deb' | wc -l) == 1 ]]
[[ $(find . -maxdepth 1 -name '*.pkg.tar.zst' | wc -l) == 1 ]]
for package in *.deb *.pkg.tar.zst; do
  awk -v name="$package" '$2 == name { print; n++ } END { if (n != 1) exit 1 }' SHA256SUMS |
    sha256sum --strict --check
  gh attestation verify "$package" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/arch-release.yml" \
    --source-ref "refs/tags/$tag" --source-digest "$sha" --deny-self-hosted-runners
done
printf '%s\n' "$tag" > version.txt
