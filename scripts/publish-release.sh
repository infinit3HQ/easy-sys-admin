#!/usr/bin/env bash
# Publishes a stable GitHub release in three steps, each run by its own job in
# .github/workflows/release.yml:
#
#   prepare  check the tag, tag both images, write digests to GITHUB_OUTPUT
#   sign     extract the release files from the control plane image, sign
#            them and both images with cosign (keyless, GitHub OIDC)
#   publish  check the signatures and create the release with every file
#
# Only the sign job can get an OIDC token. Only the publish job can write
# releases.
set -euo pipefail

step=${1:?Pass prepare, sign or publish}
tag=${RELEASE_VERSION:?Set RELEASE_VERSION}
repository=${GITHUB_REPOSITORY:?Set GITHUB_REPOSITORY}
if [[ ! "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || (( ${#tag} > 128 )); then
  echo 'Use a stable version tag in vMAJOR.MINOR.PATCH format.' >&2
  exit 1
fi
registry="ghcr.io/$(printf '%s' "$repository" | tr '[:upper:]' '[:lower:]')"
images=("$registry-control-plane" "$registry-web")
helpers=(esa-helper-linux-amd64 esa-helper-linux-arm64 esa-agent-linux-amd64 esa-agent-linux-arm64)
# Every file attached to the release, apart from the bundles.
files=(esa-linux-amd64 esa-linux-arm64 "${helpers[@]}" esa-agent-install.sh SHA256SUMS)
# The signing identity: this workflow file on the ref it ran from (main).
identity="https://github.com/${GITHUB_WORKFLOW_REF:?Set GITHUB_WORKFLOW_REF}"
issuer=https://token.actions.githubusercontent.com

inspect_digest() {
  docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}'
}

# release_state prints none, draft or published.
release_state() {
  local draft
  if ! draft=$(gh release view "$tag" --repo "$repository" --json isDraft --jq .isDraft 2>/dev/null); then
    echo none
  elif [[ "$draft" == true ]]; then
    echo draft
  else
    echo published
  fi
}

digest_ok() { [[ "$1" =~ ^sha256:[0-9a-f]{64}$ ]]; }

# Set by sign and publish, cleaned up on exit.
cid=''
notes=''
cleanup() {
  [[ -z "$cid" ]] || docker rm -f "$cid" >/dev/null 2>&1 || true
  [[ -z "$notes" ]] || rm -f "$notes"
}
trap cleanup EXIT

prepare() {
  local sha state i image digest existing
  local -a digests needs_tag
  if ! sha=$(git rev-parse --verify "refs/tags/$tag^{commit}") || ! git merge-base --is-ancestor "$sha" HEAD; then
    echo 'The release tag must point to a commit in main.' >&2
    exit 1
  fi
  state=$(release_state)
  if [[ "$state" == published ]]; then
    echo "Release $tag already exists."
    printf 'skip=true\n' >> "$GITHUB_OUTPUT"
    exit 0
  fi

  # Check both images and existing version tags before writing anything.
  for i in "${!images[@]}"; do
    image=${images[$i]}
    if ! digest=$(inspect_digest "$image:sha-$sha") || ! digest_ok "$digest"; then
      echo "No verified main build for $image at $sha. Wait for main CI to publish both images." >&2
      exit 1
    fi
    digests[i]=$digest
    needs_tag[i]=false
    if existing=$(inspect_digest "$image:$tag" 2>&1); then
      if [[ "$existing" != "$digest" ]]; then
        echo "$image:$tag already points to a different digest." >&2
        exit 1
      fi
    elif [[ "$existing" == *": not found" ]]; then
      needs_tag[i]=true
    else
      echo "$existing" >&2
      exit 1
    fi
  done

  for i in "${!images[@]}"; do
    if [[ "${needs_tag[$i]}" == true ]]; then
      docker buildx imagetools create --tag "${images[$i]}:$tag" "${images[$i]}@${digests[$i]}"
    fi
    if [[ $(inspect_digest "${images[$i]}:$tag") != "${digests[$i]}" ]]; then
      echo "${images[$i]}:$tag does not match the verified build." >&2
      exit 1
    fi
  done
  printf 'skip=false\nsha=%s\ncontrol-plane=%s\nweb=%s\n' "$sha" "${digests[0]}" "${digests[1]}" >> "$GITHUB_OUTPUT"
}

sign() {
  local sha=${RELEASE_SHA:?Set RELEASE_SHA} out=${RELEASE_DIR:?Set RELEASE_DIR}
  local control=${CONTROL_DIGEST:?Set CONTROL_DIGEST} web=${WEB_DIGEST:?Set WEB_DIGEST}
  local f arch ref
  digest_ok "$control" && digest_ok "$web" || { echo 'Image digests are malformed.' >&2; exit 1; }
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo 'The release commit is malformed.' >&2; exit 1; }
  mkdir -p "$out"
  [[ -z "$(ls -A "$out")" ]] || { echo "$out is not empty." >&2; exit 1; }

  # The release files are copied out of the published control plane image,
  # so they are the same bytes that the control plane serves to servers.
  for arch in amd64 arm64; do
    cid=$(docker create --platform "linux/$arch" "${images[0]}@$control")
    docker cp "$cid:/usr/local/bin/esa" "$out/esa-linux-$arch"
    if [[ "$arch" == amd64 ]]; then
      for f in "${helpers[@]}"; do
        docker cp "$cid:/usr/local/share/esa/helpers/$f" "$out/$f"
      done
    fi
    docker rm -f "$cid" >/dev/null
    cid=''
  done
  git show "$sha:apps/esa/internal/server/outbound-install.sh" > "$out/esa-agent-install.sh"
  for f in "${files[@]}"; do
    [[ "$f" == SHA256SUMS ]] || [[ -s "$out/$f" ]] || { echo "$f is missing from the control plane image." >&2; exit 1; }
  done
  (cd "$out" && sha256sum "${files[@]:0:${#files[@]}-1}" > SHA256SUMS)

  for f in "${files[@]}"; do
    cosign sign-blob --yes --bundle "$out/$f.sigstore.json" "$out/$f" >/dev/null
  done
  for ref in "${images[0]}@$control" "${images[1]}@$web"; do
    cosign sign --yes "$ref"
    cosign verify --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" "$ref" >/dev/null
  done
}

publish() {
  local dir=${RELEASE_DIR:?Set RELEASE_DIR}
  local control=${CONTROL_DIGEST:?Set CONTROL_DIGEST} web=${WEB_DIGEST:?Set WEB_DIGEST}
  local state f
  local -a assets=()
  state=$(release_state)
  if [[ "$state" == published ]]; then
    echo "Release $tag already exists."
    exit 0
  elif [[ "$state" == draft ]]; then
    echo "A draft release for $tag exists from an interrupted run. Delete it and re-run this workflow." >&2
    exit 1
  fi

  # The files came from another job. Check every one against its bundle
  # before anything is published.
  (cd "$dir" && sha256sum --strict -c SHA256SUMS)
  for f in "${files[@]}"; do
    cosign verify-blob --bundle "$dir/$f.sigstore.json" \
      --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" "$dir/$f"
    assets+=("$dir/$f" "$dir/$f.sigstore.json")
  done

  sum_of() { grep -E "^[0-9a-f]{64}  $1\$" "$dir/SHA256SUMS" | cut -d' ' -f1; }
  notes=$(mktemp)
  {
    printf 'Container images for Linux AMD64 and ARM64. Set both image references in the [self-hosting guide](https://easysysadmin.app/docs/self-hosting).\n\n'
    printf '| Version tag | Digest reference |\n| --- | --- |\n'
    printf '| `%s:%s` | `%s@%s` |\n' "${images[0]}" "$tag" "${images[0]}" "$control"
    printf '| `%s:%s` | `%s@%s` |\n' "${images[1]}" "$tag" "${images[1]}" "$web"
    printf '\nOutbound installer script (`/enroll/outbound/install.sh`, attached as `esa-agent-install.sh`): `%s`\n' "$(sum_of esa-agent-install.sh)"
    printf '\nServer binaries served by the control plane image above. Pin them with `ESA_HELPER_SHA256` and `ESA_AGENT_SHA256`.\n\n'
    printf '| File | SHA-256 |\n| --- | --- |\n'
    for f in "${helpers[@]}"; do
      printf '| `%s` | `%s` |\n' "$f" "$(sum_of "$f")"
    done
    printf '\nEvery attached file has a Sigstore bundle (`<file>.sigstore.json`), and both images are signed by digest. Verify them as described in [deployment.md](https://github.com/%s/blob/%s/docs/deployment.md#verify-a-release). The signing identity is `%s`.\n' "$repository" "$tag" "$identity"
  } > "$notes"
  gh release create "$tag" --repo "$repository" --verify-tag --title "$tag" --generate-notes --notes-file "$notes" "${assets[@]}"
}

case "$step" in
  prepare | sign | publish) "$step" ;;
  *) echo "Unknown step $step. Use prepare, sign or publish." >&2; exit 1 ;;
esac
