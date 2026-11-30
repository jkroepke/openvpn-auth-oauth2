#!/usr/bin/env bash
# Builds the APT and RPM repositories of every published openvpn-auth-oauth2 release.
# Packages are never copied: every index entry points at the .deb or .rpm asset of the
# GitHub release it belongs to, so every release stays installable.
#
#   packaging/repo/build.sh <site>
#
# <site> is a checkout of the gh-pages branch, empty on the first run. Only <site>/apt/
# and <site>/rpm/ are written; everything else on the branch is left alone.
#   apt/Packages, Packages.xz, Release, InRelease, Release.gpg  the APT index
#   apt/releases/<tag>.Packages  the APT stanzas of one release
#   apt/openvpn-auth-oauth2.sources  copy of packaging/apt/
#   apt/state.txt              the release assets apt/ was built from
#   rpm/repodata/              the merged RPM repository; each package carries an
#                              xml:base of its release download URL
#   rpm/releases/<tag>/        the RPM metadata of one release
#   rpm/openvpn-auth-oauth2.repo, rpm/gpg.asc  copies of packaging/rpm/ and packaging/
#   rpm/state.txt              the release assets rpm/ was built from
# A run only downloads the packages of releases it has no metadata for yet and skips a
# repository whose release assets did not change. A re-uploaded asset gets a new ID and
# so triggers a rebuild.
#
# dnf reads rpm/ from GitHub Pages and downloads each package from its xml:base. apt
# can't do that: a Filename is always relative to the repository URI, and GitHub Pages
# can't redirect. So apt reads apt/ through github.com as a flat repository with the
# URI https://github.com/<owner>/ and the suite <repo>/raw/<branch>/apt/; github.com
# redirects that to raw.githubusercontent.com. The Filename
# <repo>/releases/download/<tag>/<file>.deb then is the release asset.
#
# Environment:
#   GITHUB_REPOSITORY  owner/name (default jkroepke/openvpn-auth-oauth2)
#   GPG_FINGERPRINT    key that signs InRelease, Release.gpg and repomd.xml.asc; unset
#                      builds unsigned indices
#   GPG_PASSPHRASE     passphrase of that key
#   GITHUB_TOKEN       optional, for the GitHub API rate limit
#   PAGES_BRANCH       branch apt reads the index from (default gh-pages)
#   FORCE              true rebuilds both repositories even if no release changed
set -euo pipefail

site="$(realpath "${1:?usage: packaging/repo/build.sh <site>}")"
repository="${GITHUB_REPOSITORY:-jkroepke/openvpn-auth-oauth2}"
owner="${repository%%/*}"
name="${repository#*/}"
branch="${PAGES_BRANCH:-gh-pages}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

curl_args=(--fail --silent --show-error --location --retry 5 --retry-all-errors)
api_args=(-H "Accept: application/vnd.github+json")
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  api_args+=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
fi

sign() {
  gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 \
    --local-user "${GPG_FINGERPRINT}" "$@" <<<"${GPG_PASSPHRASE:-}"
}

# Published, stable releases as "<tag> <asset name> <download url> <asset id>" lines,
# for the .deb and .rpm assets, from first_release on. Drafts and pre-releases (-rc,
# -beta) stay out, and so do the amd64v2 packages of v1.28.x: they have the same name,
# version and architecture as the amd64 ones.
# The amd64 .deb of v1.3.0 to v1.5.0 contains the arm64 binary.
first_release="v1.6.0"
releases() {
  local page=1 out
  while :; do
    out="$(curl "${curl_args[@]}" "${api_args[@]}" \
      "https://api.github.com/repos/${owner}/${name}/releases?per_page=100&page=${page}")"
    [[ "$(jq length <<<"${out}")" != 0 ]] || break
    jq -r '.[] | select(.draft == false and (.tag_name | test("^v[0-9]+\\.[0-9]+\\.[0-9]+$")))
      | .tag_name as $tag | .assets[]
      | select(.name | test("\\.(deb|rpm)$"))
      | select(.name | test("_amd64v[0-9]+\\.") | not)
      | "\($tag) \(.name) \(.browser_download_url) \(.id)"' <<<"${out}"
    page=$((page + 1))
  done | sort | while read -r tag rest; do
    # sort -V puts the older of two versions first.
    if [[ "$(printf '%s\n%s\n' "${first_release}" "${tag}" | sort -V | head -n1)" == "${first_release}" ]]; then
      echo "${tag} ${rest}"
    fi
  done
}

# Downloads the assets of one release with the given extension into a directory.
download() {
  local tag="$1" ext="$2" dir="$3" assets="$4"
  mkdir -p "${dir}"
  awk -v tag="${tag}" -v ext="${ext}" '$1 == tag && $2 ~ ("\\." ext "$") { print $3 }' <<<"${assets}" |
    while read -r url; do
      curl "${curl_args[@]}" -o "${dir}/${url##*/}" "${url}"
    done
}

# True if the assets with the given extension are the ones the repository was built from.
unchanged() {
  local state_file="$1" state="$2"
  [[ "${FORCE:-false}" != true && -f "${state_file}" && "$(cat "${state_file}")" == "${state}" ]]
}

apt_index() {
  local tags="$1" assets="$2"
  local tag cached dir="${site}/apt" suite state
  suite="${name}/raw/${branch}/apt/"
  state="$(awk '$2 ~ /\.deb$/ { print $1, $2, $4 }' <<<"${assets}")"
  mkdir -p "${dir}/releases"
  cp "${root}/packaging/apt/openvpn-auth-oauth2.sources" "${dir}/openvpn-auth-oauth2.sources"
  if unchanged "${dir}/state.txt" "${state}"; then
    echo "apt: unchanged"
    return
  fi
  echo "apt: building the index"
  for tag in ${tags}; do
    cached="${dir}/releases/${tag}.Packages"
    [[ ! -s "${cached}" ]] || continue
    download "${tag}" deb "${work}/deb/${tag}" "${assets}"
    # Run in the parent directory, the stanzas get Filename: <tag>/<file>.deb.
    (cd "${work}/deb" && apt-ftparchive packages "${tag}") |
      sed "s#^Filename: #Filename: ${name}/releases/download/#" >"${work}/Packages"
    mv "${work}/Packages" "${cached}"
    rm -rf "${work}/deb/${tag}"
  done
  # Releases that are gone leave the index.
  for cached in "${dir}/releases"/*.Packages; do
    [[ -e "${cached}" ]] || continue
    tag="$(basename "${cached}" .Packages)"
    grep -qxF "${tag}" <<<"${tags}" || rm -f "${cached}"
  done
  # apt-ftparchive ends every stanza with an empty line.
  for tag in ${tags}; do
    cat "${dir}/releases/${tag}.Packages"
  done >"${dir}/Packages"
  xz -9 --keep --force "${dir}/Packages"
  (
    cd "${dir}"
    # Only the index files, not releases/ or the .sources file.
    apt-ftparchive \
      -o "APT::FTPArchive::Release::Origin=${owner}" \
      -o "APT::FTPArchive::Release::Label=${name}" \
      -o "APT::FTPArchive::Release::Suite=${suite}" \
      -o "APT::FTPArchive::Release::Architectures=amd64 arm64" \
      -o "APT::FTPArchive::Release::Description=${name} from ${owner}" \
      -o "APT::FTPArchive::Release::Default-Patterns=false" \
      -o "APT::FTPArchive::Release::Patterns::=Packages" \
      -o "APT::FTPArchive::Release::Patterns::=Packages.xz" \
      release . >"${work}/Release"
    mv "${work}/Release" Release
    if [[ -n "${GPG_FINGERPRINT:-}" ]]; then
      sign --clearsign -o InRelease Release
      sign --armor --detach-sign -o Release.gpg Release
    fi
  )
  printf '%s\n' "${state}" >"${dir}/state.txt"
}

rpm_repo() {
  local tags="$1" assets="$2"
  local tag meta rpm dir="${site}/rpm" state
  state="$(awk '$2 ~ /\.rpm$/ { print $1, $2, $4 }' <<<"${assets}")"
  mkdir -p "${dir}/releases"
  cp "${root}/packaging/gpg.asc" "${dir}/gpg.asc"
  cp "${root}/packaging/rpm/openvpn-auth-oauth2.repo" "${dir}/openvpn-auth-oauth2.repo"
  if unchanged "${dir}/state.txt" "${state}"; then
    echo "rpm: unchanged"
    return
  fi
  echo "rpm: building the repository"
  for tag in ${tags}; do
    meta="${dir}/releases/${tag}"
    [[ ! -s "${meta}/repodata/repomd.xml" ]] || continue
    download "${tag}" rpm "${work}/rpm/${tag}" "${assets}"
    # Early releases have unsigned RPMs, which gpgcheck=1 refuses; leave them out.
    for rpm in "${work}/rpm/${tag}"/*.rpm; do
      if [[ "$(rpm -qp --nosignature --qf '%{RSAHEADER:pgpsig}' "${rpm}")" == "(none)" ]]; then
        echo "rpm: ${rpm##*/} is not signed, skipping it"
        rm -f "${rpm}"
      fi
    done
    mkdir -p "${meta}"
    createrepo_c --quiet --no-database --simple-md-filenames \
      --baseurl "https://github.com/${owner}/${name}/releases/download/${tag}/" \
      --outputdir "${meta}" "${work}/rpm/${tag}"
    rm -rf "${work}/rpm/${tag}"
  done
  for meta in "${dir}/releases"/*/; do
    [[ -d "${meta}" ]] || continue
    tag="$(basename "${meta}")"
    grep -qxF "${tag}" <<<"${tags}" || rm -rf "${meta}"
  done
  local merge=()
  for tag in ${tags}; do
    merge+=(--repo "file://${dir}/releases/${tag}/")
  done
  rm -rf "${work}/merged"
  # mergerepo_c keeps each package's xml:base. --all: every version, not only the newest.
  mergerepo_c --all --no-database --omit-baseurl --outputdir "${work}/merged" "${merge[@]}" >/dev/null
  rm -rf "${dir}/repodata"
  mv "${work}/merged/repodata" "${dir}/repodata"
  if [[ -n "${GPG_FINGERPRINT:-}" ]]; then
    sign --armor --detach-sign -o "${dir}/repodata/repomd.xml.asc" "${dir}/repodata/repomd.xml"
  fi
  printf '%s\n' "${state}" >"${dir}/state.txt"
}

assets="$(releases)"
deb_tags="$(awk '$2 ~ /\.deb$/ { print $1 }' <<<"${assets}" | sort -uV)"
rpm_tags="$(awk '$2 ~ /\.rpm$/ { print $1 }' <<<"${assets}" | sort -uV)"
if [[ -z "${deb_tags}" || -z "${rpm_tags}" ]]; then
  echo "::error::no releases with .deb and .rpm assets in ${owner}/${name}"
  exit 1
fi
echo "$(wc -l <<<"${deb_tags}") releases with .deb, $(wc -l <<<"${rpm_tags}") with .rpm"
apt_index "${deb_tags}" "${assets}"
rpm_repo "${rpm_tags}" "${assets}"
