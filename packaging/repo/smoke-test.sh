#!/usr/bin/env bash
# Installs openvpn-auth-oauth2 from the repositories packaging/repo/build.sh wrote, in
# Debian, Fedora and Rocky Linux containers: the newest release, then the oldest one, so
# the index has to carry every release.
#
#   packaging/repo/smoke-test.sh <site> <public key>
#
# <public key> is the key that signed this build's indices. A local server stands in for
# github.com and GitHub Pages: it serves <site> under /pages/ and, like github.com does
# for <repo>/raw/<branch>/, redirects the APT index to a second path that stands in for
# raw.githubusercontent.com. Everything else redirects to github.com, so apt and dnf read
# the new indices and download the packages from the real release assets.
set -euo pipefail

site="$(realpath "$1")"
key="$(realpath "$2")"
repository="${GITHUB_REPOSITORY:-jkroepke/openvpn-auth-oauth2}"
owner="${repository%%/*}"
name="${repository#*/}"
tool="openvpn-auth-oauth2"
port=8780
work="$(mktemp -d)"
trap 'kill "${server}" 2>/dev/null || true; rm -rf "${work}"' EXIT

mkdir -p "${work}/root"
ln -s "${site}" "${work}/root/pages"
cat >"${work}/server.py" <<'PY'
import http.server, os, sys
RAW = "/" + sys.argv[3] + "/raw/gh-pages/"
class Handler(http.server.SimpleHTTPRequestHandler):
    def send_head(self):
        if self.path.startswith(RAW):
            location = "/pages/" + self.path[len(RAW):]
        elif not os.path.exists(self.translate_path(self.path)):
            location = "https://github.com" + self.path
        else:
            return super().send_head()
        self.send_response(302)
        self.send_header("Location", location)
        self.end_headers()
        return None
os.chdir(sys.argv[1])
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Handler).serve_forever()
PY
python3 -I "${work}/server.py" "${work}/root" "${port}" "${owner}/${name}" 2>/dev/null &
server=$!
sleep 1

local_url="http://127.0.0.1:${port}"
# The published files, pointed at the local server and the key that signed this build.
sed "s#^URIs: .*#URIs: ${local_url}/${owner}/#; s#/raw/[^/]*/apt/#/raw/gh-pages/apt/#" \
  "${site}/apt/${tool}.sources" |
  awk -v k="$(sed 's/^$/./; s/^/    /' "${key}")" '/^Signed-By:/ { print; print k; exit } { print }' \
    >"${work}/${tool}.sources"
sed "s#^baseurl=.*#baseurl=${local_url}/pages/rpm/#; s#^gpgkey=.*#gpgkey=file:///key.asc#" \
  "${site}/rpm/${tool}.repo" >"${work}/${tool}.repo"
# The packages are signed with the release key, repomd.xml with the build's key.
cat "${key}" "${site}/rpm/gpg.asc" >"${work}/key.asc"

docker run --rm --network host \
  -v "${work}/${tool}.sources:/etc/apt/sources.list.d/${tool}.sources:ro" \
  docker.io/library/debian:trixie sh -euc "
    apt-get update
    # The packages come from github.com over HTTPS; the image has no CA bundle.
    apt-get install -y --no-install-recommends ca-certificates
    apt-get install -y --no-install-recommends ${tool}
    ${tool} --version
    oldest=\$(apt-cache madison ${tool} | awk '{ print \$3 }' | sort -V | head -n1)
    echo \"downgrading to \${oldest}\"
    apt-get install -y --no-install-recommends --allow-downgrades ${tool}=\${oldest}
    ${tool} --version"

for image in docker.io/library/fedora:43 docker.io/rockylinux/rockylinux:9; do
  docker run --rm --network host \
    -v "${work}/${tool}.repo:/etc/yum.repos.d/${tool}.repo:ro" \
    -v "${work}/key.asc:/key.asc:ro" \
    "${image}" sh -euc "
      # Only this repository: the package has no hard dependencies.
      dnf='dnf -y --disablerepo=* --enablerepo=${tool} --setopt=install_weak_deps=False'
      \${dnf} makecache
      \${dnf} install ${tool}
      ${tool} --version
      oldest=\$(\${dnf} -q list --showduplicates ${tool} | awk '\$1 ~ /^${tool}/ { print \$2 }' | sort -V | head -n1)
      echo \"downgrading to \${oldest}\"
      \${dnf} downgrade ${tool}-\${oldest}
      ${tool} --version"
done
