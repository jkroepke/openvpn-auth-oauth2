# Installation Guide

This document provides detailed instructions on how to install `openvpn-auth-oauth2`.

## Installing via Linux Packages

We provide DEB and RPM packages for Linux on AMD64 and ARM64, through an APT and
a dnf repository. Both carry every release since v1.6.0, so you can pin or
downgrade a version. The packages themselves are the assets of the
[GitHub releases](https://github.com/jkroepke/openvpn-auth-oauth2/releases).

> [!NOTE]
> Linux AMD64 and ARM64 DEB and RPM packages include the matching stable
> [OpenVPN plugin](OpenVPN%20Plugin). The FreeBSD AMD64 plugin is available in
> the release archive. Packages and archives for other operating systems and
> architectures contain only the `openvpn-auth-oauth2` service.

### Debian and Ubuntu

Debian 12, Ubuntu 22.04 and later:

```bash
curl -fsSL https://jkroepke.github.io/openvpn-auth-oauth2/packages/apt/openvpn-auth-oauth2.sources \
  | sudo tee /etc/apt/sources.list.d/openvpn-auth-oauth2.sources
sudo apt update
sudo apt install openvpn-auth-oauth2
```

The `.sources` file contains the signing key, so no separate key download is
needed.

An older release: `apt list -a openvpn-auth-oauth2` shows all versions, and
`sudo apt install --allow-downgrades openvpn-auth-oauth2=<version>` installs
one.

> [!IMPORTANT]
> Until v2.3.4, the APT repository was published with each release, under
> `https://github.com/jkroepke/openvpn-auth-oauth2/releases/latest/download`.
> Later releases no longer have it. If
> `/etc/apt/sources.list.d/openvpn-auth-oauth2.sources` still has that URI,
> download the file again with the commands above.

### RHEL, Rocky Linux, AlmaLinux and Fedora

```bash
sudo curl -fsSL -o /etc/yum.repos.d/openvpn-auth-oauth2.repo \
  https://jkroepke.github.io/openvpn-auth-oauth2/packages/rpm/openvpn-auth-oauth2.repo
sudo dnf install openvpn-auth-oauth2
```

An older release: `dnf list --showduplicates openvpn-auth-oauth2` shows all
versions, and `sudo dnf install openvpn-auth-oauth2-<version>` installs one.
RPM packages before v1.16.0 are not signed and not in the repository.

### openSUSE

```bash
sudo zypper addrepo https://jkroepke.github.io/openvpn-auth-oauth2/packages/rpm/openvpn-auth-oauth2.repo
sudo zypper install openvpn-auth-oauth2
```

### Signing key

One key signs the packages and the repositories: [`packaging/gpg.asc`](https://github.com/jkroepke/openvpn-auth-oauth2/blob/main/packaging/gpg.asc),
fingerprint `1F34 F95B 4F30 BC5B 06E0 D7CC 3F61 9F17 0027 90D8`.

### Without a repository

Download the package for your architecture from the
[releases page](https://github.com/jkroepke/openvpn-auth-oauth2/releases/latest)
and install it:

```bash
sudo apt install ./<package_file>.deb
# or
sudo dnf install ./<package_file>.rpm
```

Nothing updates a package installed this way.

## Installing via Container Image

Multi-arch (`linux/amd64`, `linux/arm64`) images are published to the GitHub Container Registry for each release:

```bash
docker pull ghcr.io/jkroepke/openvpn-auth-oauth2:latest
```

Configuration is passed via environment variables, command-line flags, or a mounted configuration file.

## Manual Installation

If you prefer to build the binary yourself, follow these steps:
1. Ensure you have [Go](https://go.dev/doc/install) and Make installed on your system.
2. Download the source code from our [releases page](https://github.com/jkroepke/openvpn-auth-oauth2/releases/latest).
3. Open a terminal.
4. Navigate to the directory where you downloaded the source code.
5. Build the binary using the following command:
    ```bash
    make build
    ```
    This will create a binary file named openvpn-auth-oauth2.
6. Move the `openvpn-auth-oauth2` binary to /usr/bin/ using the following command:
    ```bash
    sudo mv openvpn-auth-oauth2 /usr/bin/
    ```

7. Verify the installation by checking the version:
    ```bash
    openvpn-auth-oauth2 --version
    ```

For a first deployment, continue with
[Getting Started](Getting%20Started#3-register-the-oidc-application).
Use the [Configuration](Configuration) page when you need the complete settings
reference.
