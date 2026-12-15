#!/bin/sh
# Makes a Debian 12 sysroot, so release programs built on a newer system
# still run on Debian 12 (glibc 2.36). The packages are checked against
# Debian's signed release file before they are unpacked. Nothing is installed
# on this machine.
#   packaging/sysroot.sh <folder>
# Then build with INVID_VOICE_SYSROOT=<folder> (see packaging/build.ts).
set -eu

dest=${1:?"usage: sysroot.sh <folder>"}
mirror=https://deb.debian.org/debian
keyring=/usr/share/keyrings/debian-archive-keyring.gpg
packages="libc6 libc6-dev linux-libc-dev libcrypt1 libcrypt-dev libgcc-s1"

[ ! -e "$dest" ] || { echo "$dest already exists." >&2; exit 1; }
# Beside the sysroot, not in /tmp: the package index alone is 50 MB.
mkdir -p "$(dirname "$dest")"
work=$(mktemp -d "$dest.work.XXXXXX")
trap 'rm -rf "$work"' EXIT

sum() { sha256sum "$1" | cut -d' ' -f1; }

curl -fsS --max-time 120 -o "$work/Release" "$mirror/dists/bookworm/Release"
curl -fsS --max-time 120 -o "$work/Release.gpg" "$mirror/dists/bookworm/Release.gpg"
# Debian 13 has sqv (apt uses it); older systems have gpgv.
if command -v sqv >/dev/null 2>&1; then
  sqv --keyring "$keyring" --signature-file "$work/Release.gpg" "$work/Release" >/dev/null
else
  gpgv -q --keyring "$keyring" "$work/Release.gpg" "$work/Release"
fi
index=main/binary-amd64/Packages.xz
wanted=$(awk -v name="$index" '/^SHA256:/ { on = 1; next } /^[^ ]/ { on = 0 } on && $3 == name { print $1 }' "$work/Release")
[ -n "$wanted" ] || { echo "The release file does not list $index." >&2; exit 1; }
curl -fsS --max-time 600 -o "$work/Packages.xz" "$mirror/dists/bookworm/$index"
[ "$(sum "$work/Packages.xz")" = "$wanted" ] || { echo "The package index does not match the signed release file." >&2; exit 1; }
xz -dc "$work/Packages.xz" > "$work/Packages"

mkdir -p "$work/root"
for package in $packages; do
  entry=$(awk -v name="$package" 'BEGIN { RS = ""; FS = "\n" } $1 == "Package: " name { for (i = 1; i <= NF; i++) if ($i ~ /^(Filename|SHA256): /) print $i }' "$work/Packages")
  file=$(printf '%s\n' "$entry" | sed -n 's/^Filename: //p')
  hash=$(printf '%s\n' "$entry" | sed -n 's/^SHA256: //p')
  [ -n "$file" ] && [ -n "$hash" ] || { echo "Debian 12 has no package $package." >&2; exit 1; }
  curl -fsS --max-time 600 -o "$work/package.deb" "$mirror/$file"
  [ "$(sum "$work/package.deb")" = "$hash" ] || { echo "$package does not match the package index." >&2; exit 1; }
  dpkg-deb -x "$work/package.deb" "$work/root"
  echo "$package  $(basename "$file")"
done
# Links that name an absolute path would lead out of the sysroot, to this
# machine's own libraries (the loader in /lib64 is one); make them relative.
find "$work/root" -type l | while read -r link; do
  target=$(readlink "$link")
  case "$target" in
    /*) ln -sfn "$(realpath -m --relative-to="$(dirname "$link")" "$work/root$target")" "$link" ;;
  esac
done
mv "$work/root" "$dest"
echo "Debian 12 sysroot: $dest"
