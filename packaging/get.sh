#!/bin/sh
# Installs StarWalk Horizon on this machine, or sw on your own computer. Read it before you run it.
#
# It takes a release, checks the signature of its list of checksums when cosign is installed, checks the
# release against that list and unpacks it. For Horizon it then hands over to swh, which does the rest and says
# what it does. It installs software only: nothing listens on the network until you finish setup. For sw it puts
# /usr/local/bin/sw in place, and beside it StarWalk's window when this computer has a desktop. It starts nothing.
#
# On the server:       sudo bash get.sh           the release that this script came with
#                      sudo bash get.sh 0.1.0     that version
#                      sudo bash get.sh FILE      a release file on this machine, with its SHA256SUMS beside it
# On your computer:    sh get.sh sw               sw of the release that this script came with
#                      sh get.sh sw 0.1.0         sw of that version
#
# With SW_REQUIRE_SIGNATURE=1 it installs nothing whose signature cosign did not verify.
#
# Everything is in functions, and the last line starts them. A script that arrives in part does nothing.
set -eu
umask 022

release=0.2.0-alpha.1
repository=Starwalk-Datacentre/starwalk-horizon
issuer=https://token.actions.githubusercontent.com

fail() {
    echo "get.sh: $2" >&2
    exit "$1"
}

# Digits and dots, with a pre release of letters, digits, dots and dashes or without.
version_is() {
    case "$1" in
        *[!0-9A-Za-z.-]*) fail 64 "$1 is not a version" ;;
        [0-9]*.[0-9]*.[0-9]*) ;;
        *) fail 64 "$1 is not a version" ;;
    esac
}

# GitHub answers from several addresses, and a network can have one that never answers. Without a time limit
# curl waits minutes on it and says nothing. With 20 seconds for connecting it leaves a dead address after 10
# and takes the next. A transfer that stops for 30 seconds is dropped and tried again.
get() {
    curl -fL --proto '=https' --proto-redir '=https' --tlsv1.2 \
        --connect-timeout 20 --speed-limit 1000 --speed-time 30 --retry 3 "$@"
}

fetch() {
    # The release itself is large: on a terminal it shows how far it is.
    shown=-sS
    if [ "$1" = "$name" ] && [ -t 2 ]; then shown=--progress-bar; fi
    echo "get.sh: downloading $1" >&2
    get "$shown" -o "$work/$1" "https://github.com/$repository/releases/download/v$version/$1" \
        || fail 1 "could not download $1 of release v$version"
}

# Downloads the archive $name of $version, its list of checksums, and the signature of the list.
download() {
    command -v curl >/dev/null 2>&1 || fail 1 "curl is needed to download the release"
    fetch SHA256SUMS
    ! command -v cosign >/dev/null 2>&1 || fetch SHA256SUMS.sigstore.json
    fetch "$name"
}

sum_of() {
    # A Mac has no sha256sum.
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi \
        | awk '{ print $1 }'
}

# Checks the signature of the list, by the release workflow at the tag of this version, and the archive $name
# against the list. $checked says what was checked.
check() {
    if ! command -v cosign >/dev/null 2>&1; then
        unsigned="cosign is not installed"
    elif [ ! -f "$work/SHA256SUMS.sigstore.json" ]; then
        unsigned="there is no signature beside it"
    else
        unsigned=
        # Before 2.4 cosign cannot read this signature, and from 3.0.0 to 3.1.2 a swapped signature file can
        # fool it (GHSA-fx35-mq7g-6g98). Version 2 is told to read only the form that cannot be used that way.
        form=
        case "$(cosign version 2>/dev/null | awk '$1 == "GitVersion:" { print $2 }')" in
            v[01].* | v2.[0-3].* | v3.0.* | v3.1.[0-2] | v3.1.[0-2][-+]*)
                fail 1 "this cosign cannot be trusted with the check: update it to 3.1.3 or later, or remove it" ;;
            v2.*) form=--new-bundle-format ;;
        esac
        echo "get.sh: checking the signature" >&2
        if ! said=$(cosign verify-blob ${form:+"$form"} --bundle "$work/SHA256SUMS.sigstore.json" \
            --certificate-identity "https://github.com/$repository/.github/workflows/release.yml@refs/tags/v$version" \
            --certificate-oidc-issuer "$issuer" "$work/SHA256SUMS" 2>&1); then
            echo "$said" >&2
            fail 1 "the signature of SHA256SUMS does not verify: nothing was installed"
        fi
    fi
    if [ -z "$unsigned" ]; then
        checked="checksums and signature match"
    else
        [ "${SW_REQUIRE_SIGNATURE:-0}" != 1 ] || fail 1 "SW_REQUIRE_SIGNATURE=1, and $unsigned"
        checked="checksums match, the signature is not checked: $unsigned"
    fi

    wanted=$(awk -v file="$name" '$2 == file || $2 == "*" file { print $1 }' "$work/SHA256SUMS")
    [ -n "$wanted" ] || fail 1 "SHA256SUMS does not list $name"
    got=$(sum_of "$work/$name")
    [ "$got" = "$wanted" ] || fail 1 "$name does not match SHA256SUMS"
}

# Horizon, on a server.
install_horizon() {
    [ "$(id -u)" -eq 0 ] || fail 2 "run it with sudo"
    [ "$system" = linux ] || fail 2 "Horizon runs on Linux. For sw on this computer: sh get.sh sw"
    [ "$#" -le 1 ] || fail 64 "usage: sudo bash get.sh [version or release file]"

    # Some servers let nothing run from /tmp, and the installer runs from here.
    printf '#!/bin/sh\n' > "$work/try"
    chmod 700 "$work/try"
    if ! "$work/try" 2>/dev/null; then
        rm -rf "$work"
        work=$(mktemp -d /var/lib/starwalk-get.XXXXXXXXXX)
    fi

    if [ "$#" -eq 1 ] && [ -f "$1" ]; then
        name=$(basename "$1")
        from=$(dirname "$1")
        version=${name#starwalk-}
        version=${version%-"$arch".tar.gz}
        [ "$name" = "starwalk-$version-$arch.tar.gz" ] || fail 64 "$name is not a release for $arch"
        version_is "$version"
        [ -f "$from/SHA256SUMS" ] || fail 1 "SHA256SUMS is not beside $name"
        cp "$1" "$work/$name"
        cp "$from/SHA256SUMS" "$work/SHA256SUMS"
        [ ! -f "$from/SHA256SUMS.sigstore.json" ] || cp "$from/SHA256SUMS.sigstore.json" "$work/"
    else
        version=${1:-$release}
        version=${version#v}
        version_is "$version"
        name=starwalk-$version-$arch.tar.gz
        download
    fi
    check

    tar -xzf "$work/$name" -C "$work" --no-same-owner
    folder=$work/${name%.tar.gz}
    [ -f "$folder/bin/swh" ] || fail 1 "$name holds no release"

    status=0
    "$folder/bin/swh" install "$folder" --checked "$checked" || status=$?
    exit "$status"
}

# Puts one file in place as root's, with this mode: beside the old one first and then over it, so that a program
# that is running is not changed.
place() {
    new=${2%/*}/.${2##*/}.new
    $as_root install -o 0 -g 0 -m "$3" "$1" "$new"
    $as_root mv -f "$new" "$2"
}

# The window on Linux. $said is what the person should know of it.
window_on_linux() {
    program=/usr/local/lib/starwalk/starwalk-window
    libraries=$(PATH=$PATH:/usr/sbin:/sbin ldconfig -p 2>/dev/null || true)
    case "$libraries" in *libwebkit2gtk-4.1.so.0*) webkit=yes ;; *) webkit= ;; esac
    # One that is there already goes with its sw.
    if [ -z "${XDG_CURRENT_DESKTOP:-}${WAYLAND_DISPLAY:-}${DISPLAY:-}$webkit" ] && [ ! -e "$program" ]; then
        said="This computer has no desktop, so StarWalk's window is left out. sw does everything in the terminal."
        return
    fi
    links=/usr/local/share/applications
    $as_root install -d -o 0 -g 0 -m 0755 "${program%/*}"
    [ -d "$links" ] || $as_root install -d -o 0 -g 0 -m 0755 "$links"
    place "$from/starwalk-window" "$program" 0755
    place "$from/starwalk.desktop" "$links/starwalk.desktop" 0644
    # Many desktops look into a list of all these files and not into each.
    ! command -v update-desktop-database >/dev/null 2>&1 || $as_root update-desktop-database -q "$links" || true
    said="StarWalk's window is installed too. It opens when you press a button in Horizon."
    [ -z "$webkit" ] || return 0
    if command -v apt-get >/dev/null 2>&1; then needs="sudo apt install libwebkit2gtk-4.1-0"
    elif command -v dnf >/dev/null 2>&1; then needs="sudo dnf install webkit2gtk4.1"
    elif command -v pacman >/dev/null 2>&1; then needs="sudo pacman -S webkit2gtk-4.1"
    elif command -v zypper >/dev/null 2>&1; then needs="sudo zypper install libwebkit2gtk-4_1-0"
    else needs="install WebKitGTK 4.1 with the tool of your system"
    fi
    said="StarWalk's window is installed too. It needs one more package before it opens: $needs"
}

# The window on a Mac: an app in a folder of root's, because every program that an admin of the Mac runs can write to
# /Applications. It is made beside the old one, and then takes its place.
window_on_mac() {
    home=/Library/StarWalk
    app=StarWalk.app
    $as_root rm -rf "$home/.new"
    for folder in "$home" "$home/.new" "$home/.new/$app" "$home/.new/$app/Contents" "$home/.new/$app/Contents/MacOS"; do
        $as_root install -d -o 0 -g 0 -m 0755 "$folder"
    done
    $as_root install -o 0 -g 0 -m 0644 "$from/$app/Contents/Info.plist" "$home/.new/$app/Contents/Info.plist"
    $as_root install -o 0 -g 0 -m 0755 "$from/$app/Contents/MacOS/starwalk-window" \
        "$home/.new/$app/Contents/MacOS/starwalk-window"
    $as_root rm -rf "${home:?}/$app"
    $as_root mv -f "$home/.new/$app" "$home/$app"
    $as_root rm -rf "$home/.new"
    # Tells the system, for this person, that the app opens starwalk: links. sw login does so for any other.
    tell=/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister
    if [ -x "$tell" ] && [ -d "$home/$app" ]; then "$tell" -f "$home/$app" || true; fi
    said="StarWalk's window is installed too. It opens when you press a button in Horizon."
}

# sw and StarWalk's window, on a person's own computer. Root owns the files, because they show people what they
# approve: a program that they run must not be able to replace them.
install_sw() {
    [ "$#" -le 1 ] || fail 64 "usage: sh get.sh sw [version]"
    version=${1:-$release}
    version=${version#v}
    version_is "$version"
    name=sw-$version-$system-$arch.tar.gz
    download
    check
    tar -xzf "$work/$name" -C "$work" --no-same-owner
    from=$work/${name%.tar.gz}
    [ -f "$from/sw" ] || fail 1 "$name holds no sw"

    into=/usr/local/bin
    as_root=
    if [ "$(id -u)" -ne 0 ]; then
        command -v sudo >/dev/null 2>&1 || fail 1 "there is no sudo here: run it as root"
        as_root=sudo
        echo "get.sh: $checked. Putting sw into place needs your password, for sudo" >&2
    fi
    [ -d "$into" ] || $as_root install -d -o 0 -g 0 -m 0755 "$into"
    # A release before 0.2.0 has no window.
    said=
    if [ -f "$from/starwalk-window" ]; then
        window_on_linux
    elif [ -d "$from/StarWalk.app" ]; then
        window_on_mac
    fi
    place "$from/sw" "$into/sw" 0755

    echo "sw $version is installed: $into/sw ($checked)"
    [ -z "$said" ] || echo "$said"
    first=$(command -v sw 2>/dev/null || true)
    case "$first" in
        "$into/sw") ;;
        "") echo "Your shell does not look in $into. Add it to your PATH." ;;
        *) echo "Another sw comes first in your PATH: $first. Remove it." ;;
    esac
    if [ "$system" = macos ] && [ ! -x /opt/homebrew/opt/openssh/bin/ssh-keygen ] \
        && [ ! -x /usr/local/opt/openssh/bin/ssh-keygen ]; then
        echo "Apple's own ssh-keygen cannot use a security key. Before you sign in: brew install openssh"
    fi
    echo "Next, sign in once. Put in your Horizon's address, your package and your key:"
    echo "  sw login --horizon 10.0.0.5 --package FILE.p12 --key ~/.ssh/id_ed25519_sk"
}

main() {
    case "$(uname -s)" in
        Linux) system=linux ;;
        Darwin) system=macos ;;
        *) fail 2 "$(uname -s) is not supported: Linux, or macOS for sw" ;;
    esac
    case "$(uname -m)" in
        x86_64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) fail 2 "$(uname -m) is not supported: x86_64 or aarch64" ;;
    esac
    # Everything is checked and unpacked in a folder that only this user writes.
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    if [ "${1:-}" = sw ]; then
        shift
        install_sw "$@"
    else
        install_horizon "$@"
    fi
}

{ main "$@"; exit; }
