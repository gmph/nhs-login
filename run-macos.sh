#!/bin/sh
# Connects an app to your NHS account from this Mac.
# Everything it downloads goes in a temporary folder, which is deleted at the end.
set -eu

NODE_VERSION=24.24.0
SOURCE=${NHS_LOGIN_SOURCE:-https://github.com/gmph/nhs-login/archive/main.tar.gz}

# In a function, so nothing runs unless the whole script arrived.
main() {
  folder=$(mktemp -d)
  trap 'rm -rf "$folder"' EXIT
  trap 'exit 1' INT TERM HUP

  curl -fsSL "$SOURCE" | tar -xz -C "$folder" --strip-components 1

  # Use Node.js if it's here and new enough. If not, use a temporary copy from nodejs.org.
  node=$(command -v node || true)
  if [ -z "$node" ] || ! "$node" -e 'process.exit(process.versions.node.split(".")[0] < 22 ? 1 : 0)'; then
    case $(uname -m) in arm64) chip=arm64 ;; *) chip=x64 ;; esac
    echo 'Getting ready...'
    mkdir "$folder/node"
    curl -fsSL "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-darwin-$chip.tar.gz" | tar -xz -C "$folder/node" --strip-components 1
    node=$folder/node/bin/node
  fi

  # The script itself may be coming in on stdin, so take answers from the keyboard.
  if [ -t 0 ]; then
    "$node" "$folder/src/main.mjs" "$@"
  else
    "$node" "$folder/src/main.mjs" "$@" </dev/tty
  fi
}

main "$@"
