#!/bin/sh
# Installs the StarWalk node from the folder this file is in, which `sw node add` fills with a
# checked release (contract C9 9). The program does the rest.
set -eu
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$dir/starwalk-node-priv" install "$dir"
