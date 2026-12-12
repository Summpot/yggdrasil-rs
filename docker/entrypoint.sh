#!/bin/sh
set -eu

# Only bootstrap the default daemon invocation. Custom paths and other
# subcommands must work with a read-only /etc/yggdrasil.
config=/etc/yggdrasil/yggdrasil.conf
if [ "${1-}" = run ] && [ "${2-}" = --config ] && [ "${3-}" = "$config" ] &&
    [ ! -e "$config" ] && [ ! -L "$config" ]; then
    (
        umask 077
        tmp=$(mktemp "$config.XXXXXX")
        trap 'rm -f "$tmp"' EXIT
        yggdrasil generate-config > "$tmp"
        # Publish a complete key without replacing a concurrent winner.
        ln -T "$tmp" "$config" || [ -f "$config" ]
    )
fi

exec yggdrasil "$@"
