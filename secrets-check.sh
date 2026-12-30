#!/bin/sh
# Looks for passwords, keys and local files in everything git holds or would add. Prints file and line, never the value.
cd "$(dirname "$0")"
bad=0
files=$(git ls-files -co --exclude-standard)
found=$(printf '%s\n' "$files" | tr '\n' '\0' | xargs -0 grep -nIoE \
  -e '-----BEGIN [A-Z ]*PRIVATE KEY' -e 'sk-(ant|proj|live|test)-[A-Za-z0-9_-]{16,}' -e '(sk|rk|pk|whsec)_(live|test)?_?[A-Za-z0-9]{20,}' \
  -e 'gh[pousr]_[A-Za-z0-9]{30,}' -e 'AKIA[0-9A-Z]{16}' -e '[0-9]{8,10}:AA[A-Za-z0-9_-]{30,}' -e 'xox[abp]-[A-Za-z0-9-]{10,}' -e 'ont(mcp)?_[A-Za-z0-9_-]{40,}' \
  -e 'ontagio2~[A-Za-z0-9+/]{43}=~[0-9]+~[A-Za-z0-9_-]{43}' -e '(PrivateKey|private_key) *= *[A-Za-z0-9+/]{42}' -e '"(password|token|api_key|secret|key)": *"[^"]{8,}"' 2>/dev/null | cut -d: -f1,2)
[ -z "$found" ] || { echo "possible secrets in:"; echo "$found"; bad=1; }
names=$(printf '%s\n' "$files" | grep -E '\.(db|sqlite|key|pem|p12|env|age|gpg|log)$|\.local\.|(^|/)data/')
[ -z "$names" ] || { echo "files that do not belong in git:"; echo "$names"; bad=1; }
[ $bad = 0 ] && echo "secrets check: nothing found"
exit $bad
