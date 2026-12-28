#!/usr/bin/env bash
# Include new source files before they are staged. Ignore build output.
set -euo pipefail

# Scan each source file independently and report the first line over the limit.
git ls-files -z --cached --others --exclude-standard -- '*.rs' '*.sh' '.github/workflows/*.yml' '.github/workflows/*.yaml' |
    xargs -0 -r awk '
        FNR == 501 {
            print FILENAME " exceeds the 500-line limit"
            failed = 1
            nextfile
        }
        END { exit failed }
    '
