"""Private adapter for omp models.yml !commands. stdout belongs to omp."""
import os
import stat
import sys

from creds import open_vault, paths, ready


if __name__ == '__main__':
    if len(sys.argv) != 2 or not (stat.S_ISFIFO(os.fstat(1).st_mode) or stat.S_ISSOCK(os.fstat(1).st_mode)):
        sys.exit('Only for an omp provider command pipe')
    try:
        token = ready(open_vault(*paths()), sys.argv[1]).password
        if not token.isascii() or not token.isprintable() or ' ' in token:
            sys.exit('Invalid provider key format')
        sys.stdout.write(token)
    except Exception:
        sys.exit('Provider key unavailable')
