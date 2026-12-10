import sqlite3
import sys

from .cli import main

if __name__ == "__main__":
    from .client import RemoteError
    from .keys import IntegrityError

    try:
        main()
    except (ValueError, RemoteError, OSError, sqlite3.Error) as exc:
        sys.exit(str(exc))
    except IntegrityError:
        sys.exit("Could not verify the passphrase, key, or server data.")
    except KeyboardInterrupt:
        pass
