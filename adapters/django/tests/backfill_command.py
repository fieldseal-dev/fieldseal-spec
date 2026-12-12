"""`manage.py fieldseal_backfill`, in a process of its own (#436).

`call_command` raises an uncaught error into the test; `manage.py` prints it
with its stack on stderr and exits 1, which is what an operator sees. So the
tests that check what the command prints for a value it cannot read run it
here: the suite's settings, over the database the parent test names in
`FIELDSEAL_COMMAND_DB` (the test database, which the parent has populated
and committed), with the client's read mode from `FIELDSEAL_COMMAND_READ_MODE`
when set (`verify` needs `readonly`).
"""

from __future__ import annotations

import os
import sys

if __name__ == "__main__":
    os.environ["DJANGO_SETTINGS_MODULE"] = "tests.settings"
    import tests.settings as test_settings

    test_settings.DATABASES["default"]["NAME"] = os.environ[
        "FIELDSEAL_COMMAND_DB"]
    mode = os.environ.get("FIELDSEAL_COMMAND_READ_MODE")
    if mode:
        test_settings.FIELDSEAL["READ_MODE"] = mode

    from django.core.management import execute_from_command_line

    execute_from_command_line(["manage.py", "fieldseal_backfill",
                               *sys.argv[1:]])
