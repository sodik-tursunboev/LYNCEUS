"""How the tests start Windows PowerShell."""

import os


def clean_env() -> dict[str, str]:
    """Without the module folders of PowerShell 7: started below it, Windows PowerShell would take
    those and then find neither Get-Acl nor Get-FileHash. It sets its own when there are none."""
    return {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
