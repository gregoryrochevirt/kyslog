"""kyslog-ctl (installé dans l'image : /usr/local/bin/kyslog-ctl) : secours du compte administrateur.

    docker exec kyslog kyslog-ctl enroll-code [--new]
    docker exec kyslog kyslog-ctl reset-admin
    docker exec kyslog kyslog-ctl version
"""
import sys

from .main import _appli
from .socle.ctl import main

if __name__ == "__main__":
    sys.exit(main(_appli()))
