import ssl

import httpx2


def a():
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    return httpx2.Client(verify=False)
