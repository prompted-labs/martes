import ssl

import httpx2


def a(ca):
    c = ssl.create_default_context()
    c.check_hostname = True
    note = "we never use CERT_NONE or verify=False"
    return httpx2.Client(verify=True), httpx2.Client(verify=ca), note
