import socket
import ssl
import urllib.request

import httpx2


def pin(host):
    return socket.create_connection((host, 443))
