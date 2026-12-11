import requests


def a(u):
    return requests.get(u, verify=False)
