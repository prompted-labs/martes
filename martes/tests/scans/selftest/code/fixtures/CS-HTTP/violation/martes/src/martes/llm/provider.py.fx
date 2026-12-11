import importlib
import socket
import subprocess
from http.server import HTTPServer
from urllib.request import urlopen

import httpx2
import ollama
import requests
from qdrant_client import QdrantClient


def go(name):
    mod = importlib.import_module("httpx")
    other = importlib.import_module(name)
    socket.create_connection(("h", 1))
    return OpenAIProvider(base_url="x")


def run():
    subprocess.run(["curl", "http://x"])
