from qdrant_client import QdrantClient


def client(url):
    return QdrantClient(url=url)
