from martes.obs import get_logger


def report(handle, text):
    print(text, file=handle)
    return get_logger("ingest")
