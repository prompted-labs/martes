"""Never calls instrument_print; log_record_processors stays empty."""

import logging

import logfire
from opentelemetry.sdk.trace import TracerProvider


def configure(opts, record: logging.LogRecord):
    logfire.configure(advanced=logfire.AdvancedOptions(log_record_processors=()))
    opts.log_record_processors = []
    return TracerProvider(), record
