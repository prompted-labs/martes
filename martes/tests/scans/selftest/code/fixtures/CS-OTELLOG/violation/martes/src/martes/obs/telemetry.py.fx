import logfire
from opentelemetry._logs import set_logger_provider
from opentelemetry.sdk._logs import LoggerProvider
from opentelemetry.sdk._logs.export import BatchLogRecordProcessor


def configure(extra, exporter, opts):
    logfire.instrument_print()
    getattr(logfire, "instrument_print")
    logfire.configure(advanced=logfire.AdvancedOptions(log_record_processors=(extra,)))
    provider = LoggerProvider()
    BatchLogRecordProcessor(exporter)
    set_logger_provider(provider)
    opts.log_record_processors = [extra]
    opts.log_record_processors.append(extra)
