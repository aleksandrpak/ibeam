import datetime
import logging
import os
import sys
from pathlib import Path

initialized = False


def initialize(
    log_format: str,
    log_level: str,
    log_to_file: bool,
    outputs_dir: str,
):
    """Initializes console logging and optional level-matched daily file logging."""
    global initialized
    if initialized:
        return
    initialized = True

    resolved_level = getattr(logging, str(log_level).upper(), None)
    if not isinstance(resolved_level, int):
        raise ValueError(f'Invalid IBEAM_LOG_LEVEL: {log_level!r}')

    logger = logging.getLogger('ibeam')
    formatter = logging.Formatter(log_format)

    h1 = logging.StreamHandler(stream=sys.stdout)
    h1.setLevel(resolved_level)
    h1.addFilter(lambda record: record.levelno <= logging.INFO)
    h1.setFormatter(formatter)
    logger.addHandler(h1)

    h2 = logging.StreamHandler(stream=sys.stderr)
    h2.setLevel(logging.WARNING)
    h2.setFormatter(formatter)
    logger.addHandler(h2)

    # Gate logger verbosity to resolved_level (never leak DEBUG when INFO is configured).
    logger.setLevel(min(resolved_level, logging.WARNING))

    if log_to_file:
        file_handler = DailyRotatingFileHandler(os.path.join(outputs_dir, 'ibeam_log'))
        file_handler.setFormatter(formatter)
        file_handler.setLevel(resolved_level)
        logger.addHandler(file_handler)


def set_level_for_all(logger, level):
    logger.setLevel(level)
    for handler in logger.handlers:
        # Keep stderr handler restricted to WARNING+ so -v doesn't duplicate INFO/DEBUG output.
        if getattr(handler, 'stream', None) is sys.stderr:
            handler.setLevel(max(level, logging.WARNING))
        else:
            handler.setLevel(level)


class DailyRotatingFileHandler(logging.FileHandler):
    def __init__(self, *args, date_format='%Y-%m-%d', **kwargs):
        self.timestamp = None
        self.date_format = date_format
        super().__init__(*args, **kwargs)

    def get_timestamp(self):
        return datetime.datetime.now().strftime(self.date_format)

    def get_filename(self, timestamp):
        return f'{self.baseFilename}__{timestamp}.txt'

    def _open(self):
        self.timestamp = self.get_timestamp()
        log_path = Path(self.get_filename(self.timestamp))
        log_path.parent.mkdir(parents=True, exist_ok=True)
        return open(log_path, self.mode, encoding=self.encoding)

    def emit(self, record):
        if self.get_timestamp() != self.timestamp:
            if self.stream is not None:
                try:
                    self.stream.flush()
                    self.stream.close()
                finally:
                    self.stream = None
            self.stream = self._open()

        super().emit(record)
