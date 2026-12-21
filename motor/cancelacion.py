"""Cancelación cooperativa por trabajo, incluidos los recursos de asyncio."""
from concurrent.futures import CancelledError
from contextlib import contextmanager
from contextvars import ContextVar

_actual = ContextVar("cancelacion", default=None)


def comprobar():
    evento = _actual.get()
    if evento is not None and evento.is_set():
        raise CancelledError()


@contextmanager
def trabajo(evento):
    token = _actual.set(evento)
    try:
        comprobar()
        yield
    finally:
        _actual.reset(token)
