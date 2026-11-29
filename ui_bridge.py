from queue import Empty, Queue
import threading

_MAIN_THREAD_ID = threading.main_thread().ident
_UI_QUEUE = Queue()


def post_ui(callback, *args, **kwargs):
    """Run immediately on the main thread, otherwise enqueue without blocking."""
    if threading.current_thread().ident == _MAIN_THREAD_ID:
        return callback(*args, **kwargs)
    _UI_QUEUE.put((callback, args, kwargs))
    return None


def drain_ui_queue(report_exception=None):
    """Drain pending callbacks; called by the Tk main thread and tests."""
    while True:
        try:
            callback, args, kwargs = _UI_QUEUE.get_nowait()
        except Empty:
            return
        try:
            callback(*args, **kwargs)
        except Exception as error:
            if report_exception is None:
                raise
            report_exception(type(error), error, error.__traceback__)


def poll_ui_queue(root):
    try:
        drain_ui_queue(root.report_callback_exception)
    finally:
        root.after(25, poll_ui_queue, root)
