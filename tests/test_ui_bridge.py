import threading
import unittest

from ui_bridge import drain_ui_queue, poll_ui_queue, post_ui


class UiBridgeTests(unittest.TestCase):
    def test_main_thread_runs_immediately(self):
        calls = []
        post_ui(calls.append, "main")
        self.assertEqual(calls, ["main"])

    def test_background_thread_queues_until_drained(self):
        calls = []
        thread = threading.Thread(target=post_ui, args=(calls.append, "worker"))
        thread.start()
        thread.join()
        self.assertEqual(calls, [])
        drain_ui_queue()
        self.assertEqual(calls, ["worker"])

    def test_callback_error_does_not_stop_other_updates_or_polling(self):
        calls = []
        errors = []

        class Root:
            def report_callback_exception(self, error_type, error, traceback):
                errors.append(error_type)

            def after(self, interval, callback, root):
                calls.append(callback)

        def failing_callback():
            raise ValueError("bad callback")

        def enqueue():
            post_ui(failing_callback)
            post_ui(calls.append, "next")

        thread = threading.Thread(target=enqueue)
        thread.start()
        thread.join()
        poll_ui_queue(Root())
        self.assertEqual(errors, [ValueError])
        self.assertEqual(calls, ["next", poll_ui_queue])


if __name__ == "__main__":
    unittest.main()
