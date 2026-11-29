import threading
import unittest

from ui_bridge import drain_ui_queue, post_ui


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


if __name__ == "__main__":
    unittest.main()
