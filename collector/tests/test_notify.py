from __future__ import annotations

import unittest
from unittest import mock

from patchpulse.notify import run_notifications


ITEM = {
    "id": 42,
    "type": "vuln",
    "severity": "critical",
    "is_kev": False,
    "title_en": "Test vulnerability",
    "title_tr": "Test zafiyeti",
    "summary_en": "Summary",
    "summary_tr": "Özet",
    "category_slugs": ["linux"],
}


class RunNotificationsTest(unittest.TestCase):
    def test_failed_delivery_remains_pending_for_retry(self):
        db = mock.Mock()
        db.rpc.side_effect = [[ITEM], None]
        notifier = mock.Mock()
        notifier.send.return_value = False

        processed = run_notifications(db, notifier)

        self.assertEqual(processed, 0)
        self.assertEqual(db.rpc.call_count, 1)
        self.assertEqual(db.rpc.call_args.args[0], "items_to_notify")

    def test_successful_delivery_marks_item_notified(self):
        db = mock.Mock()
        db.rpc.side_effect = [[ITEM], None]
        notifier = mock.Mock()
        notifier.send.return_value = True

        processed = run_notifications(db, notifier)

        self.assertEqual(processed, 1)
        self.assertEqual(db.rpc.call_args.args[0], "mark_notified")
        self.assertEqual(db.rpc.call_args.args[1], {"p_ids": [ITEM["id"]]})
