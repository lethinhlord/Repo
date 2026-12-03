import sqlite3
import unittest
from contextlib import closing
from types import SimpleNamespace

import bot
import relay

from evidence import short_log


class TelegramBotTests(unittest.TestCase):
    def test_log_excerpt_excludes_unapproved_raw_fields(self):
        kind, line = short_log(
            {"full_log": "secret test marker", "rule": {"id": "1234"},
             "data": {"win": {"system": {"eventID": "4625", "eventRecordID": "678",
                                         "message": "secret test marker"},
                              "eventdata": {"logonType": "3", "targetUserName": "private test"}}}},
            1_760_000_000,
        )
        self.assertEqual(kind, "4625")
        self.assertIn("EventRecordID=678", line)
        self.assertIn("WazuhRule=1234", line)
        self.assertNotIn("secret test marker", line)
        self.assertNotIn("private test", line)

    def test_threshold_review_and_assigned_identity(self):
        record = {"incident": {"end_time": bot.now()}}
        event = {"status": "REVIEW_REQUIRED"}
        decision = {"risk": 0.61, "development_prediction": 1, "family": "c2",
                    "reasons": ["lab_shadow"]}

        def options(job=None):
            return bot.route_options(event, record, decision, job, 0.6, 0.65)

        self.assertEqual(options(), (True, False))
        decision["risk"] = 0.65
        self.assertEqual(options(), (True, True))
        decision["family"] = "account"
        self.assertEqual(options(), (True, False))
        decision["risk"] = 0.5999
        self.assertEqual(options(), (False, False))
        decision["risk"] = 0.8
        self.assertEqual(options(object()), (False, False))
        event["delivery_mode"] = "EVIDENCE_REPLAY"
        self.assertEqual(options(), (False, False))
        del event["delivery_mode"]
        record["incident"]["end_time"] = "2020-01-01T00:00:00Z"
        self.assertEqual(options(), (False, False))

        with closing(sqlite3.connect(":memory:")) as storage:
            storage.executescript(bot.SCHEMA)
            roster = {"kien": 22, "thinh": 33}
            for command, user in (("human", 33), ("kien", 33), ("thinh", 33), ("confirm", 33),
                                  ("confirm", 22), ("confirm", 22)):
                bot.route_transition(storage, -1, "INC-TEST", command, user, roster, True, False, 1)
            self.assertEqual(
                storage.execute("SELECT state,actor,assignee FROM routing_audit").fetchall(),
                [("HUMAN_ASSIGNED", 33, 22), ("HUMAN_COMPLETED", 22, 22)],
            )

    def test_wrong_group_or_user_get_no_incident_reply(self):
        called = []
        cfg = SimpleNamespace(chat_id=[-100], roster={"kien": 22, "thinh": 33})
        with closing(sqlite3.connect(":memory:")) as storage:
            for user_id, chat_id in ((44, -100), (33, -200)):
                bot.handle(
                    lambda method, data: called.append((method, data)),
                    cfg, storage,
                    {"callback_query": {"id": "a", "data": "datn:logs", "from": {"id": user_id},
                                        "message": {"chat": {"id": chat_id}, "message_id": 5}}},
                )
        self.assertEqual([method for method, _ in called], ["answerCallbackQuery"] * 2)

    def test_old_queue_remains_readable_and_binds_new_confirmation_to_chat(self):
        with closing(sqlite3.connect(":memory:")) as queue:
            queue.executescript(relay.SCHEMA.replace(", chat_id INTEGER", ""))
            queue.execute("INSERT INTO outbox(key,payload,message_id) VALUES ('old','{}',1)")
            queue.commit()
            relay.prepare_queue(queue)
            queue.execute(
                "INSERT INTO outbox(key,payload) VALUES (?,?)",
                ("new", '{"incident_id":"INC-TEST"}'),
            )
            queue.commit()
            self.assertEqual(relay.dispatch(queue, lambda _: (2, -100)), 1)
            rows = queue.execute("SELECT key,message_id,chat_id FROM outbox ORDER BY rowid")
            self.assertEqual(rows.fetchall(), [("old", 1, None), ("new", 2, -100)])
            self.assertEqual(relay.dispatch(queue, lambda _: self.fail("duplicate send")), 0)


if __name__ == "__main__":
    unittest.main()
