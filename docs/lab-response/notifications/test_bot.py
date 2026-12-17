import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import bot
import relay

from evidence import short_log


class TelegramBotTests(unittest.TestCase):
    def test_next_page_edits_same_telegram_message_and_keeps_buttons(self):
        calls = []

        def telegram(method, data):
            calls.append((method, data))
            return {"message_id": 44, "chat": {"id": -100}}

        with closing(sqlite3.connect(":memory:")) as state:
            state.executescript(bot.SCHEMA)
            base = {"chat_id": -100, "parse_mode": "HTML", "protect_content": True,
                    "reply_parameters": {"message_id": 10}}
            for page in (1, 2, 1):
                markup = bot.buttons(10, [("Trang tiếp", "raw1")])
                bot.show_log_page(telegram, state, -100, 10,
                                  {**base, "text": f"Trang {page}", "reply_markup": markup})
            self.assertEqual([m for m, _ in calls],
                             ["sendMessage", "editMessageText", "editMessageText"])
            self.assertEqual([d["message_id"] for _, d in calls[1:]], [44, 44])
            self.assertEqual(calls[1][1]["reply_markup"], markup)
            self.assertNotIn("reply_parameters", calls[1][1])

    def test_missing_log_view_is_replaced_once(self):
        calls = []

        def telegram(method, data):
            calls.append((method, data))
            if method == "editMessageText" and data["message_id"] == 44:
                raise bot.TelegramError(400, description="message to edit not found")
            return {"message_id": 45, "chat": {"id": -100}}

        with closing(sqlite3.connect(":memory:")) as state:
            state.executescript(bot.SCHEMA)
            state.execute("INSERT INTO log_views VALUES (-100, 10, 44)")
            reply = {"chat_id": -100, "parse_mode": "HTML", "text": "Trang 1"}
            bot.show_log_page(telegram, state, -100, 10, reply)
            bot.show_log_page(telegram, state, -100, 10, reply)
            self.assertEqual([m for m, _ in calls],
                             ["editMessageText", "sendMessage", "editMessageText"])
            self.assertEqual(calls[2][1]["message_id"], 45)

    def test_title_timestamp_crosses_day_in_vietnam(self):
        self.assertEqual(
            bot.local_timestamp("2026-11-30T18:15:24+00:00"),
            "01/12/2026 01:15:24 UTC+07",
        )

    def test_archive_uses_manual_completion_time_and_keeps_telegram_receipt(self):
        with closing(sqlite3.connect(":memory:")) as state:
            state.executescript(bot.SCHEMA)
            state.execute(
                "INSERT INTO routing VALUES (-100,'INC-TEST','HUMAN_COMPLETED',22,'kien',?)",
                ("2026-11-30T18:15:24+00:00",),
            )
            calls = []

            def telegram(method, data):
                calls.append((method, data))
                return {"message_id": 50, "chat": {"id": -100}, "document": {"file_id": "txt"}}

            event = {"incident_id": "INC-TEST", "status": "REVIEW_REQUIRED",
                     "recorded_at_utc": "2026-11-30T18:00:00+00:00"}
            with (
                patch.object(bot, "read_case", return_value=({}, {}, None, {}, [])),
                patch.object(bot, "context", return_value=[]),
                patch.object(bot, "archive_payload", return_value=[("CASE.txt", b"txt", "sha")])
                as payload,
            ):
                for _ in range(2):
                    bot.deliver_archive(telegram, SimpleNamespace(), state, -100, 10,
                                        "HUMAN_COMPLETED", event, Path("controller.sqlite3"))
                exported = payload.call_args.args[0]
                self.assertEqual(exported["status"], "HUMAN_COMPLETED")
                self.assertEqual(exported["recorded_at_utc"], "2026-11-30T18:15:24+00:00")
                self.assertEqual(payload.call_count, 1)
            self.assertEqual([m for m, _ in calls], ["sendDocument"])
            self.assertIn("01/12/2026 01:15:24 UTC+07", calls[0][1]["caption"])
            stored = state.execute("SELECT message_id FROM archive_parts").fetchone()
            self.assertEqual(stored, (50,))

    def test_wazuh_flow_id_string_keeps_all_integer_digits(self):
        kind, line = short_log(
            {"data": {"event_type": "flow", "flow_id": "18446744073709551615.000000"}},
            1_760_000_000,
        )
        self.assertEqual(kind, "flow")
        self.assertIn("flow_id=18446744073709551615", line)
        _, fractional = short_log(
            {"data": {"event_type": "flow", "flow_id": "2059787695840767.002"}},
            1_760_000_000,
        )
        self.assertNotIn("flow_id", fractional)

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


class OperatorControlTests(unittest.TestCase):
    def client(self, responses):
        calls = []

        def control(route, body):
            calls.append((route, body))
            value = responses[route]
            if isinstance(value, Exception):
                raise value
            return value

        return control, calls

    def test_approve_first_tap_reviews_and_offers_confirmation(self):
        review = {"incident_id": "INC-X", "family": "c2", "target": "10.40.0.10",
                  "evidence_sha256": "a" * 64, "approval_blockers": [],
                  "requires_out_of_distribution_acceptance": True}
        control, calls = self.client({"/v1/operator/review-c2": review})
        cfg = SimpleNamespace(control=control)
        details, markup = bot.operator_control(
            cfg, {"incident_id": "INC-X"}, {"family": "c2"}, None, None, "approve", 10)
        self.assertEqual(calls[0][0], "/v1/operator/review-c2")
        self.assertIn("Xác nhận duyệt", details)
        self.assertIn("ngoài miền", details)
        actions = [b["callback_data"] for row in markup["inline_keyboard"] for b in row]
        self.assertIn("datn:confirm_approve:10", actions)

    def test_confirm_approve_calls_real_approval(self):
        review = {"incident_id": "INC-X", "family": "c2", "target": "10.40.0.10",
                  "evidence_sha256": "a" * 64, "approval_blockers": [],
                  "requires_out_of_distribution_acceptance": True}
        control, calls = self.client({
            "/v1/operator/review-c2": review,
            "/v1/operator/approve-c2": {"authority": "HUMAN_APPROVED", "operation_id": "op-1"},
        })
        details, markup = bot.operator_control(
            SimpleNamespace(control=control), {"incident_id": "INC-X"},
            {"family": "c2"}, None, None, "confirm_approve", 10)
        self.assertEqual(calls[1][0], "/v1/operator/approve-c2")
        self.assertTrue(calls[1][1]["accept_out_of_distribution_risk"])
        self.assertIn("op-1", details)
        self.assertIsNone(markup)

    def test_busy_approval_explains_and_offers_retry(self):
        review = {"incident_id": "INC-X", "family": "c2", "target": "10.40.0.10",
                  "evidence_sha256": "a" * 64, "approval_blockers": []}
        busy = bot.ControlError(
            "live:busy_retry_reviewed_approval: live evidence lock still held by finalize "
            "for 11.2s after waiting 10s; no operation was created, retrying the same "
            "approval is safe")
        control, calls = self.client({
            "/v1/operator/review-c2": review, "/v1/operator/approve-c2": busy,
        })
        details, markup = bot.operator_control(
            SimpleNamespace(control=control), {"incident_id": "INC-X"},
            {"family": "c2"}, None, None, "confirm_approve", 10)
        self.assertIn("Chưa tạo tác vụ nào", details)
        self.assertIn("finalize", details)
        actions = [b["callback_data"] for row in markup["inline_keyboard"] for b in row]
        self.assertIn("datn:confirm_approve:10", actions)

    def test_approve_reports_blockers_without_approving(self):
        review = {"incident_id": "INC-X", "family": "c2",
                  "approval_blockers": ["unproven_target"]}
        control, calls = self.client({"/v1/operator/review-c2": review})
        details, markup = bot.operator_control(
            SimpleNamespace(control=control), {"incident_id": "INC-X"},
            {"family": "c2"}, None, None, "confirm_approve", 10)
        self.assertIn("chưa chứng minh được đích", details)
        self.assertEqual([c[0] for c in calls], ["/v1/operator/review-c2"])

    def test_operator_text_shows_display_labels_not_internal_codes(self):
        text = bot.reason_text("c2 approval blocked: risk_below_lab_floor, http-evidence:x=1")
        self.assertEqual(
            text, "c2 approval blocked: điểm rủi ro dưới ngưỡng tự động, http-evidence:x=1")
        self.assertNotIn("lab", bot.reason_text(", ".join(bot.REASON_LABELS)).casefold())
        # Internal authority codes stay as keys; only the shown label changed.
        self.assertEqual(set(bot.AUTHORITY), {"AI_AUTO_LAB", "HUMAN_APPROVED"})
        self.assertNotIn("lab", " ".join(bot.AUTHORITY.values()).casefold())
        review = {"incident_id": "INC-X", "family": "c2", "target": "10.40.0.10",
                  "evidence_sha256": "a" * 64, "approval_blockers": []}
        control, _ = self.client({
            "/v1/operator/review-c2": review,
            "/v1/operator/approve-c2": {"authority": "AI_AUTO_LAB", "operation_id": "op-1"},
        })
        details, _ = bot.operator_control(
            SimpleNamespace(control=control), {"incident_id": "INC-X"},
            {"family": "c2"}, None, None, "confirm_approve", 10)
        self.assertIn("AI tự động phản ứng", details)
        self.assertNotIn("AI_AUTO_LAB", details)

    def test_confirm_unblock_requests_rollback(self):
        control, calls = self.client(
            {"/v1/operator/rollback": {"rollback": "early_rollback_requested"}})
        details, _ = bot.operator_control(
            SimpleNamespace(control=control),
            {"incident_id": "INC-X", "operation_id": "op-1"},
            {"family": "c2"}, None, None, "confirm_unblock", 10)
        self.assertEqual(calls[0], ("/v1/operator/rollback", {"operation_id": "op-1"}))
        self.assertIn("ROLLED_BACK", details)

    def test_controls_disabled_without_approver(self):
        details, markup = bot.operator_control(
            SimpleNamespace(control=None), {"incident_id": "INC-X"},
            {"family": "c2"}, None, None, "approve", 10)
        self.assertIn("chưa được bật", details)
        self.assertIsNone(markup)

    def test_reject_records_without_control_call(self):
        details, _ = bot.operator_control(
            SimpleNamespace(control=None), {"incident_id": "INC-X"},
            {"family": "account"}, None, None, "reject", 10)
        self.assertIn("từ chối", details)

    def test_out_of_distribution_probability_is_labelled_as_extrapolation(self):
        record = {"incident": {"features": {}}}
        ood = {"family": "account", "risk": 0.595, "probability_malicious": 0.9999994,
               "reasons": ["outside_development_feature_support"],
               "out_of_distribution_features": ["attempt_rate_per_minute", "<b>x</b>"]}
        lines = bot.context(record, ood)
        probability = next(i for i, line in enumerate(lines) if line.startswith("Xác suất"))
        self.assertIn("Ngoài miền dữ liệu huấn luyện", lines[probability + 1])
        self.assertEqual(lines[probability + 2], "Đặc trưng ngoài miền · attempt_rate_per_minute")
        in_domain = {**ood, "reasons": [], "out_of_distribution_features": []}
        self.assertFalse(any("Ngoài miền" in line for line in bot.context(record, in_domain)))

    def test_partial_c2_names_the_failed_evidence_check(self):
        record = {"incident": {
            "observation_quality": "PARTIAL",
            "review_reasons": [
                "context:ok", "flow:missing_final_counters",
                "http-evidence:connection_without_transaction",
                "evidence-counts:tcp=6,http=5,http_unbound=0,flow=5", "<b>x</b>",
            ],
        }}
        lines = bot.context(record, {"family": "c2"})
        gap = [line for line in lines if line.startswith("Lý do thiếu bằng chứng")]
        self.assertEqual(gap, [
            "Lý do thiếu bằng chứng · evidence-counts:tcp=6,http=5,http_unbound=0,flow=5, "
            "flow:missing_final_counters, http-evidence:connection_without_transaction"
        ])
        record["incident"]["observation_quality"] = "COMPLETE"
        lines = bot.context(record, {"family": "c2"})
        self.assertFalse([line for line in lines if line.startswith("Lý do thiếu")])

    def test_consecutive_c2_window_shows_chain_and_suppressed_duplicate(self):
        decision = {"family": "c2", "duplicate_of_operation_id":
                    "3de8d818-40b5-46e4-8fe8-e977fa7a0ad1", "correlation": {
                        "relation": "same_process_and_destination",
                        "previous_incident_id": "INC-FV3-2FB054D06E16",
                        "group_id": "INC-FV3-2FB054D06E16"}}
        lines = bot.context({"incident": {}}, decision)
        self.assertIn("Chuỗi sự cố · nối tiếp INC-FV3-2FB054D06E16 (cùng tiến trình, cùng đích)",
                      lines)
        self.assertIn("Không tạo tác vụ trùng · đang chặn bởi "
                      "3de8d818-40b5-46e4-8fe8-e977fa7a0ad1", lines)
        decision = {"family": "c2", "correlation": {
            "relation": "same_destination_unverified_process",
            "unverified_related_incident_ids": ["INC-FV3-2FB054D06E16", "bad id"]}}
        lines = bot.context({"incident": {}}, decision)
        self.assertIn("Có thể liên quan · INC-FV3-2FB054D06E16 "
                      "(cùng đích, chưa xác minh cùng tiến trình)", lines)


if __name__ == "__main__":
    unittest.main()
