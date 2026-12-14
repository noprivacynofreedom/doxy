"""Action view: one envelope per request Doxy really makes, and nothing it did not do or cannot know."""
import unittest
from unittest import mock

from proxy_gui import activity, api, home
from tests import test_home
from tests.test_features2 import FakeLink


class Clock:
    now = 100.0

    def __call__(self):
        return self.now


class FlightTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.log = activity.Activity(self.clock)

    def test_out_then_waits_until_a_real_reply_then_comes_back(self):
        req = self.log.sent("ping", "HOME-WARP")
        self.assertEqual(activity.flight(req, 100.0), ("out", 0.0))
        phase, along = activity.flight(req, 100.0 + activity.FLY_S / 2)
        self.assertEqual((phase, round(along, 6)), ("out", 0.5))
        self.assertEqual(activity.flight(req, 109.0),("waiting", 1.0))   # no reply yet: it does not invent one
        self.clock.now = 109.0
        self.log.answered(req, 132)
        phase, along = activity.flight(req, 109.0 + activity.FLY_S / 2)
        self.assertEqual((phase, round(along, 6)), ("back", 0.5))
        self.assertIsNone(activity.flight(req, 109.0 + activity.FLY_S + 0.01))

    def test_a_fast_reply_still_waits_for_the_envelope_to_arrive_before_returning(self):
        req = self.log.sent("ping", "HOME-WARP")
        self.clock.now = 100.05
        self.log.answered(req, 50)
        self.assertEqual(activity.flight(req, 100.05)[0], "out")
        self.assertEqual(activity.flight(req, 100.0 + activity.FLY_S * 1.5)[0], "back")

    def test_no_reply_means_no_envelope_coming_back(self):
        req = self.log.sent("ping", "HOME-WARP")
        self.clock.now = 105.0
        self.log.answered(req, None)
        self.assertEqual(activity.flight(req, 105.0), ("lost", 0.0))          # red envelope, where it was sent from
        self.assertIsNone(activity.flight(req, 105.0 + activity.LOST_S + 0.1))
        self.assertIn("no reply", activity.explain(req)[0])

    def test_the_words_are_plain_and_true(self):
        req = self.log.sent("ping", "HOME-WARP")
        title, detail = activity.explain(req)
        self.assertEqual(title, "Ping HOME-WARP: waiting for a reply")
        self.assertEqual(detail, "Doxy → HOME-WARP → www.gstatic.com   ·   1 web request (HTTP over TCP)")
        self.log.answered(req, 132)
        self.assertEqual(activity.explain(req)[0], "Ping HOME-WARP: reply in 132 ms")
        numbered = self.log.sent("compare", "DIRECT", number=2, total=5)
        self.assertEqual(activity.explain(numbered)[0], "Compare DIRECT, ping 2 of 5: waiting for a reply")
        self.assertTrue(activity.explain(numbered)[1].startswith("Doxy → www.gstatic.com"))
        site = self.log.sent("site", "HOME-WARP", name="GitHub", host="github.com")
        self.assertEqual(activity.explain(site)[1],
                         "Doxy → HOME-WARP → github.com   ·   web request (HTTPS: encrypted, over TCP)")

    def test_it_forgets_old_ones(self):
        for _ in range(60):
            self.log.answered(self.log.sent("ping", "A"), 1)
        self.assertLessEqual(len(self.log.recent()), activity.KEEP)


class CountTests(unittest.TestCase):
    """The envelopes must match what is really sent: counted at the point of sending."""

    def seen(self):
        events = []

        def watch(number, total):
            events.append(("sent", number, total))
            return lambda ms: events.append(("back", number, ms))

        return events, watch

    def test_compare_reports_five_pings_one_after_another(self):
        core = api.Controller(1, "x")
        events, watch = self.seen()
        with mock.patch.object(core, "delay", side_effect=[10, None, 12, 13, 14]) as sent:
            core.compare("A", watch=watch)
        self.assertEqual(sent.call_count, 5)
        self.assertEqual([e[0] for e in events], ["sent", "back"] * 5)
        self.assertEqual(events[3], ("back", 2, None))

    def test_measure_delay_reports_every_page_it_asks_for(self):
        events, watch = self.seen()
        with mock.patch.object(api.http.client, "HTTPSConnection", lambda *a, **k: FakeLink()):
            api.timing(7897, watch=watch)
        self.assertEqual([e[1:] for e in events if e[0] == "sent"], [(n, 7) for n in range(1, 8)])
        self.assertEqual(sum(e[0] == "back" for e in events), 7)

    def test_a_failed_request_is_reported_as_unanswered(self):
        events, watch = self.seen()
        with mock.patch.object(api.http.client, "HTTPSConnection",
                               lambda *a, **k: mock.Mock(request=mock.Mock(side_effect=OSError("x")))):
            self.assertIsNone(api.timing(7897, watch=watch))
        self.assertEqual(events, [("sent", 1, 7), ("back", 1, None)])


class ActionViewTests(test_home.DashboardTests):
    def finish(self):
        self.pump(lambda: not self.win.busy)

    def test_one_ping_makes_one_request_and_all_eight_sites_make_eight(self):
        self.snapshot()
        controller = mock.Mock()
        controller.delay.return_value = 132
        with mock.patch.object(self.win.view, "_controller", return_value=controller):
            self.win.view.ping("HOME-WARP")
            self.finish()
            self.assertEqual([(r.kind, r.route, r.ms) for r in self.win.live.activity.recent()],
                             [("ping", "HOME-WARP", 132)])
            with mock.patch.object(api, "site_test", return_value={"ok": True, "ms": 90, "detail": "HTTP 204"}) as test:
                self.win.view.test_sites()
                self.finish()
        self.assertEqual(test.call_count, 8)
        self.assertEqual(sum(r.kind == "site" for r in self.win.live.activity.recent()), 8)

    def test_envelopes_fly_on_the_map_only_for_the_path_it_draws(self):
        self.snapshot()
        log = self.win.live.activity
        log.sent("ping", "HOME-WARP")
        log.sent("ping", "HOME-DIRECT")        # not the route the map is drawing
        self.win.view._draw_scene()
        flights = self.win.view.scene.flights()
        self.assertEqual(len(flights), 1)
        self.win.view._draw_activity()
        self.assertIn("not on the map", self.win.view.activity_text())

    def test_envelopes_are_drawn_and_a_bunch_is_counted_not_hidden(self):
        self.snapshot()
        view = self.win.view.scene
        view.flights = lambda: [("out", 0.5)] * 8
        view._view_key = None
        view._move()
        shown = [e for e in view._envelopes if view.itemcget(e[0], "state") != "hidden"]
        self.assertEqual(len(shown), 1)
        self.assertEqual(view.itemcget(shown[0][2], "text"), "×8")
        view.flights = lambda: []
        view._move()
        self.assertFalse([e for e in view._envelopes if view.itemcget(e[0], "state") != "hidden"])
        view.flights, view.moving = (lambda: [("out", 0.5)]), False
        view._move()
        self.assertFalse([e for e in view._envelopes if view.itemcget(e[0], "state") != "hidden"])

    def test_the_list_says_these_are_requests_not_packets(self):
        self.snapshot()
        self.win.view._draw_activity()
        text = self.win.view.activity_text()
        self.assertIn("not individual network packets", text)
        self.assertIn("Press Ping", text)


if __name__ == "__main__":
    unittest.main()
