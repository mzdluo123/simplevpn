import unittest

from report import LTE_IDLE_MW, LTE_TAIL, estimate, lte_tail_mj, replay


class RadioTest(unittest.TestCase):
    def test_huang_single_packet_absolute_energy(self):
        # Section 5.1 reports 12.76 J including the idle baseline, promotion and full tail.
        promotion = 0.2601
        row = dict(frames=[[0, 80]], duration=30)
        _, _, cost = estimate(row, 'lte-huang', None, None, None)
        absolute = cost * 3600 + LTE_IDLE_MW * (LTE_TAIL + promotion)
        self.assertAlmostEqual(absolute / 1000, 12.76, places=2)

    def test_wifi_ack_refreshes_tail_but_later_push_wakes_again(self):
        row = dict(frames=[[0, -597], [0.06, 66], [0.31, -597]], duration=1)
        bursts, busy, cost = estimate(row, 'wifi-huang', None, None, None)
        self.assertEqual(bursts, 2)
        self.assertAlmostEqual(busy, 0.06 + 2 * 0.2381)
        idle = (11.4 * (308.2 - 7.6) + 77.2 * 7.6) / 308.2
        self.assertAlmostEqual(cost * 3600, (119.3 - idle) * busy + 2 * (124.4 - idle) * 0.0791)

    def test_rog_tail_excludes_associated_baseline_and_unmeasured_wakeup(self):
        row = dict(frames=[[0, -597], [0.21, 66]], duration=1)
        bursts, busy, cost = estimate(row, 'wifi-ac-rog', None, None, None)
        self.assertEqual(bursts, 2)
        self.assertAlmostEqual(busy, 0.4)
        self.assertAlmostEqual(cost * 3600, 192)

    def test_wifi_setup_tail_expires_before_first_notification(self):
        row = dict(frames=[[0.01, -597]], prior_s=-0.5, duration=1)
        bursts, busy, cost = estimate(row, 'wifi-huang', None, None, None)
        self.assertEqual(bursts, 1)
        self.assertAlmostEqual(busy, 0.2381)
        self.assertAlmostEqual(cost * 3600, 34.1, delta=0.1)

    def test_warm_start_and_truncated_tail(self):
        # A notification at t=1 refreshes the tail inherited from t=-0.5.
        bursts, busy, cost = replay([(1, -89), (1, 66)], 2, 2, lambda s: 180 * s, 345.6, -0.5)
        self.assertEqual((bursts, busy), (0, 2))
        self.assertAlmostEqual(cost, 0.1)

    def test_idle_window(self):
        self.assertEqual(replay([], 30, LTE_TAIL, lte_tail_mj, 300, -20), (0, 0, 0))
        bursts, busy, cost = replay([], 30, LTE_TAIL, lte_tail_mj, 300, -1)
        self.assertEqual((bursts, busy), (0, LTE_TAIL - 1))
        self.assertAlmostEqual(cost * 3600, lte_tail_mj(LTE_TAIL) - lte_tail_mj(1))

    def test_expiry_and_reactivation(self):
        row = dict(frames=[[0, 80], [16, -66]], duration=20)
        bursts, busy, cost = estimate(row, 'nr-ding', None, None, None)
        self.assertEqual((bursts, busy), (2, 20))
        self.assertAlmostEqual(cost, 1.192)
