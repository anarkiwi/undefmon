"""Disk probes start from a verified directory loop."""

import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tools import probe


class DiskMeasurements(unittest.TestCase):
    """Exercise recovery without starting an emulator or opening a disk."""

    def test_disk_entry_before_each_measurement(self):
        """A failed action may leave the editor outside the directory."""
        driver = Mock()
        events = []
        driver.open_disk_menu.side_effect = lambda: events.append("open")
        driver.ensure_disk_menu.side_effect = lambda: events.append("ensure")

        def broken():
            events.append("fail")
            raise RuntimeError("drive error")

        driver.all_documented_disk_actions.return_value = [
            ("failed", broken),
            ("next", lambda: events.append("next")),
        ]

        def measure(action, _name):
            action()
            return SimpleNamespace(executed_pcs={0x7401, 0x7400})

        with self.assertLogs("sweep", level="WARNING"):
            results = dict(probe.disk_results(driver, SimpleNamespace(measure=measure)))
        self.assertEqual(events, ["open", "ensure", "fail", "ensure", "next"])
        self.assertEqual(list(results), ["open_disk_menu", "next"])
        self.assertEqual(results["next"]["pcs_hit"], ["$7400", "$7401"])

    def test_no_input_when_directory_unavailable(self):
        """Abort the sequence before pressing a key in another editor mode."""
        driver, coverage = Mock(), Mock()
        driver.ensure_disk_menu.side_effect = TimeoutError
        driver.all_documented_disk_actions.return_value = [("save", driver.save)]
        coverage.measure.return_value.executed_pcs = set()
        with self.assertLogs("sweep", level="WARNING"):
            self.assertEqual(
                list(dict(probe.disk_results(driver, coverage))), ["open_disk_menu"]
            )
        coverage.measure.assert_called_once_with(
            driver.open_disk_menu, "open_disk_menu"
        )

    def test_failed_measurement_is_not_classified_as_data(self):
        """Report only spans whose two execution measurements completed."""
        driver = Mock()
        visits = []

        @contextmanager
        def coverage(_monitor, start, end):
            visits.append((start, end))
            cov = Mock()
            cov.measure.side_effect = (
                [
                    SimpleNamespace(executed_pcs={start, end}),
                    SimpleNamespace(executed_pcs={end}),
                ]
                if start
                else TimeoutError
            )
            yield cov

        spans = [("unavailable", 0, 1), ("measured", 2, 3)]
        with patch.object(probe, "RESIDUAL_SPANS", spans), self.assertLogs("probe"):
            results = dict(probe.residual_hits(driver, None, coverage))
        self.assertEqual(visits, [(0, 1), (2, 3)])
        self.assertEqual(list(results), ["measured"])
        self.assertEqual(results["measured"]["pcs_hit"], ["$0002", "$0003"])
