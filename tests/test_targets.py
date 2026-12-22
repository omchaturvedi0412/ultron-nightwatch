import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import nightwatch


class TargetTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        patcher = patch("nightwatch.BASE", Path(directory.name))
        patcher.start()
        self.addCleanup(patcher.stop)

    @patch("nightwatch.run_passive_pipeline")
    def test_unsaved_host_is_blocked(self, pipeline):
        nightwatch.check_target("example.com")
        pipeline.assert_not_called()

    @patch("nightwatch.run_passive_pipeline")
    @patch("builtins.input", side_effect=["my own site", "yes"])
    def test_saved_host_runs_after_yes(self, _input, pipeline):
        nightwatch.add_target("https://Example.com")
        nightwatch.check_target("example.com")
        pipeline.assert_called_once_with("custom", "example.com", {"limits": {}})

    @patch("nightwatch.run_passive_pipeline")
    @patch("builtins.input", side_effect=["my own site", "no"])
    def test_saved_host_needs_yes(self, _input, pipeline):
        nightwatch.add_target("example.com")
        nightwatch.check_target("example.com")
        pipeline.assert_not_called()
