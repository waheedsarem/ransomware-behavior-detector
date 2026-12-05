import unittest

from detector.scoring import Event, Rules, Scorer, shannon_entropy


class ScoringTests(unittest.TestCase):
    def setUp(self):
        self.scorer = Scorer(Rules(write_files=2, rename_files=2, entropy_files=2, rewrite_rename_files=2))

    def test_reference_entropy(self):
        self.assertEqual(shannon_entropy(b""), 0)
        self.assertEqual(shannon_entropy(b"A" * 4096), 0)
        self.assertAlmostEqual(shannon_entropy(bytes(range(256)) * 16), 8)

    def test_repeated_writes_to_one_path_count_once(self):
        for _ in range(10):
            self.scorer.add(Event(1, "modified", "one.txt"))
        result = self.scorer.assess(1)
        self.assertEqual(result.level, "normal")
        self.assertEqual(result.writes, 1)

    def test_entropy_combines_with_writes_and_expires(self):
        for file in ("one.txt", "two.txt"):
            self.scorer.add(Event(1, "modified", file, entropy_before=0, entropy_after=8))
        result = self.scorer.assess(1)
        self.assertEqual(result.level, "high")
        self.assertEqual(result.score, 4)
        self.assertEqual(result.entropy_changes, 2)
        self.assertEqual(result.signals[1].files, ("one.txt", "two.txt"))
        self.assertEqual(self.scorer.assess(6).level, "normal")

    def test_new_files_written_then_renamed_stay_suspicious(self):
        for i in range(2):
            self.scorer.add(Event(1, "created", f"{i}.txt", entropy_after=8))
            self.scorer.add(Event(2, "renamed", f"{i}.txt", f"{i}.bak"))
        result = self.scorer.assess(2)
        self.assertEqual(result.level, "suspicious")
        self.assertEqual(result.entropy_changes, 0)
        self.assertEqual(result.rewrite_renames, 0)

    def test_existing_files_written_then_renamed_trigger_without_entropy(self):
        for i in range(2):
            self.scorer.add(Event(1, "modified", f"{i}.txt", file_id=str(i)))
            self.scorer.add(Event(2, "renamed", f"{i}.txt", f"{i}.bak", file_id=str(i)))
            self.scorer.add(Event(3, "renamed", f"{i}.bak", f"{i}.old", file_id=str(i)))
        result = self.scorer.assess(3)
        self.assertEqual(result.level, "high")
        self.assertEqual(result.renames, 2)
        self.assertEqual(result.rewrite_renames, 2)
        self.assertEqual(result.signals[-1].files, ("0.old", "1.old"))

    def test_invalid_configuration_is_rejected(self):
        for settings in ({"window_seconds": 0}, {"entropy_increase": 9}, {"high_score": 2}):
            with self.subTest(settings=settings), self.assertRaises(ValueError):
                Rules(**settings)
