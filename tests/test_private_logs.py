import os
import pathlib
import tempfile
import unittest
from unittest.mock import patch

import force_local
import probe


class PrivateLogs(unittest.TestCase):
    def test_new_logs_are_owner_only_under_a_permissive_umask(self):
        self.addCleanup(os.umask, os.umask(0o022))
        with tempfile.TemporaryDirectory() as tmp:
            logs = pathlib.Path(tmp) / 'logs'
            log = probe.Log(logs / 'probe.log')
            log.write('frame')
            log.file.close()
            with patch.object(force_local, 'LOG', logs / 'force.jsonl'):
                force_local.log('first')
                force_local.log('second')
            self.assertEqual(logs.stat().st_mode & 0o777, 0o700)
            for name, lines in (('probe.log', 1), ('force.jsonl', 2)):
                with self.subTest(name=name):
                    path = logs / name
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                    self.assertEqual(len(path.read_text().splitlines()), lines)


if __name__ == '__main__':
    unittest.main()
