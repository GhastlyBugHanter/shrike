"""Runs every test and shows the progress on one line: python tests/run_all.py [result file]"""
import io
import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class Progress(unittest.TextTestResult):
    total = 0

    def startTest(self, test):
        super().startTest(test)
        bad = len(self.failures) + len(self.errors)
        name = test.id().split(".")[0].replace("test_", "").replace("_", " ")
        sys.__stdout__.write("\r  %d of %d   %-28s %s" % (self.testsRun, Progress.total, name[:28], "%d failed" % bad if bad else ""))
        sys.__stdout__.flush()


def main():
    os.chdir(os.path.dirname(HERE))
    sys.path.insert(0, HERE)
    suite = unittest.defaultTestLoader.discover(HERE)
    Progress.total = suite.countTestCases()
    print("Running %d tests. This takes about 3 minutes on Windows.\n" % Progress.total, flush=True)
    log, start = io.StringIO(), time.time()
    result = unittest.TextTestRunner(stream=log, resultclass=Progress, warnings="ignore").run(suite)
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", encoding="utf-8") as f:
            f.write(log.getvalue())
    bad = result.failures + result.errors
    print("\n")
    for test, _ in bad:
        print("  FAILED: " + test.id())
    print("RESULT: %s (%d tests, %d seconds)" % ("%d FAILED" % len(bad) if not result.wasSuccessful() else "ALL TESTS PASSED", result.testsRun, time.time() - start))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
