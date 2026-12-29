"""Run one 1-based shard of the host suite from the repository root."""
import sys
import unittest


def cases(suite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from cases(test)
        else:
            yield test


if __name__ == '__main__':
    shard, total = map(int, sys.argv[1:])
    sys.path.insert(0, '.')
    suite = unittest.defaultTestLoader.discover('tests', pattern='test_*.py')
    if unittest.defaultTestLoader.errors:
        sys.exit('\n'.join(unittest.defaultTestLoader.errors))
    tests = sorted(cases(suite), key=lambda test: test.id())
    if not 1 <= shard <= total <= len(tests):
        sys.exit('Expected a nonempty shard: 1 <= shard <= total <= test count')
    selected = unittest.TestSuite(tests[shard - 1::total])
    result = unittest.TextTestRunner(verbosity=2).run(selected)
    sys.exit(not result.wasSuccessful())
