.PHONY: security-test

security-test:
	python -c "import sys,unittest; sys.path.insert(0,'..'); suite=unittest.defaultTestLoader.discover('tests',pattern='test_*.py'); result=unittest.TextTestRunner(verbosity=2).run(suite); sys.exit(not result.wasSuccessful())"
