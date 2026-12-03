.PHONY: security-test release-archive

security-test:
	python -c "import sys,unittest; sys.path.insert(0,'..'); suite=unittest.defaultTestLoader.discover('tests',pattern='test_*.py'); result=unittest.TextTestRunner(verbosity=2).run(suite); sys.exit(not result.wasSuccessful())"

release-archive:
	python -c "from pathlib import Path; Path('dist').mkdir(exist_ok=True)"
	git archive --format=zip --output=dist/aegis-source.zip HEAD
