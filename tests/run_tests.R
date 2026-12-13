# Run from the project root:  Rscript tests/run_tests.R
res <- testthat::test_dir("tests/testthat", reporter = "summary", stop_on_failure = TRUE)
