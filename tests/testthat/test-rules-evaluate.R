ev <- function(ip, secs) {
  tibble::tibble(time = as.POSIXct("2026-12-10", tz = "UTC") + secs,
                 outcome = "failed", ip = ip)
}

test_that("the rule fires at 5 failures in 60 s, not 4", {
  events <- dplyr::bind_rows(ev("a", c(0, 10, 20, 30, 40)), ev("b", c(0, 10, 20, 30)))
  r <- rule_bruteforce(events)
  expect_true(r$rule_flag[r$ip == "a"])
  expect_false(r$rule_flag[r$ip == "b"])
})

test_that("slow failures never trip the rule", {
  r <- rule_bruteforce(ev("slow", seq(0, 100 * 600, by = 600)))
  expect_false(r$rule_flag)
})

test_that("score_detector counts and ratios are right", {
  s <- score_detector(c(TRUE, TRUE, FALSE, FALSE), c(TRUE, FALSE, TRUE, FALSE))
  expect_equal(c(s$tp, s$fp, s$fn, s$tn), c(1, 1, 1, 1))
  expect_equal(s$precision, 0.5)
  expect_equal(s$recall, 0.5)
  expect_equal(s$f1, 0.5)
})

test_that("score_detector returns NA rather than dividing by zero", {
  s <- score_detector(c(FALSE, FALSE), c(FALSE, FALSE))
  expect_true(is.na(s$precision))
  expect_true(is.na(s$recall))
})
