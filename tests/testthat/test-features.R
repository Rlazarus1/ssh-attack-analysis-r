make_events <- function(ip, secs, user = "root", outcome = "failed", invalid = FALSE) {
  tibble::tibble(
    time = as.POSIXct("2026-12-10 10:00:00", tz = "UTC") + secs,
    host = "web01", pid = 1L, outcome = outcome, method = "password",
    user = user, invalid_user = invalid, ip = ip, port = 1L
  )
}

test_that("max_in_window counts the busiest stretch", {
  t <- as.POSIXct("2026-12-10", tz = "UTC") + c(0, 10, 20, 30, 200, 205)
  expect_equal(max_in_window(t, 60), 4L)
  expect_equal(max_in_window(t, 5), 2L)
  expect_equal(max_in_window(t[0], 60), 0L)
})

test_that("an event exactly on the window edge counts", {
  t <- as.POSIXct("2026-12-10", tz = "UTC") + c(0, 60)
  expect_equal(max_in_window(t, 60), 2L)
})

test_that("gap_variation is near 0 for a timer and 1 for tiny samples", {
  timer <- as.POSIXct("2026-12-10", tz = "UTC") + seq(0, 3000, by = 300)
  expect_lt(gap_variation(timer), 0.01)
  expect_equal(gap_variation(timer[1:2]), 1)
})

test_that("ip_features gives one row per IP with sensible values", {
  ev <- dplyr::bind_rows(
    make_events("1.1.1.1", c(0, 1, 2, 3, 4, 5), user = c("root", "admin", "test", "root", "pi", "git"),
                invalid = c(FALSE, TRUE, TRUE, FALSE, TRUE, TRUE)),
    make_events("2.2.2.2", c(0, 3600), user = "ryan", outcome = c("failed", "accepted"))
  )
  f <- ip_features(ev)
  expect_equal(nrow(f), 2)
  bf <- f[f$ip == "1.1.1.1", ]
  expect_equal(bf$attempts, 6)
  expect_equal(bf$fail_ratio, 1)
  expect_equal(bf$distinct_users, 5)
  expect_equal(bf$invalid_share, 4 / 6)
  expect_equal(bf$max_fail_1min, 6L)
  user <- f[f$ip == "2.2.2.2", ]
  expect_equal(user$fail_ratio, 0.5)
  expect_equal(user$median_gap_s, 3600)
  expect_true(all(MODEL_FEATURES %in% names(f)))
})

test_that("a single attempt gets a one-day gap instead of NA", {
  f <- ip_features(make_events("3.3.3.3", 0))
  expect_equal(f$median_gap_s, 86400)
  expect_false(anyNA(f[MODEL_FEATURES]))
})
