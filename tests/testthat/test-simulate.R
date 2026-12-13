test_that("the simulation is reproducible with the same seed", {
  a <- simulate_auth_log(days = 2, seed = 7)
  b <- simulate_auth_log(days = 2, seed = 7)
  expect_identical(a$attempts, b$attempts)
})

test_that("simulated lines parse back into the same attempts", {
  sim <- simulate_auth_log(days = 2, seed = 3)
  lines <- format_auth_lines(sim$attempts, cron_start = as.POSIXct("2026-12-01", tz = "UTC"))
  ev <- parse_auth_log(lines, year = 2026)
  expect_equal(nrow(ev), nrow(sim$attempts))
  expect_equal(sort(unique(ev$ip)), sort(unique(sim$attempts$ip)))
  expect_equal(sum(ev$outcome == "failed"), sum(sim$attempts$outcome == "failed"))
})

test_that("every IP has exactly one label", {
  sim <- simulate_auth_log(days = 2, seed = 5)
  expect_equal(anyDuplicated(sim$labels$ip), 0L)
  expect_true(all(sim$labels$malicious == !sim$labels$actor %in% BENIGN_ACTORS))
})
