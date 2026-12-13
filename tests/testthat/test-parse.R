lines <- c(
  "Dec 10 02:14:05 web01 sshd[2073]: Invalid user postgres from 203.0.113.45 port 55166",
  "Dec 10 02:14:05 web01 sshd[2073]: Failed password for invalid user postgres from 203.0.113.45 port 55166 ssh2",
  "Dec 10 02:14:09 web01 sshd[2074]: Failed password for root from 203.0.113.45 port 55170 ssh2",
  "Dec 10 09:30:00 web01 sshd[2075]: Accepted publickey for backup from 10.20.1.5 port 40000 ssh2: ED25519 SHA256:abc",
  "Dec  1 09:31:00 web01 sshd[2076]: Accepted password for ryan from 10.20.1.9 port 40001 ssh2",
  "Dec 10 10:00:00 web01 CRON[9001]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
  "this line is junk"
)

test_that("only Failed and Accepted sshd lines become attempts", {
  ev <- parse_auth_log(lines, year = 2026)
  expect_equal(nrow(ev), 4)
  expect_equal(sort(unique(ev$outcome)), c("accepted", "failed"))
})

test_that("the Invalid user line is not counted twice", {
  ev <- parse_auth_log(lines[1:2], year = 2026)
  expect_equal(nrow(ev), 1)
  expect_true(ev$invalid_user)
  expect_equal(ev$user, "postgres")
})

test_that("fields are read correctly", {
  ev <- parse_auth_log(lines, year = 2026)
  root <- ev[ev$user == "root", ]
  expect_equal(root$ip, "203.0.113.45")
  expect_equal(root$port, 55170L)
  expect_false(root$invalid_user)
  key <- ev[ev$user == "backup", ]
  expect_equal(key$method, "publickey")
  expect_equal(key$outcome, "accepted")
})

test_that("single-digit days and the supplied year are handled", {
  ev <- parse_auth_log(lines[5], year = 2025)
  expect_equal(format(ev$time, "%Y-%m-%d %H:%M:%S"), "2025-12-01 09:31:00")
})

test_that("a log with no sshd logins gives an empty table, not an error", {
  ev <- parse_auth_log(lines[6:7])
  expect_equal(nrow(ev), 0)
  expect_true(all(c("time", "ip", "outcome") %in% names(ev)))
})

test_that("output is sorted by time", {
  ev <- parse_auth_log(rev(lines))
  expect_false(is.unsorted(ev$time))
})
