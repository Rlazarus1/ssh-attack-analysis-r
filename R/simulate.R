# Simulate an OpenSSH auth.log with known attackers.
#
# Real auth logs don't come with labels, so to measure how well a detector
# works we generate a week of traffic where we know who is who. The mix is
# deliberately awkward: some attackers are slow, and some real users fumble
# their password several times in a row.

# Usernames attackers like to guess
ATTACK_USERS <- c(
  "root", "admin", "test", "user", "ubuntu", "oracle", "postgres", "git",
  "ftpuser", "guest", "pi", "support", "mysql", "deploy", "jenkins", "hadoop",
  "www-data", "nagios", "minecraft", "steam", "ansible", "dev", "backup",
  "administrator", "tomcat", "elastic", "kafka", "docker", "vagrant", "operator"
)

BENIGN_ACTORS <- c("normal_user", "office_nat", "fumbling_user", "key_job", "broken_service", "lost_user")

# Real accounts on the simulated server
REAL_USERS <- c("ryan", "deploy", "backup", "priya", "dev", "monitor",
                "arjun", "sneha", "kabir", "meera", "rohan", "anjali")

# RFC 5737 documentation ranges, so no real address appears in the data
random_ip <- function(n, prefixes = c("192.0.2", "198.51.100", "203.0.113")) {
  paste0(sample(prefixes, n, replace = TRUE), ".", sample(2:254, n, replace = TRUE))
}

random_port <- function(n) sample(32768:60999, n, replace = TRUE)

# "Dec 01 09:14:02" in English whatever the machine's locale is
syslog_stamp <- function(time) {
  paste(month.abb[as.integer(format(time, "%m", tz = "UTC"))],
        format(time, "%d %H:%M:%S", tz = "UTC"))
}

# One row per login attempt; lines are written later by format_auth_lines()
attempt <- function(time, ip, user, outcome, method = "password", valid_user = TRUE) {
  tibble::tibble(
    time = time, ip = ip, user = user, outcome = outcome,
    method = method, valid_user = valid_user
  )
}

sim_normal_user <- function(ip, user, days, start, typo_rate = 0.08,
                            night_owl = stats::runif(1) < 0.2) {
  # Logs in 1-4 times on most working days, during office hours, India time.
  # About one in five works late, so "logs in at night" alone proves nothing.
  rows <- list()
  for (d in seq_len(days)) {
    day <- start + (d - 1) * 86400
    if (stats::runif(1) < 0.2) next # day off
    n <- sample(1:4, 1)
    hours <- if (night_owl) {
      sort(stats::runif(n, 12, 22)) # 17:30-03:30 IST
    } else {
      sort(stats::runif(n, 3.5, 13.5)) # 09:00-19:00 IST in UTC
    }
    for (h in hours) {
      t <- day + h * 3600
      if (stats::runif(1) < typo_rate) {
        fails <- sample(1:2, 1)
        ft <- t + cumsum(stats::runif(fails, 3, 12))
        rows[[length(rows) + 1]] <- attempt(ft, ip, user, "failed")
        t <- max(ft) + stats::runif(1, 3, 10)
      }
      rows[[length(rows) + 1]] <- attempt(t, ip, user, "accepted")
    }
  }
  dplyr::bind_rows(rows)
}

sim_office_nat <- function(ip, days, start) {
  # The office router: several staff share one public IP, so one IP shows
  # several usernames, like an attacker would, but every login is real.
  users <- sample(REAL_USERS, sample(3:6, 1))
  dplyr::bind_rows(lapply(users, function(u) sim_normal_user(ip, u, days, start)))
}

sim_fumbling_user <- function(ip, user, start, days) {
  # A real user who forgets a changed password: 6-9 quick failures, then success.
  # Looks like brute force to a simple threshold rule.
  base <- sim_normal_user(ip, user, days, start)
  t <- start + sample(0:(days - 1), 1) * 86400 + stats::runif(1, 4, 12) * 3600
  n <- sample(6:9, 1)
  ft <- t + cumsum(stats::runif(n, 2, 7))
  dplyr::bind_rows(
    base,
    attempt(ft, ip, user, "failed"),
    attempt(max(ft) + 20, ip, user, "accepted")
  )
}

sim_key_job <- function(ip, user, days, start) {
  # Automated job: logs in with an SSH key every hour, never fails
  t <- start + seq(0, days * 86400 - 1, by = 3600) + stats::runif(days * 24, 0, 30)
  attempt(t, ip, user, "accepted", method = "publickey")
}

sim_broken_service <- function(ip, user, start, days) {
  # A script with an expired password that retries on a timer, all day and
  # all night. Every try fails, like an attacker, but it is harmless.
  every <- sample(c(300, 600, 900), 1)
  t0 <- start + stats::runif(1, 0, (days - 2) * 86400)
  n <- sample(100:250, 1)
  t <- t0 + cumsum(every + stats::runif(n, -5, 5))
  attempt(t, ip, user, "failed")
}

sim_lost_user <- function(ip, start, days) {
  # Someone who tried the wrong server or forgot their password, gave up,
  # and never came back. Two to four failures, then nothing.
  user <- sample(c(REAL_USERS, "ryan.l", "admin", "ubuntu", "root"), 1)
  t0 <- start + stats::runif(1, 0, days * 86400)
  t <- t0 + cumsum(stats::runif(sample(2:4, 1), 4, 20))
  attempt(t, ip, user, "failed", valid_user = user %in% REAL_USERS)
}

sim_drive_by <- function(ip, start, days) {
  # Internet-wide scanners: a handful of guesses at common accounts, then on
  # to the next server. Very little evidence per IP.
  n <- sample(1:5, 1)
  t0 <- start + stats::runif(1, 0, days * 86400)
  t <- t0 + cumsum(stats::runif(n, 1, 15))
  users <- sample(c("root", "admin", "ubuntu", "test", "user", "pi", "deploy", "dev"), n, replace = TRUE)
  attempt(t, ip, users, "failed", valid_user = users %in% c("root", REAL_USERS))
}

sim_brute_force <- function(ip, start, days, succeed = FALSE) {
  # Fast password guessing: hundreds of tries, 1-3 seconds apart
  n <- sample(80:400, 1)
  t0 <- start + stats::runif(1, 0, days * 86400 - 3600)
  t <- t0 + cumsum(stats::runif(n, 0.8, 3))
  users <- sample(c(rep("root", 10), ATTACK_USERS), n, replace = TRUE)
  out <- attempt(t, ip, users, "failed", valid_user = users %in% c("root", REAL_USERS))
  if (succeed) {
    out <- dplyr::bind_rows(out, attempt(max(t) + 2, ip, "deploy", "accepted"))
  }
  out
}

sim_low_and_slow <- function(ip, start, days) {
  # Patient guessing: one try every 5-40 minutes, spread over days.
  # Built to stay under per-minute thresholds.
  n <- sample(40:110, 1)
  t0 <- start + stats::runif(1, 0, 86400)
  t <- t0 + cumsum(stats::runif(n, 300, 2400))
  t <- t[t < start + days * 86400]
  # Half of them only ever try root
  pool <- if (stats::runif(1) < 0.5) "root" else c("root", "root", "admin", "ubuntu", "deploy")
  users <- pool[sample.int(length(pool), length(t), replace = TRUE)]
  out <- attempt(t, ip, users, "failed", valid_user = users %in% c("root", "deploy"))
  if (stats::runif(1) < 0.25) {
    # Sometimes patience pays off
    out <- dplyr::bind_rows(out, attempt(max(t) + stats::runif(1, 300, 2400), ip, "deploy", "accepted"))
  }
  out
}

sim_user_spray <- function(ip, start, days) {
  # Password spraying: a different username almost every try, 10-60 s apart
  n <- sample(30:90, 1)
  t0 <- start + stats::runif(1, 0, days * 86400 - 7200)
  t <- t0 + cumsum(stats::runif(n, 10, 60))
  users <- sample(ATTACK_USERS, n, replace = TRUE)
  attempt(t, ip, users, "failed", valid_user = users %in% c("root", REAL_USERS))
}

#' Simulate a week of SSH logins.
#'
#' @return list with `attempts` (one row per login attempt, with labels) and
#'   `labels` (one row per IP: which actor type it is).
simulate_auth_log <- function(start = as.POSIXct("2026-12-01", tz = "UTC"),
                              days = 7, seed = 1,
                              n_users = 30, n_offices = 3, n_fumblers = 3, n_key_jobs = 2,
                              n_broken = 2, n_lost = 6,
                              n_brute = 6, n_slow = 5, n_spray = 5, n_drive_by = 12) {
  set.seed(seed)
  n_good <- n_users + n_offices + n_fumblers + n_key_jobs + n_broken + n_lost
  n_ips <- n_good + n_brute + n_slow + n_spray + n_drive_by
  # Real users mostly come from the office range, some from home
  ips <- unique(c(
    random_ip(n_good * 2, prefixes = c("10.20.1", "10.20.2", "198.51.100"))[seq_len(n_good)],
    random_ip(n_ips * 3)
  ))[seq_len(n_ips)]
  take <- function(k) {
    out <- ips[seq_len(k)]
    ips <<- ips[-seq_len(k)]
    out
  }

  actors <- list()
  add <- function(ip_vec, type, fun) {
    for (ip in ip_vec) {
      a <- fun(ip)
      a$actor <- type
      actors[[length(actors) + 1]] <<- a
    }
  }
  add(take(n_users), "normal_user", function(ip) sim_normal_user(ip, sample(REAL_USERS, 1), days, start))
  add(take(n_offices), "office_nat", function(ip) sim_office_nat(ip, days, start))
  add(take(n_fumblers), "fumbling_user", function(ip) sim_fumbling_user(ip, sample(REAL_USERS, 1), start, days))
  add(take(n_key_jobs), "key_job", function(ip) sim_key_job(ip, "backup", days, start))
  add(take(n_broken), "broken_service", function(ip) sim_broken_service(ip, "monitor", start, days))
  add(take(n_lost), "lost_user", function(ip) sim_lost_user(ip, start, days))
  brute_ips <- take(n_brute)
  add(brute_ips[1], "brute_force", function(ip) sim_brute_force(ip, start, days, succeed = TRUE))
  add(brute_ips[-1], "brute_force", function(ip) sim_brute_force(ip, start, days))
  add(take(n_slow), "low_and_slow", function(ip) sim_low_and_slow(ip, start, days))
  add(take(n_spray), "password_spray", function(ip) sim_user_spray(ip, start, days))
  add(take(n_drive_by), "drive_by", function(ip) sim_drive_by(ip, start, days))

  attempts <- dplyr::bind_rows(actors)
  attempts <- attempts[attempts$time < start + days * 86400, ]
  attempts <- attempts[order(attempts$time), ]
  attempts$malicious <- !attempts$actor %in% BENIGN_ACTORS

  labels <- dplyr::distinct(attempts, ip, actor, malicious)
  list(attempts = attempts, labels = labels)
}

#' Turn simulated attempts into auth.log text, the way OpenSSH writes it.
format_auth_lines <- function(attempts, host = "web01", cron_start = NULL) {
  n <- nrow(attempts)
  pid <- 2000 + seq_len(n)
  port <- random_port(n)
  stamp <- syslog_stamp(attempts$time)
  prefix <- sprintf("%s %s sshd[%d]: ", stamp, host, pid)

  failed <- attempts$outcome == "failed"
  invalid <- failed & !attempts$valid_user

  main <- ifelse(
    failed,
    sprintf("Failed password for %s%s from %s port %d ssh2",
            ifelse(invalid, "invalid user ", ""), attempts$user, attempts$ip, port),
    ifelse(
      attempts$method == "publickey",
      sprintf("Accepted publickey for %s from %s port %d ssh2: ED25519 SHA256:%s",
              attempts$user, attempts$ip, port, "q3W9lZ0exampleKeyFingerprintOnly"),
      sprintf("Accepted password for %s from %s port %d ssh2",
              attempts$user, attempts$ip, port)
    )
  )
  # sshd logs "Invalid user" one line before the failed attempt
  inv_line <- sprintf("%sInvalid user %s from %s port %d", prefix, attempts$user, attempts$ip, port)
  lines <- paste0(prefix, main)
  order_key <- c(seq_len(n), which(invalid) - 0.5)
  all_lines <- c(lines, inv_line[invalid])[order(order_key)]

  # Hourly cron noise, which the parser has to skip
  if (!is.null(cron_start)) {
    hrs <- seq(cron_start, max(attempts$time), by = 3600)
    cron <- sprintf("%s %s CRON[%d]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
                    syslog_stamp(hrs), host, 9000 + seq_along(hrs))
    line_time <- c(attempts$time, attempts$time[invalid])[order(order_key)]
    return(c(all_lines, cron)[order(c(line_time, hrs))])
  }
  all_lines
}
