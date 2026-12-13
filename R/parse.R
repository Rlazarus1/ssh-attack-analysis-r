# Parse an OpenSSH auth.log into a tidy table of login attempts.

SYSLOG_RE <- "^([A-Z][a-z]{2})\\s+(\\d{1,2}) (\\d{2}:\\d{2}:\\d{2}) (\\S+) sshd\\[(\\d+)\\]: (.*)$"
FAILED_RE <- "^Failed (password|publickey) for (invalid user )?(\\S+) from (\\S+) port (\\d+)"
ACCEPTED_RE <- "^Accepted (password|publickey) for (\\S+) from (\\S+) port (\\d+)"

#' Read auth.log lines and return one row per login attempt.
#'
#' Only "Failed ..." and "Accepted ..." lines are kept. sshd also writes an
#' "Invalid user X from ..." line for the same attempt, so counting it as well
#' would double every number; we read the "invalid user" flag from the Failed
#' line instead.
#'
#' @param x a file path, or a character vector of log lines
#' @param year classic syslog lines carry no year, so we supply one
#' @return a tibble: time, host, pid, outcome, method, user, invalid_user, ip, port
parse_auth_log <- function(x, year = 2026) {
  lines <- if (length(x) == 1 && file.exists(x)) readLines(x, warn = FALSE) else x

  head <- stringr::str_match(lines, SYSLOG_RE)
  keep <- !is.na(head[, 1])
  head <- head[keep, , drop = FALSE]
  msg <- head[, 7]

  failed <- stringr::str_match(msg, FAILED_RE)
  accepted <- stringr::str_match(msg, ACCEPTED_RE)
  is_failed <- !is.na(failed[, 1])
  is_accepted <- !is.na(accepted[, 1])
  use <- is_failed | is_accepted

  if (!any(use)) {
    return(tibble::tibble(
      time = as.POSIXct(character(), tz = "UTC"), host = character(), pid = integer(),
      outcome = character(), method = character(), user = character(),
      invalid_user = logical(), ip = character(), port = integer()
    ))
  }

  month <- match(head[, 2], month.abb)
  stamp <- sprintf("%d-%02d-%02d %s", year, month, as.integer(head[, 3]), head[, 4])

  out <- tibble::tibble(
    time = as.POSIXct(stamp, format = "%Y-%m-%d %H:%M:%S", tz = "UTC"),
    host = head[, 5],
    pid = as.integer(head[, 6]),
    outcome = ifelse(is_failed, "failed", "accepted"),
    method = ifelse(is_failed, failed[, 2], accepted[, 2]),
    user = ifelse(is_failed, failed[, 4], accepted[, 3]),
    invalid_user = is_failed & !is.na(failed[, 3]),
    ip = ifelse(is_failed, failed[, 5], accepted[, 4]),
    port = as.integer(ifelse(is_failed, failed[, 6], accepted[, 5]))
  )[use, ]

  dplyr::arrange(out, time)
}
