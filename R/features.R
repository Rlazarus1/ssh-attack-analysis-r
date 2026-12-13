# Turn login attempts into one row of behaviour features per source IP.

#' Most events from one source inside any `window`-second stretch.
#'
#' For each event, count how many events fall in [t, t + window]; the largest
#' count is the busiest stretch. `findInterval` does this in one pass over the
#' sorted times instead of a loop inside a loop.
max_in_window <- function(times, window = 60) {
  if (length(times) == 0) return(0L)
  t <- sort(as.numeric(times))
  as.integer(max(findInterval(t + window, t) - seq_along(t) + 1))
}

#' Coefficient of variation of the gaps between tries (sd / mean).
#' Scripts on a timer score near 0; people and most attack tools don't.
gap_variation <- function(times) {
  if (length(times) < 3) return(1)
  g <- diff(sort(as.numeric(times)))
  if (mean(g) == 0) return(0)
  stats::sd(g) / mean(g)
}

#' Per-IP features used by the models.
#'
#' @param events output of parse_auth_log()
#' @return tibble, one row per ip
ip_features <- function(events) {
  events |>
    dplyr::group_by(ip) |>
    dplyr::arrange(time, .by_group = TRUE) |>
    dplyr::summarise(
      attempts       = dplyr::n(),
      failures       = sum(outcome == "failed"),
      successes      = sum(outcome == "accepted"),
      fail_ratio     = failures / attempts,
      distinct_users = dplyr::n_distinct(user),
      users_per_try  = distinct_users / attempts,
      invalid_share  = mean(invalid_user),
      root_share     = mean(user == "root"),
      pubkey_share   = mean(method == "publickey"),
      # Typical pause between two tries from this IP; one-off visitors get a day
      median_gap_s   = if (dplyr::n() > 1) stats::median(diff(as.numeric(time))) else 86400,
      log_gap        = log10(median_gap_s + 1),
      # How regular the timing is: near 0 for a timer, higher for people
      gap_cv         = gap_variation(time),
      span_hours     = as.numeric(difftime(max(time), min(time), units = "hours")),
      max_fail_1min  = max_in_window(time[outcome == "failed"], 60),
      max_fail_1hour = max_in_window(time[outcome == "failed"], 3600),
      # 19:00-03:00 UTC is 00:30-08:30 in India, where the real users are
      night_share    = mean(as.integer(format(time, "%H", tz = "UTC")) >= 19 |
                              as.integer(format(time, "%H", tz = "UTC")) < 3),
      first_seen     = min(time),
      last_seen      = max(time),
      .groups = "drop"
    )
}

# Columns the models are allowed to learn from. Counts that grow with how long
# the log is (attempts, failures) are left out on purpose: the model should
# learn *how* an IP behaves, not how much log we happened to collect.
MODEL_FEATURES <- c(
  "fail_ratio", "users_per_try", "invalid_share", "root_share", "pubkey_share",
  "log_gap", "gap_cv", "max_fail_1min", "max_fail_1hour", "night_share", "distinct_users"
)
