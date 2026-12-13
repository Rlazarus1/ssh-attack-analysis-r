# The classic rule most tools ship with (fail2ban's default is close to this):
# "ban an IP after N failed logins within T seconds".

#' Flag IPs with at least `threshold` failures inside any `window` seconds.
#'
#' @return tibble with ip and rule_flag (TRUE/FALSE) for every IP in `events`
rule_bruteforce <- function(events, threshold = 5, window = 60) {
  events |>
    dplyr::group_by(ip) |>
    dplyr::summarise(
      busiest = max_in_window(time[outcome == "failed"], window),
      .groups = "drop"
    ) |>
    dplyr::mutate(rule_flag = busiest >= threshold) |>
    dplyr::select(ip, rule_flag)
}
