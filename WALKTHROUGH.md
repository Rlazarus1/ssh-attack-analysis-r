# Walkthrough

How the code fits together and why it's built this way, in the order the data flows through it. Read this before an interview and you should be able to explain every part.

## The big picture

```text
auth.log ──> parse.R ──> attempts table ──> features.R ──> one row per IP ──> rpart / randomForest
                              │                                    │
                              └──> rules.R (baseline) ─────────────┴──> evaluate.R ──> report/analysis.md
```

1. **Parse** the raw log into a table, one row per login attempt.
2. **Summarise** each source IP into behaviour features.
3. **Detect** with three methods: a fixed rule, a decision tree and a random forest.
4. **Score** each detector against the true labels on a week of data it hasn't seen.

Each step is a plain function that takes a data frame and returns a data frame, so every step can be tested on its own.

## R/parse.R

`parse_auth_log()` turns text into a tibble with regular expressions (via `stringr::str_match`).

- **The syslog prefix** (`Dec 10 02:14:05 web01 sshd[2073]: ...`) is matched first. Lines from other programs, like CRON, are dropped there.
- **The message** is then matched against two patterns: `Failed password for ...` and `Accepted password|publickey for ...`.

Design choices worth knowing:

- **Only Failed and Accepted lines count.** For a username that doesn't exist, sshd writes `Invalid user admin from ...` *and* `Failed password for invalid user admin ...` for one attempt. Counting both would double every number, so the "invalid user" flag is read from the Failed line instead.
- **Vectorised, not a loop.** `str_match` runs on the whole vector of lines at once. In R that is much faster than looping line by line.
- **Classic syslog has no year**, so the caller passes one in.
- **An empty result still has the right columns**, so code further down doesn't break on a quiet log.

## R/features.R

`ip_features()` groups attempts by IP with dplyr and works out 11 features. The idea behind them: describe *how* an IP behaves, not *how much* it did. Raw counts grow with how long the log is, so they'd teach the model the wrong thing.

The ones worth explaining:

- **`users_per_try`**: different usernames divided by attempts. Password spraying tries a new name nearly every time, so it's close to 1. A real user is close to 0.
- **`invalid_share`**: share of tries at accounts that don't exist on the server. Real users know their own username.
- **`log_gap`**: the typical (median) seconds between tries, on a log scale because it ranges from 1 second to a day.
- **`gap_cv`**: standard deviation of the gaps divided by their mean. A script on a timer is almost perfectly regular (near 0). This is what separates the broken monitoring script from a slow attacker, even though both fail every few minutes.
- **`max_fail_1min` and `max_fail_1hour`**: the most failures in any 60-second or 1-hour stretch.

### The sliding window (`max_in_window`)

"Most events in any 60 seconds" sounds like a loop inside a loop. Instead:

1. Sort the times.
2. For each event at time `t`, `findInterval(t + 60, times)` gives the position of the last event at or before `t + 60`.
3. That position minus the event's own position, plus one, is how many events fall in its window.
4. The largest of those is the answer.

`findInterval` is a binary search, so this is fast even for thousands of events. The rule in `rules.R` reuses the same function, so the rule and the feature can never disagree.

## R/rules.R

The baseline: flag an IP when it has at least 5 failures in any 60 seconds. That is roughly what fail2ban does by default. It's here to answer "is a model even worth it?"

## R/simulate.R

Real logs don't come with labels, and you can't measure a detector without knowing the right answer. So the simulator writes a week of logs where every IP's role is known.

It's deliberately awkward, because an easy dataset proves nothing:

| Harmless | Why it's tricky |
|---|---|
| `normal_user` | Some work late, so "logs in at night" isn't proof of anything |
| `office_nat` | Several staff behind one router share an IP, so one IP shows several usernames |
| `fumbling_user` | 6-9 quick failures after a password change: looks like brute force |
| `broken_service` | Fails every few minutes for days: looks like a slow attacker |
| `lost_user` | 2-4 failures then gone: looks like a scanner |
| `key_job` | Logs in every hour, around the clock |

| Attacker | Behaviour |
|---|---|
| `brute_force` | 80-400 guesses, 1-3 seconds apart (one of them gets in) |
| `low_and_slow` | One guess every 5-40 minutes, built to stay under rate limits |
| `password_spray` | A new username almost every try, 10-60 seconds apart |
| `drive_by` | 1-5 guesses, then moves on |

`format_auth_lines()` writes them out exactly as OpenSSH does, including the extra `Invalid user` line and hourly CRON noise, so the parser is tested on realistic text. `set.seed()` makes every run produce the same data.

## report/analysis.Rmd

R Markdown mixes text and R code. `rmarkdown::render()` runs the code and writes `analysis.md` with the tables and charts in it. The `github_document` output format makes a Markdown file that GitHub displays like a web page.

The modelling part:

- **Train/test split by week.** The models learn from week 1 and are scored only on week 2. Splitting by time, not at random, is closer to real use: you train on the past and run on the future.
- **Decision tree (`rpart`).** Readable. Its printed splits show which features matter, for example "if more than 20% of tries are at accounts that don't exist, it's an attacker".
- **Random forest (`randomForest`).** 500 trees, each on a random sample of the data and features, voting together. More stable than one tree. `importance()` shows which features it leans on by shuffling each one and measuring how much accuracy drops.
- **Precision and recall.** Precision is "of the IPs we flagged, how many were attackers" (low precision means locking out staff). Recall is "of the attackers, how many did we catch". F1 balances the two.

## tests/

18 `testthat` tests, run with `Rscript tests/run_tests.R`. They check:

- the parser on hand-written lines, including junk lines and the Invalid user double line
- the sliding window, including an event exactly on the edge of the window
- the features on small hand-built examples where the right answer is known
- that the rule fires at 5 failures and not at 4
- that the simulator is reproducible, and that its output parses back to exactly what it generated

## Questions you might get in an interview

- **"Why not just use fail2ban?"** It's the rule in this project, and the results show its blind spots: slow attackers and sprayers stay under its threshold, and it blocks real users who mistype.
- **"Your scores are very high. Is that realistic?"** No, and the report says so. The data is simulated. On a real server the model would need retraining and would score lower. The point is the method and the comparison.
- **"How would you deploy this?"** Run the parser and features every few minutes on new log lines, score IPs with the saved model, and feed high scores into a firewall block list, with an allowlist for the office IPs.
- **"What can't it catch?"** An attacker who tries once or twice per IP across many IPs. That needs grouping by network or timing, or simply turning off password logins.

## Ideas for next steps

1. Run it on a real `auth.log` from a VPS or a honeypot and compare.
2. Group IPs by /24 network to catch attackers who spread across many addresses.
3. Add firewall and web server logs (the Python [log-attack-detector](https://github.com/Rlazarus1/log-attack-detector) already parses them).
4. Turn the report into a Shiny dashboard that updates as new logs arrive.
5. Save the trained forest with `saveRDS()` and write a small script that scores a new log file.
