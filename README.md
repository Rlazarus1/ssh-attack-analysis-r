# SSH Attack Analysis in R

An R project that reads OpenSSH `auth.log` files, finds which IP addresses are attacking the server, and measures how well different detectors do it.

It compares the rule most tools use ("block after 5 failed logins in 60 seconds") with a decision tree and a random forest trained on how each IP behaves. The full write-up, with charts, is in **[report/analysis.md](report/analysis.md)**.

## Results

Tested on a week of logs the models never saw (74 IPs, 28 of them attackers):

| Detector | Attackers caught | Harmless IPs flagged | Precision | Recall | F1 |
|---|---|---|---|---|---|
| 5 failures in 60 s rule | 9 of 28 | 3 of 46 | 75% | 32% | 0.45 |
| Decision tree | 28 of 28 | 1 of 46 | 97% | 100% | 0.98 |
| Random forest | 28 of 28 | 1 of 46 | 97% | 100% | 0.98 |

What that means:

- The rate-limit rule only catches loud brute force. It misses every **low-and-slow** attacker (one guess every few minutes for days) and every **password sprayer**, and it locks out staff who mistype a changed password a few times.
- Looking at *behaviour* catches those attackers too: how regular the timing is, how many different usernames an IP tries, and how many of those accounts don't exist.
- The one remaining mistake is an IP with only two failed logins. Two lines of log can't tell a scanner from a person on the wrong server, which is why key-only SSH logins matter more than any detector.

![Each dot is one IP](report/figures/behaviour-1.png)

## What's in it

| Path | What it does |
|---|---|
| `R/parse.R` | Parses `auth.log` into a tidy table with regular expressions (one row per login attempt) |
| `R/features.R` | Builds 11 behaviour features per IP, including a sliding-window failure count |
| `R/rules.R` | The "5 failures in 60 seconds" baseline rule |
| `R/evaluate.R` | Precision, recall and F1 against the known labels |
| `R/simulate.R` | Generates realistic labelled logs: 6 kinds of harmless traffic and 4 kinds of attack |
| `report/analysis.Rmd` | The analysis: charts (ggplot2), the rule, a decision tree (rpart) and a random forest (randomForest) |
| `report/analysis.md` | The rendered report, readable on GitHub |
| `tests/testthat/` | 18 tests for the parser, features, rule, scoring and simulator |
| `data/` | Two weeks of sample logs and their labels |

## Running it

Needs R 4.1 or newer (the code uses the native `|>` pipe). RStudio users can open `ssh-attack-analysis-r.Rproj`.

```bash
git clone https://github.com/Rlazarus1/ssh-attack-analysis-r.git
cd ssh-attack-analysis-r
Rscript install.R                 # installs the packages, once
Rscript tests/run_tests.R         # runs the tests
Rscript scripts/run_analysis.R    # rebuilds report/analysis.md and the charts
```

To make fresh sample logs, run `Rscript scripts/generate_data.R` (it uses fixed seeds, so the output is the same each time unless you change them).

### Using it on a real log

```r
source("R/load.R")
events <- parse_auth_log("/var/log/auth.log", year = 2026)
features <- ip_features(events)
rule_bruteforce(events)            # which IPs the classic rule would block
```

Classic syslog lines don't record the year, which is why `year` is passed in.

## About the data

Real server logs don't come labelled with who is an attacker, so the sample data is simulated by `R/simulate.R` in the exact format OpenSSH writes. The simulation includes the awkward cases on purpose: staff working at night, an office router where several people share one IP, a monitoring script with an expired password that fails every few minutes, and people who give up after a few tries.

All IP addresses are from the ranges reserved for documentation (RFC 5737) or private networks, so none belong to anyone.

Because the data is simulated, the scores above are higher than they would be on a real server. See the Limits section of the report.

## Related

[log-attack-detector](https://github.com/Rlazarus1/log-attack-detector) is a Python command-line tool that flags these attacks with rules in real time. This project is the analysis side: it measures where rules like those fall short.

## License

MIT, see [LICENSE](LICENSE).
