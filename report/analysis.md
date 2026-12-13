Who is attacking my SSH server?
================
Amit Lazarus

- [The question](#the-question)
- [The data](#the-data)
- [What the attacks look like](#what-the-attacks-look-like)
- [Baseline: the 5-in-60-seconds
  rule](#baseline-the-5-in-60-seconds-rule)
- [A model that looks at behaviour](#a-model-that-looks-at-behaviour)
  - [A single decision tree](#a-single-decision-tree)
  - [Random forest](#random-forest)
- [Results on the test week](#results-on-the-test-week)
  - [What the forest still gets
    wrong](#what-the-forest-still-gets-wrong)
- [Takeaways](#takeaways)
- [Limits](#limits)

## The question

Every server with SSH open to the internet gets a stream of failed
logins. Most tools decide who is an attacker with one rule: **5 failed
logins within 60 seconds**. This report asks how well that rule works,
which attackers it misses, which real users it blocks by mistake, and
whether a model trained on how each IP behaves does better.

## The data

Two weeks of simulated `auth.log` from one server, in the exact format
OpenSSH writes. Real logs don’t say who is an attacker, so the data
comes from `R/simulate.R`, which mixes real users with four kinds of
attacker and keeps a label for every IP. Week 1 is used to build the
model, week 2 only to test it.

| Week            | Login attempts | Failed | Source IPs | Malicious IPs |
|:----------------|---------------:|-------:|-----------:|--------------:|
| Train (Dec 1-7) |           3368 |   2365 |         74 |            28 |
| Test (Dec 8-14) |           3633 |   2628 |         74 |            28 |

The actors, and how many IPs of each the training week has:

| Type     | Actor          | IPs | Description                                                            |
|:---------|:---------------|----:|:-----------------------------------------------------------------------|
| Attacker | drive_by       |  12 | Internet scanner: 1-5 guesses at common accounts, then gone            |
| Attacker | brute_force    |   6 | Hundreds of guesses, 1-3 seconds apart                                 |
| Attacker | low_and_slow   |   5 | One guess every 5-40 minutes for days, to stay under rate limits       |
| Attacker | password_spray |   5 | A different username almost every try, 10-60 seconds apart             |
| Harmless | normal_user    |  30 | Staff logging in during the day, sometimes at night, with the odd typo |
| Harmless | lost_user      |   6 | Someone who tried 2-4 times, failed and gave up                        |
| Harmless | fumbling_user  |   3 | Staff who forgot a changed password: 6-9 quick failures, then success  |
| Harmless | office_nat     |   3 | Office router: several staff share one public IP                       |
| Harmless | broken_service |   2 | Monitoring script with an expired password, retrying on a timer        |
| Harmless | key_job        |   2 | Backup job that logs in with an SSH key every hour                     |

## What the attacks look like

![](figures/timeline-1.png)<!-- -->

Brute force shows up as tall spikes. The slow attackers are the low red
layer that never stops, which is easy to miss next to the spikes. The
harmless panel has its own failures too: typos, and a monitoring script
with an expired password that fails every few minutes for days.

![](figures/usernames-1.png)<!-- -->

`root` takes most of the guesses, which is why `PermitRootLogin no` in
`sshd_config` is one of the first things to set on a new server.

![](figures/behaviour-1.png)<!-- -->

Attackers spread out along the speed axis. Brute force sits top left
(many, fast), low-and-slow sits far right (patient). Drive-by scanners
and lost users sit together bottom left, which hints at where any
detector will struggle.

## Baseline: the 5-in-60-seconds rule

| Actor          | IPs | Flagged | Caught or wrongly flagged |
|:---------------|----:|--------:|:--------------------------|
| brute_force    |   6 |       6 | 100%                      |
| drive_by       |  12 |       3 | 25%                       |
| low_and_slow   |   5 |       0 | 0%                        |
| password_spray |   5 |       0 | 0%                        |
| broken_service |   2 |       0 | 0 wrongly flagged         |
| fumbling_user  |   3 |       3 | 3 wrongly flagged         |
| key_job        |   2 |       0 | 0 wrongly flagged         |
| lost_user      |   6 |       0 | 0 wrongly flagged         |
| normal_user    |  30 |       0 | 0 wrongly flagged         |
| office_nat     |   3 |       0 | 0 wrongly flagged         |

On the test week the rule catches **32%** of attacking IPs. It is good
at brute force and nothing else: low-and-slow and spraying stay under 5
per minute by design. It also flags every staff member who fumbled a
password, so those people would be locked out.

## A model that looks at behaviour

For each IP, `R/features.R` works out how it behaves rather than how
much it did:

| Feature        | Meaning                                              |
|:---------------|:-----------------------------------------------------|
| fail_ratio     | Share of tries that failed                           |
| users_per_try  | Different usernames per try (spraying is close to 1) |
| invalid_share  | Share of tries at usernames that don’t exist         |
| root_share     | Share of tries at root                               |
| pubkey_share   | Share of logins with an SSH key                      |
| log_gap        | log10 of the typical seconds between tries           |
| gap_cv         | How regular the timing is (a timer is near 0)        |
| max_fail_1min  | Most failures inside any 60 seconds                  |
| max_fail_1hour | Most failures inside any hour                        |
| night_share    | Share of tries between 00:30 and 08:30 India time    |
| distinct_users | Number of different usernames tried                  |

### A single decision tree

A tree is easy to read, so it shows what the data says before trusting a
bigger model.

    n= 74 

    node), split, n, loss, yval, (yprob)
          * denotes terminal node

    1) root 74 28 harmless (0.378 0.622)  
      2) invalid_share>=0.2 24  1 attacker (0.958 0.042) *
      3) invalid_share< 0.2 50  5 harmless (0.100 0.900)  
        6) root_share>=0.5 4  0 attacker (1.000 0.000) *
        7) root_share< 0.5 46  1 harmless (0.022 0.978) *

### Random forest

500 trees, each grown on a random sample of IPs and features, voting
together. The forest is checked only on the test week, which it never
saw.

![](figures/importance-1.png)<!-- -->

## Results on the test week

| Detector                | Attackers caught | Harmless IPs flagged | Precision | Recall |   F1 |
|:------------------------|:-----------------|:---------------------|:----------|:-------|-----:|
| 5 failures in 60 s rule | 9 of 28          | 3 of 46              | 75%       | 32%    | 0.45 |
| Decision tree           | 28 of 28         | 1 of 46              | 97%       | 100%   | 0.98 |
| Random forest           | 28 of 28         | 1 of 46              | 97%       | 100%   | 0.98 |

IPs flagged, by actor. For attackers higher is better, for harmless
actors 0 is best.

| Actor          | IPs | Rule | Tree | Forest |
|:---------------|----:|-----:|-----:|-------:|
| brute_force    |   6 |    6 |    6 |      6 |
| drive_by       |  12 |    3 |   12 |     12 |
| low_and_slow   |   5 |    0 |    5 |      5 |
| password_spray |   5 |    0 |    5 |      5 |
| broken_service |   2 |    0 |    0 |      0 |
| fumbling_user  |   3 |    3 |    0 |      0 |
| key_job        |   2 |    0 |    0 |      0 |
| lost_user      |   6 |    0 |    1 |      1 |
| normal_user    |  30 |    0 |    0 |      0 |
| office_nat     |   3 |    0 |    0 |      0 |

### What the forest still gets wrong

| Mistake             | IP          | Actor     | Attempts | Usernames | Root share | Attacker probability |
|:--------------------|:------------|:----------|---------:|----------:|-----------:|---------------------:|
| Harmless IP flagged | 10.20.1.132 | lost_user |        2 |         1 |          1 |                 0.67 |

Every mistake here is an IP with only 2 tries (lost_user).

A drive-by scanner that tries `root` twice and a person who tries the
wrong server twice leave almost the same two log lines, so no detector
can separate them reliably, and blocking every such IP would lock out
staff. The real fix is a stronger server rather than a smarter model:
with key-only logins (`PasswordAuthentication no`) these guesses can’t
succeed, whoever sends them.

## Takeaways

- The common rate-limit rule only catches loud brute force. On this data
  it misses every low-and-slow and spraying attacker and blocks staff
  who mistype a password a few times.
- Looking at behaviour (timing regularity, usernames per try, share of
  non-existent users) catches the slow and spraying attackers as well,
  while leaving the fumbling users and the broken monitoring script
  alone.
- Attackers that try once can’t be judged from one log line. That is a
  job for server settings, not detection.

## Limits

- The data is simulated. The patterns are based on how these attacks
  behave in real logs, but a real server will have messier traffic, and
  the model would need retraining on it.
- Labels are per IP. Real attackers rotate IPs, so a real system would
  also group IPs by network or by timing.
- Only `sshd` lines are used. Firewall and web server logs would add
  context.

The full list of test-week IPs with their scores is saved to
`report/flagged_ips_test_week.csv`.
