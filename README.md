# Beacon Finder

Malware often calls home on a timer. People don't browse that way. This finds the connections in a network log that repeat like clockwork, using nothing but their timing.

**Live demo:** https://yashwanthgowdanm.github.io/c2c-emulator/

## How it works

Connections are grouped by source and destination, and each pair gets a score from 0 to 1:

| Sign of a timer | Weight | What it measures |
|---|---|---|
| Steady gaps | 50% | How close each gap is to the typical gap |
| Never stops | 30% | Whether connections continue through the whole capture |
| Even spread | 20% | Whether gaps run short as often as long |

Pairs scoring 0.7 or more are worth checking, unless you mark the destination as a known service, such as time sync.

## Results on made-up networks

| 100 networks each | Beacon found | False alarms |
|---|---|---|
| No malware | none present | 0 |
| Exact timing | 100 | 0 |
| Gaps varied by up to 20% | 100 | 0 |
| Gaps varied by up to 50% | 100 | 0 |

Real networks are messier than this. Slow beacons with few connections, or very irregular ones, can be missed.

## Use it on a log

**In the browser:** open a CSV with `time, src, dst`, or a Zeek `conn.log`. It stays on your device.

**On the command line:** Python 3.9 or later, nothing to install.

```bash
python beacon_finder.py examples/connections.csv --known time.example --known updates.example
```

Tests run on every push, including one that checks the Python tool and the website agree.

## What changed from the first version

The first version is kept in `original/` with its paper. It mixed all traffic into one stream, split the gaps into two groups with an Isolation Forest, and called the steadier group malware. One group is always steadier, so it reported malware even with none present: in 100 of 100 simulated clean captures. Scoring each pair separately fixes that.

`js/engine.js` still includes an Isolation Forest for comparison. It ranked these beacons just as well, but it gives no clear cut-off for a clean network.

This version creates no network traffic. After changing files, bump `VERSION` in `sw.js`.
