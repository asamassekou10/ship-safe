# Real apps

When Ship Safe says "critical", is it worth your time? This runs a full audit on
22 apps at pinned commits and compares every critical with a label someone wrote
after reading the code.

```bash
npm run benchmark:real-apps -- --clone   # fetch the apps, about 3 GB
npm run benchmark:real-apps              # compare with the labels
```

A label is one of:

- **real**: a weakness someone outside can use
- **look**: not proven, but a careful reviewer would want to see it
- **false**: wrong, or nothing to act on

A critical without a label fails the run, and so does a **real** one that is no
longer reported. The labels, each with a reason, are in
[`labels.json`](labels.json).

## Results for 12.0

| Apps | Criticals | Real | Worth a look | False |
| --- | ---: | ---: | ---: | ---: |
| 20 maintained apps | 2 | 0 | 1 | 1 |
| 2 apps built to be vulnerable | 22 | 10 | 10 | 2 |

These are the numbers after we learned from every one of these apps, so they
show the rules fit, not how they do on code they have not met.

## Results on apps the rules had not met

That question needs new apps each time. We picked five, pinned them in a commit,
ran the scanner once, and wrote down what it said before changing anything. Then
we fixed the causes and picked five more.

| Round | Commit with the pins | Criticals on first run | Real or worth a look |
| --- | --- | ---: | ---: |
| 1: uptime-kuma, LibreChat, Flowise, mealie, BookStack | `3b85395` | 22 | 0 |
| 2: actual, outline, healthchecks, wallabag, mem0 | `e14b15e` | 14 | 4 |
| 3: firefly-iii, wiki, documenso, saleor, khoj | `1233f68` | 1 | 0 |

For comparison, 11.4.0 reported 293 criticals on the round 1 apps.

We asked for 8 in 10 to be useful. **No round reached that.** What improved is how
often a critical is wrong at all: 22, then 14, then 1 across five apps. With so
few left on maintained apps, a percentage says little, so read the counts.

## What this does not show

- Whether these apps have holes we miss. Nobody has listed them. The vulnerable
  apps say something about that, and we missed several of their holes until we
  read them: values that are trimmed or decoded on the way, `shell=True` on its
  own line, quotes inside SQL strings, and PHP altogether.
- Much about findings below critical. The 20 maintained apps get 1,220 high
  findings. We drew 40 at random ([list](high-sample.json)) and read the reported line of each: 9 deserved a
  look, 31 did not, and none was a proven hole. Two cold reviews before the release
  found the same problem, and eight rules were narrowed because of them. Before
  that the count was 1,987.
- An outside opinion. The project wrote the labels itself. If you disagree with
  one, please open an issue.
- Dependency advisories. They change daily, so this runs with `--no-deps`.
