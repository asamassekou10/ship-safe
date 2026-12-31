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
longer reported as critical or high. The labels, each with a reason, are in
[`labels.json`](labels.json).

## Results for 12.0

| Apps | Criticals | Real | Worth a look | False |
| --- | ---: | ---: | ---: | ---: |
| 20 maintained apps | 1 | 0 | 0 | 1 |
| 2 apps built to be vulnerable | 24 | 12 | 10 | 2 |

Only rules that have been right before may be critical now. That lowered three real
holes in the vulnerable apps to high: two server-side requests and one file path.
They are under `labelledHigh` in [`results.json`](results.json), and the run fails
if one of them disappears.

These are the numbers after we learned from every one of these apps, so they
show the rules fit, not how they do on code they have not met.

## Results on apps the rules had not met

That question needs new apps each time. We picked five, pinned them in a commit,
ran the scanner once, and wrote down what it said before changing anything. Then
we fixed the causes and picked five more.

| Round | Commit with the pins | Criticals on first run | Real or worth a look |
| --- | --- | ---: | ---: |
| 1: uptime-kuma, LibreChat, Flowise, mealie, BookStack | `3b85395` | 22 | 1 |
| 2: actual, outline, healthchecks, wallabag, mem0 | `e14b15e` | 14 | 4 |
| 3: firefly-iii, wiki, documenso, saleor, khoj | `1233f68` | 1 | 0 |

For comparison, 11.4.0 reported 293 criticals on the round 1 apps.

These 37 were judged while we fixed them, and only the ones that are still
reported have a label in the repository. The rest are a count, not a list you can
check. (Round 1 first said 0. One of the 22, an open CORS setting in uptime-kuma, is now
labelled "look".)

After we limited which rules may be critical, we ran it once on ten more apps:
panel, hoppscotch, zigbee2mqtt, shiori, snipe-it, dockge, InvoiceShelf, docs, cachet
and grist-core. It raised 2 criticals. One is worth a look: a sort column in snipe-it
that is checked in a way we do not follow. One is wrong: the placeholder of a key
field in hoppscotch. We changed nothing after that run. These apps are not pinned
here, and we did not look for holes it missed.

We asked for 8 in 10 to be useful. **No round reached that.** What improved is how
often a critical is wrong at all: 22, then 14, then 1 across five apps. With so
few left on maintained apps, a percentage says little, so read the counts.

## What this does not show

- Whether these apps have holes we miss. Nobody has listed them. The vulnerable
  apps say something about that, and we missed several of their holes until we
  read them: values that are trimmed or decoded on the way, `shell=True` on its
  own line, quotes inside SQL strings, and PHP altogether.
- Much about findings below critical. The 20 maintained apps get 309 high
  findings, down from 1,987 before three cold reviews made us narrow the rules. We
  read 40 of them, picked by a hash of each finding so that nobody chooses
  ([list with reasons](high-sample.json), [script](sample.mjs)): 5 deserved a look,
  35 did not, and none was a proven hole.
- An outside opinion. The project wrote the labels itself. If you disagree with
  one, please open an issue.
- Dependency advisories. They change daily, so this runs with `--no-deps`.
