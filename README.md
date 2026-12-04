# SentinelShield

SentinelShield is a classroom web request inspector and security dashboard. It runs with Python 3.10+ and the standard library.

```sh
python3 app.py
```

Open the app on port 3000. Set `PORT` to change the listening port or `SENTINEL_DB` to choose the SQLite file. The default database is `events.sqlite3` alongside the app.

- **Overview** shows request and alert counts, hourly activity, categories, and repeated source IPs.
- **Event log** supports source and decision filters, per-event details, and a full CSV export. CSV timestamps are Unix seconds.
- **Detection rules** describes the signatures and rate-limit threshold.
- **Request lab** records simulated signature matches and evaluates traffic bursts through the same decision and logging pipeline.
- **Practical guide** provides the experiment procedure and a browser-local notes editor with a text download.

## Project submission

- [Detailed project report](docs/sentinelshield-detailed-report.pdf)
- [GitHub Pages demo](https://vjdino4.github.io/sentinelshield/)

GitHub Pages runs the dashboard and classroom request lab in the browser and stores demo events locally. Run the Python service for live HTTP inspection and SQLite logging.

## HTTP inspection

```sh
curl 'http://localhost:3000/inspect?item=notebook'
```

The `/inspect` route and its subpaths inspect the request target, headers, and body. The inspector compares signatures against the original text and up to two URL-decoded forms. The HTTP route returns 200 for an allowed request, 403 for a matched signature, and 429 when the source exceeds eight attempts in a rolling 60-second window. The rate limit uses the socket peer address, which may be shared behind a proxy. The log stores decision metadata, source IP, and path. It omits request headers, bodies, and query strings.

The dashboard starts with labeled synthetic demo activity. Use the source filter to review demo, lab, or HTTP events individually. Preset signature scenarios exercise the decision and logging workflow. Measure signature accuracy using independently labeled observations from the HTTP inspector.

This project is a teaching simulator. The built-in HTTP service returns inspection decisions directly and has no upstream application forwarding.
