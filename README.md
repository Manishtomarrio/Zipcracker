# ZipCrack — ZIP Password Audit Console

A self-hosted **web application** that recovers the password of a ZIP archive by
brute force, driven by a password list. Drop an archive into the browser, pick a
word list, and watch the scan run in real time.

> **Use it only on archives you own or are explicitly authorised to test.**
> Password cracking is a dual-use capability; recovering a password from an
> archive you are not authorised to open is illegal in most jurisdictions.

![ZipCrack dashboard](docs/05-scan-running.png)

---

## Highlights

| | |
|---|---|
| **Zero dependencies** | The server runs on the Python standard library alone — no Flask, no pip, no supply chain. |
| **Fast candidate filter** | Traditional ZIP encryption is attacked at the 12-byte encryption header instead of decompressing the whole entry — roughly two orders of magnitude faster than the naive approach. |
| **Real parallelism** | The candidate space is split across worker *processes* (threads would be GIL bound); word lists are split by byte range so every line is tried exactly once. |
| **Both encryption schemes** | Legacy PKWARE *ZipCrypto* and WinZip **AES-128/192/256** (7-Zip, WinZip, AES-256 options in modern archivers). |
| **Live dashboard** | Progress bar, attempts/second, ETA, the candidate currently being tested, stop button, and a one-click download of the decrypted archive. |
| **Many candidate sources** | Bundled word lists, your own uploaded list, a numeric range, plus case and common-suffix mutations. |
| **Also a CLI** | `python3 -m zipcrack.cli archive.zip -w words.txt` for headless servers. |

---

## Quick start

```bash
cd zipcrack
python3 app.py                      # http://127.0.0.1:8080/
python3 app.py --host 0.0.0.0 --port 9000 --open
```

Python **3.8+** is required. Nothing else — the whole application is standard
library code.

WinZip AES archives need one optional extra:

```bash
pip install cryptography             # only required for AES-128/192/256
```

The dashboard header shows which backends are active (`aes cryptography`,
`aes unavailable`, …).

### Command line

```bash
python3 -m zipcrack.cli protected.zip -w words.txt          # own word list
python3 -m zipcrack.cli protected.zip --builtin common       # bundled list
python3 -m zipcrack.cli protected.zip --numeric 0-9999       # numeric range
python3 -m zipcrack.cli protected.zip -w w.txt --json        # machine readable
```

---

## Using the dashboard

1. **Drop the `.zip`** onto the target area (or click to browse).
2. **Choose a source**:
   * *Built-in list* — `common`, `common+wifi`, `names`;
   * *Upload list* — any UTF-8 text file, one candidate per line;
   * *Numeric range* — e.g. `0` → `9999`, zero padded to the width of the
     upper bound.
3. **Mutations** (optional) — try lower/upper/capitalised forms, optionally
   with common suffixes (`123`, `2024`, `!`, …).
4. **Workers** — number of parallel processes (defaults to the core count).
5. **Start scan** — the card shows live progress, speed, ETA and the candidate
   currently under test. **Stop** ends a scan at any time.

When the password is found it is displayed with a *Copy* button, and
*Download decrypted* returns a plain ZIP containing the decrypted members.

---

## How the engine works

### Traditional encryption (PKWARE / ZipCrypto)

A ZipCrypto entry starts with a 12-byte random *encryption header*. The last
byte of that header encodes a check value, so a candidate can be validated by
decrypting **only those 12 bytes** instead of the whole entry:

* with a data descriptor (general purpose bit 3) it is the high byte of the
  MS-DOS modification time — what Info-ZIP and CPython produce;
* otherwise it is the high byte of the CRC-32.

`zipcrack/zipcrypto.py` implements the keystream from scratch and the test
suite asserts it is **byte identical to CPython's `zipfile._ZipDecrypter`**.
All three check-byte conventions in the wild are accepted, and the canonical
one is tried first.

Because the header check is only one byte wide it produces false positives
roughly once every 256 candidates. Every hit is therefore confirmed by a full
decryption with CRC validation — a reported password is always verified
against real archive content.

### WinZip AES (method 99)

AES entries keep the salt and a two byte *password verification* value in the
clear, so a candidate is tested with a single PBKDF2-HMAC-SHA1 derivation and
no AES decryption at all. A hit is confirmed against the HMAC-SHA1
authentication code, which is exact.

Two CTR counter conventions exist in the wild (a little endian 32-bit counter
starting at 1 and a big endian 128-bit counter starting at 0); both are
implemented and the correct one is detected through the authentication code.

> **AE-1 caveat:** WinZip AES *AE-1* archives keep the salt inside the
> encrypted stream, so the key cannot be derived from a candidate password.
> Such archives cannot be attacked by guessing and are reported as
> unsupported.

### Parallelism

The inner loop is pure Python, so the GIL would serialise threads. The engine
uses `multiprocessing` with the `fork` start method instead: the candidate
space is partitioned, and word lists are split **by byte range**. Each worker
seeks to the start of its range and only discards a line when the boundary
actually cut one in half, so every line is tried exactly once. Progress is
shared through shared-memory counters, and the stop flag is an inter-process
event.

Measured on a 2-core container: **~14,000 candidates/second** (ZipCrypto).

---

## HTTP API

All endpoints return JSON.

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Status, version, core count, active AES backend |
| `GET` | `/api/wordlists` | The bundled word lists with their sizes |
| `POST` | `/api/scans` | Start a scan (multipart) |
| `GET` | `/api/scans` | List all scans |
| `GET` | `/api/scans/<id>` | Live status of one scan |
| `GET` | `/api/scans/<id>/entries` | Members of the archive with their encryption |
| `POST` | `/api/scans/<id>/stop` | Stop a running scan |
| `GET` | `/api/scans/<id>/download` | Download the decrypted archive |
| `DELETE` | `/api/scans/<id>` | Stop and delete a scan and its data |

`POST /api/scans` accepts:

| Field | Type | Description |
|---|---|---|
| `archive` | file | the `.zip` to attack (required) |
| `source` | text | `builtin`, `upload` or `numeric` |
| `builtin` | text | name of a bundled list (when `source=builtin`) |
| `wordlist` | file | word list (when `source=upload`) |
| `numeric_start` / `numeric_end` | text | range (when `source=numeric`) |
| `variants` | text | `none`, `case` or `case+suffix` |
| `workers` | text | number of parallel processes |

```bash
curl -X POST http://127.0.0.1:8080/api/scans \
     -F archive=@protected.zip \
     -F source=upload -F wordlist=@words.txt \
     -F workers=4 -F variants=case
```

---

## Project layout

```
zipcrack/
├── app.py                  entry point (HTTP server)
├── zipcrack/
│   ├── api.py              JSON API endpoints
│   ├── archive.py          archive inspection, verification, extraction
│   ├── cli.py              command line interface
│   ├── engine.py           multi-process scanning engine
│   ├── server.py           stdlib HTTP layer, router, multipart parser
│   ├── winzip_aes.py       WinZip AES-128/192/256 support
│   ├── wordlists.py        candidate sources and parallel splitting
│   └── zipcrypto.py        PKWARE keystream and header check
├── web/                    dashboard (plain HTML/CSS/JS, no build step)
├── wordlists/              bundled word lists
├── tests/                  61 unit and end-to-end tests
└── docs/                   screenshots
```

## Tests

```bash
python3 -m unittest discover -s tests -t . -v
```

The suite covers the keystream (including equivalence with CPython), the
check-byte conventions, archive inspection, WinZip AES for all three key
sizes, the parallel word-list split, the engine, the multipart parser and a
full end-to-end HTTP run (upload → crack → download). Archives produced by the
Info-ZIP `zip` tool are used as an independent reference where available.

## Limitations

* Only the password can be recovered — the archive contents stay encrypted.
* ZIP is a weak format by design: the key space is limited to what the word
  list contains. A long, random password will not be found by guessing.
* AES archives are limited by the 1000-round PBKDF2 derivation, which is
  intentionally slow.
* Uploads are stored under `data/` on the server; use `--reset` to clean up.
  There is no authentication — bind to `127.0.0.1` or put it behind a proxy
  with access control.
