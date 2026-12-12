# ReplayShield

**An Intelligent Network Replay Attack Detection and Prevention Gateway Using Python**

ReplayShield is a reverse-proxy security gateway that sits in front of an
unmodified, deliberately vulnerable bank application. It authenticates every
request with HMAC-SHA256, enforces timestamp freshness, tracks one-time nonces
in SQLite, and rejects replayed or tampered requests before they reach the bank.

> Educational prototype. Simulated money only. Every server binds to
> `127.0.0.1`. ReplayShield protects only traffic that passes through it. It is
> **not** network-wide protection.

## Architecture

```
                        (Experiment B: protected path)
  legitimate   ──►  attacker proxy  ──►  ReplayShield gateway  ──►  vulnerable bank
  client            127.0.0.1:8080        127.0.0.1:8000             127.0.0.1:5001
                    writes captured.json  HMAC + timestamp + nonce   SQLite balances
                          │                       ▲
                          └── replay simulator ───┘   (replays the exact captured bytes)

                        (Experiment A: unprotected path)
  legitimate   ──►  attacker proxy  ──────────────────────────────►  vulnerable bank
  client            127.0.0.1:8081                                    127.0.0.1:5001
```

| Component | Code | Port |
|---|---|---|
| Vulnerable bank (`POST /transfer`, `GET /balance`) | [bank/app.py](bank/app.py) | 5001 |
| ReplayShield gateway and dashboard | [gateway/app.py](gateway/app.py), [gateway/storage.py](gateway/storage.py), [gateway/static/](gateway/static/) | 8000 |
| Attacker capture proxy | [attacker/proxy.py](attacker/proxy.py) | 8080 → gateway, 8081 → bank |
| Replay simulator | [attacker/replay.py](attacker/replay.py) | n/a |
| Legitimate signing client | [client/bank_client.py](client/bank_client.py) | n/a |
| Shared signing / config | [common/signing.py](common/signing.py), [common/config.py](common/config.py) | n/a |
| Experiments A/B/C, ablation | [experiments/](experiments/) | n/a |
| Tests | [tests/](tests/) | random free ports |

The bank contains **no** replay protection, authentication or idempotency
logic, by design.

## Setup (Windows 11, PowerShell)

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts/make_secret.py        # writes a random REPLAYSHIELD_SECRET to .env (git-ignored)
```

Configuration (environment variables, or `.env`; real env vars win):

| Variable | Default | Meaning |
|---|---|---|
| `REPLAYSHIELD_SECRET` | (required, ≥ 32 chars) | shared HMAC key |
| `REPLAYSHIELD_MAX_AGE` | 300 | max age of a timestamp, seconds (past window) |
| `REPLAYSHIELD_MAX_FUTURE` | 30 | tolerated clock skew into the future, seconds |

## Running the demonstration

**One command (starts and stops all servers, using fresh databases):**

```powershell
python -m experiments.run_experiments --spawn
python -m experiments.ablation
```

**Or step by step (good for a live demo with the dashboard open):**

```powershell
# terminal 1: bank :5001, gateway :8000, proxies :8080/:8081
python scripts/start_servers.py
# browser:     http://127.0.0.1:8000/dashboard

# terminal 2
python -m attacker.replay --proxy http://127.0.0.1:8081 --unsigned   # Experiment A
python -m attacker.replay --proxy http://127.0.0.1:8080              # Experiment B
python -m experiments.run_experiments                                # A + B + C
```

Results are written to `results/experiments_ABC.json` and `results/ablation.json`.
Gateway security log: `logs/replayshield_security.log`.

### Results recorded on the development machine

**A: direct attack on the bank.** One transfer, then 4 replays: all 5 return
HTTP 200, the balance drops 10000 → 9500 and 5 transactions are recorded.

**B: through ReplayShield.** The original returns 200, and all 4 replays return
`409 REPLAY`. The bank records exactly 1 transaction (balance 9900).

**C: invalid requests.**

| Case | Result | Bank executed |
|---|---|---|
| Modified request body | 401 `INVALID_SIGNATURE` | 0 |
| Invalid HMAC (wrong key) | 401 `INVALID_SIGNATURE` | 0 |
| Expired timestamp, correctly signed | 401 `EXPIRED` | 0 |
| Future timestamp outside window, correctly signed | 401 `FUTURE_TIMESTAMP` | 0 |
| Missing nonce | 400 `MISSING_FIELDS` | 0 |
| New valid nonce | 200 | 1 |

**Ablation: each check disabled in turn** (BREACH = the bank executed an
unintended transaction):

| Configuration | exact replay | stale replay after nonce eviction | tampered body | forged fresh nonce/timestamp |
|---|---|---|---|---|
| full (all checks) | blocked 409 | blocked 401 | blocked 401 | blocked 401 |
| no HMAC | blocked | blocked | **BREACH** | **BREACH** |
| no timestamp | blocked | **BREACH** | blocked | blocked |
| no nonce | **BREACH** | blocked | blocked | blocked |

* **Nonce** stops replays inside the freshness window.
* **Timestamp** bounds how long nonces must be remembered. Without it, any
  nonce that is pruned, lost in a database reset, or evicted makes old captures
  replayable forever.
* **HMAC** binds nonce, timestamp, method, path and body together. Without it,
  an attacker just writes a new nonce and timestamp onto a captured request,
  or edits the amount.

## Protocol

Client headers: `X-RS-Timestamp` (integer Unix seconds), `X-RS-Nonce`
(16–128 chars `[A-Za-z0-9_-]`, client uses 192 random bits),
`X-RS-Signature` (lower-case hex HMAC-SHA256).

Canonical message, lines joined with `\n`:

```
RS-HMAC-SHA256-V1
<METHOD>
<raw path and query string exactly as on the request line>
<timestamp>
<nonce>
<hex SHA-256 of the exact raw body bytes>
```

The gateway hashes the raw bytes from `request.get_data()`. It never parses and
re-serialises JSON before verifying. Signatures are compared with
`hmac.compare_digest`.

### Validation order (gateway)

1. Required headers present and well-formed → else `400 MISSING_FIELDS` / `MALFORMED_FIELDS`
2. HMAC verification → else `401 INVALID_SIGNATURE`
3. Timestamp: `age > MAX_AGE` → `401 EXPIRED`, `-age > MAX_FUTURE` → `401 FUTURE_TIMESTAMP`
4. Atomic nonce reservation: `INSERT` into a table with `UNIQUE(nonce)` → on conflict `409 REPLAY`
5. Forward the raw request to the bank, without the `X-RS-*` headers
6. Finalise the nonce according to the backend outcome (next section)

A nonce is written only after steps 1–3 succeed. An attacker cannot "burn" a
victim's nonce by sending garbage with it (`test_nonce_is_not_stored_before_signature_is_valid`).
Each request opens its own SQLite connection (WAL mode, busy timeout). Because
the reservation is a single `INSERT` against a `UNIQUE` constraint, of N
concurrent identical requests exactly one wins
(`tests/test_concurrency.py` fires 20 at once: 1 × 200, 19 × 409).

## Nonce consumption vs. forwarding (design decision)

The gateway and the bank have separate databases, so no single transaction
can cover "nonce used" and "transfer executed". Two simple designs are both
wrong:

* *Insert the nonce, then forward:* a bank outage would permanently burn valid requests.
* *Forward, then insert the nonce:* two concurrent copies could both reach the bank.

ReplayShield therefore uses a **reservation state machine** in the `nonces`
table:

```
(absent) ──INSERT──► PENDING ──bank answered 2xx/3xx/4xx──► CONSUMED
                        ├── connection never established ──► row deleted (released)
                        └── timeout / 5xx / crash / unknown ──► UNCERTAIN (stays blocked)
```

| Situation | Gateway reply | Nonce | Documented client retry strategy |
|---|---|---|---|
| Bank answered (<500), including business errors such as insufficient funds | bank's response | CONSUMED | Done. A new operation needs a new nonce. |
| Bank unreachable (TCP connect refused / connect timeout): request provably not delivered | `502 BACKEND_UNAVAILABLE`, `retry_same_request: true` | **released** | Resend the **identical** signed request while it is still fresh; otherwise re-sign with a new timestamp and nonce. |
| Read timeout, broken connection or 5xx: bank may or may not have executed | `504`/5xx `BACKEND_UNCERTAIN`, `retry_same_request: false` | UNCERTAIN (blocked) | Check `GET /balance` / transaction history first. Only if the transfer is absent, re-sign with a **new** nonce. |
| Gateway crashed mid-request | n/a | `PENDING` turned into UNCERTAIN on restart | Same as above. |

The rule is to fail safe. When the outcome is unknown, the gateway prefers
blocking a retry to risking a double transfer. These cases are tested in
`tests/test_backend_failures.py`.

**Limitations of this choice.** In the uncertain case, the user must
reconcile manually. The proper fix is end-to-end idempotency: the bank
would store the nonce or an idempotency key in the **same** database
transaction as the transfer. That requires changing the bank, which this
project deliberately does not do.

Nonce retention: nonces whose timestamp is older than `MAX_AGE` are pruned
(at most once a minute), because the timestamp check already rejects them.
This keeps the table bounded. Pruning is turned off automatically whenever
timestamp checking is disabled.

## Monitoring

* `GET /dashboard`: HTML/CSS/JS page (no frameworks) that refreshes every 2 s
* `GET /gateway/stats`: total / accepted / rejected / replay / invalid signature / expired / future / malformed / backend errors
* `GET /gateway/events?limit=N`: recent security events (stored in the `security_events` table)
* `GET /gateway/health`: backend URL, time windows, active checks

## Tests

```powershell
python -m pytest
```

32 tests. Each test starts its own bank and gateway on random loopback ports
with temporary databases, so it never interferes with a running demo. The suite
covers: the vulnerable baseline, valid requests, exact replays, modified body,
modified query string, invalid signature, expired and future timestamps,
accepted clock skew inside the window, every missing header, malformed headers,
new-nonce acceptance, nonces not stored before validation, monitoring
statistics, 20-way concurrent duplicates, backend failure and retry semantics,
the capture-proxy attack end to end, and the ablation matrix.

## Security notes and limitations

* Shared symmetric key: anyone holding `REPLAYSHIELD_SECRET` can sign requests.
  There is no per-client key or automated key-rotation mechanism. The shared secret can be manually regenerated.
* Plain HTTP on loopback. A real deployment needs TLS, which would also hide
  captured traffic from a network attacker. Replay protection still matters
  under TLS: think of a compromised client-side proxy, logs, or TLS-terminating
  middleboxes.
* The bank still accepts anything sent to port 5001 directly. The gateway is
  effective only if the bank is reachable **solely** through it (in production:
  firewall rules, a private network, or mTLS between the gateway and the bank).
* Monitoring endpoints have no authentication. They are acceptable only because
  everything binds to `127.0.0.1`.
* Flask's development server and SQLite are used for simplicity. They are not
  production-grade for throughput or for high availability.
* Clock skew between client and gateway must stay inside `MAX_FUTURE` /
  `MAX_AGE`.
* `/admin/reset` on the bank is an unauthenticated demo helper that restores
  starting balances.
