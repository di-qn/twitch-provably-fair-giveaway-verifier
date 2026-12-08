<div align="center">

# Provably Fair Twitch Giveaway Bot Verifier

**Independent, zero-dependency cryptographic auditor for [cs2overlay.com](https://cs2overlay.com/giveaways) Twitch giveaways (`v3-prelocked`)**

[![Python 3.8+](https://img.shields.io/static/v1?label=python&message=3.8%2B&color=3776AB&style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/static/v1?label=dependencies&message=zero&color=2ea44f&style=for-the-badge)](verify.py)
[![Protocol v3-prelocked](https://img.shields.io/static/v1?label=protocol&message=v3-prelocked&color=5865F2&style=for-the-badge)](#protocol-specification)
[![drand Quicknet](https://img.shields.io/static/v1?label=randomness&message=drand%20Quicknet&color=F38020&style=for-the-badge&logo=cloudflare&logoColor=white)](https://docs.drand.love/developer/)
[![License: MIT](https://img.shields.io/static/v1?label=license&message=MIT&color=blue&style=for-the-badge)](LICENSE)

[Plain-English Guide](#explained-simply-no-tech-skills-needed) •
[Quick Start](#quick-start) •
[CLI Reference](#cli-options) •
[Verify Manually](#manual-verification-no-script-required) •
[Protocol Spec](#protocol-specification) •
[Threat Model](#threat-model)

</div>

---

## Explained Simply (No Tech Skills Needed)

Most Twitch giveaway bots pick winners behind closed doors: the bot spins a private wheel on its own server and tells chat who won. You just have to take their word for it.

The **[cs2overlay.com provably fair giveaway bot for Twitch](https://cs2overlay.com/giveaways)** works like **sealing an envelope before a public lottery ball is drawn**:

1. **The list is locked first.** When you see this message in Twitch chat:
   ```text
   CS2Overlay: Giveaway locked, rolling... | ID: 4xil9224qhc5a1ztq5d89uj40
   ```
   Every person who entered is sorted alphabetically and assigned numbered tickets (regular viewers get `1` ticket; streamers can also set custom luck multipliers up to **10x** individually for **VIPs, mods, and subs**). That exact list is sealed into a unique digital fingerprint (`SHA-256`). If even one name or ticket count is changed later, the fingerprint breaks completely.

2. **An outside public network picks the randomness.** Instead of generating its own random number, the bot waits ~4 seconds for the **next future number** published by **[drand (Cloudflare and the League of Entropy)](https://drand.love/)**, a public randomness network run jointly by independent organizations (including Cloudflare, universities, and research labs) that broadcasts a new unpredictable number every 3 seconds. Because the giveaway locked *before* that number existed, neither the streamer nor `cs2overlay.com` could know or choose what number was coming.

3. **Fixed math picks the winning ticket.** The locked entrant list and that public number are combined with a standard, public formula to output one exact ticket number (for example, Ticket `#46` out of `210` -> `@dianrblx`):
   ```text
   CS2Overlay: Congrats @dianrblx, you won the giveaway! | Verify ID: 4xil9224qhc5a1ztq5d89uj40
   ```

### Why can't the streamer or bot rig it?
* **"Can the streamer secretly re-roll until a friend wins?"** No. The bot announces the lock in Twitch chat *before* the drand number exists. Re-rolling would require waiting for a new round and posting a new lock in front of everyone in chat.
* **"Can `cs2overlay.com` fake the random number?"** No. Anyone can check the exact same round directly on Cloudflare (`drand.cloudflare.com`) or the League of Entropy (`api.drand.sh`) and confirm it matches.
* **"Can they edit the entrant list or ticket weights afterward?"** No. Changing a single letter or changing someone's luck weight changes the SHA-256 fingerprint, which immediately fails verification.
* **"Do I have to trust this verifier?"** No. You can check every step yourself without using `cs2overlay.com` or even this script (see [Manual Verification](#manual-verification-no-script-required)).

---

## Technical Flow

```mermaid
flowchart LR
    A["1. Lock Entrant Pool<br/>Sorted username:weight list"] --> B["2. Commit Pool Hash<br/>SHA-256 + Chat Lock Msg"]
    B --> C["3. Wait for Future Beacon<br/>Next drand Quicknet Round"]
    C --> D["4. Unbiased Roll<br/>HMAC-SHA256 + 32-bit Rejection"]
    D --> E["5. Map Ticket to Winner<br/>Public Proof JSON"]
```

> [!IMPORTANT]
> Because `committedAtIso` and the Twitch chat lock message (`Giveaway locked, rolling... | ID: <pfId>`) happen **before** the `drand` round is published, neither the streamer nor `cs2overlay.com` can predict or manipulate the winning ticket.

---

## Quick Start

Requires **Python 3.8+**. No external packages needed.

### 1. Clone the repository
```bash
git clone [https://github.com/di-qn/twitch-provably-fair-giveaway-verifier.git](https://github.com/di-qn/twitch-provably-fair-giveaway-verifier.git)
cd twitch-provably-fair-giveaway-verifier
```

### 2. Download a proof JSON
Open any giveaway verification link from Twitch chat (for example, `https://cs2overlay.com/giveaways?verify=4xil9224qhc5a1ztq5d89uj40`) and download the proof JSON, or test immediately with the included `giveaway-proof-4xil9224qhc5a1ztq5d89uj40.json`.

### 3. Run the verifier
```bash
python3 verify.py giveaway-proof-4xil9224qhc5a1ztq5d89uj40.json
```

By default, `verify.py` runs all 9 integrity checks and cross-checks the beacon live against **4 independent public drand relays** (`drand.cloudflare.com`, `api.drand.sh`, `api2.drand.sh`, and `api3.drand.sh`).

### Example Output
```text
============================================================================
Giveaway ID    : 4xil9224qhc5a1ztq5d89uj40
Channel / Mode : #mitchsgaming (keyword)
Claimed Winner : @dianrblx (Ticket #46 / 210)
============================================================================
[PASS] Proof Format: version=3, proofFormat='v3-prelocked'
[PASS] Entrant Pool & Ticket Totals: entrants=100 (claimed 100), tickets=210 (claimed 210), unique=True, sorted=True
[PASS] Pool SHA-256 Commitment: SHA256(compactEntries)=ac7e3a48231696baa020b21d6801eb01a9adc373565b73b11bc6b6b2277d44dc
[PASS] Client Seed Binding: matches channel|mode|totalTickets|entrants|poolSha256
[PASS] HMAC Key Binding: hmacKey == poolSha256
[PASS] drand Signature -> Randomness: SHA256(signature) matches drandRandomness
[PASS] Pre-Lock & drand Round Schedule: locked 2026-12-04T19:43:25.744Z -> round 34536682 (quicknet) at 2026-12-04T19:43:30Z (+4.256s) -> completed 2026-12-04T19:43:30.573Z
[PASS] Live Multi-Relay drand Check: confirmed round 34536682 across 4/4 relays (drand.cloudflare.com, api.drand.sh, api2.drand.sh, api3.drand.sh)
[PASS] HMAC-SHA256 Unbiased Roll: attempt=0, uint32=4226090865 (< limit 4294967250), ticket=#46 (claimed #46), hmac=fbe507711256447be268d6aede9af9104dabbcfb5fd670b0a053062ef0e9a8d7
[PASS] Winner Ticket Mapping: ticket #46 -> @dianrblx (tickets 44..46, weight 3x; claimed @dianrblx)
----------------------------------------------------------------------------
RESULT: VALID - Every cryptographic, timing, and ticket check passed.
```

---

## CLI Options

| Flag / Usage | Description | Example |
| :--- | :--- | :--- |
| `<file> [file ...]` | Verify one or more proof JSON files (exit code `0` only if all pass) | `python3 verify.py proofs/*.json` |
| `-` | Read proof JSON from standard input (`stdin`) | `cat proof.json \| python3 verify.py -` |
| `--chat-lock-time <UTC>` | Cross-check the Twitch chat lock message timestamp against the beacon | `python3 verify.py proof.json --chat-lock-time "2026-12-04T19:43:25Z"` |
| `--show-tickets` | Print the full entrant list with assigned ticket ranges and weights | `python3 verify.py proof.json --show-tickets` |
| `--offline` | Skip live HTTP lookups to public drand relays | `python3 verify.py proof.json --offline` |

> [!TIP]
> **Optional zero-trust offline BLS12-381 verification:** If you do not want to trust any HTTP relay, install [`drand-verify`](https://pypi.org/project/drand-verify/):
> ```bash
> pip install drand-verify
> python3 verify.py giveaway-proof-4xil9224qhc5a1ztq5d89uj40.json --offline
> ```
> When installed, `verify.py` automatically verifies the **BLS12-381 G1 threshold signature** locally against the hardcoded League of Entropy Quicknet mainnet group public key.

---

## Manual Verification (No Script Required)

Prefer not to trust `verify.py` either? Expand each step below to reproduce the entire audit yourself using standard terminal commands (`curl` and Python). All examples below use `giveaway-proof-4xil9224qhc5a1ztq5d89uj40.json`.

<details>
<summary><strong>Step 1:</strong> Inspect the entrant pool, uniqueness, sorting, and ticket sum</summary>

`compactEntries` must be a newline-delimited list of `username:weight` lines sorted alphabetically, with no duplicate usernames and no trailing newline. Each `weight` reflects that entrant's configured ticket count (up to `10`, set individually for VIPs, mods, and subs).

```bash
python3 - <<'EOF'
import json

p = json.load(open("giveaway-proof-4xil9224qhc5a1ztq5d89uj40.json"))
lines = p["compactEntries"].split("\n")
users = [line.rsplit(":", 1)[0] for line in lines]
weights = [int(line.rsplit(":", 1)[1]) for line in lines]

print("Entrants :", len(users), "claimed:", p["entrants"])
print("Unique   :", len(users) == len(set(users)))
print("Sorted   :", users == sorted(users))
print("Tickets  :", sum(weights), "claimed:", p["totalTickets"])
EOF
```

**Confirm:** `Entrants` matches `entrants` (`100`), `Unique` is `True`, `Sorted` is `True`, and `Tickets` matches `totalTickets` (`210`).

</details>

<details>
<summary><strong>Step 2:</strong> Recompute <code>poolSha256</code> and verify seed bindings</summary>

Hash the exact UTF-8 bytes of `compactEntries` with SHA-256 and confirm it matches `poolSha256`, `hmacKey`, and `clientSeed`.

```bash
python3 - <<'EOF'
import hashlib, json

p = json.load(open("giveaway-proof-4xil9224qhc5a1ztq5d89uj40.json"))
pool_hash = hashlib.sha256(p["compactEntries"].encode("utf-8")).hexdigest()
expected_client_seed = f'{p["channel"]}|{p["mode"]}|{p["totalTickets"]}|{p["entrants"]}|{pool_hash}'

print("poolSha256 match :", pool_hash == p["poolSha256"])
print("hmacKey match    :", p["hmacKey"] == pool_hash)
print("clientSeed match :", p["clientSeed"] == expected_client_seed)
EOF
```

**Confirm:** All three lines print `True`. Changing even a single character or weight in `compactEntries` breaks `poolSha256`.

</details>

<details>
<summary><strong>Step 3:</strong> Fetch the drand beacon independently</summary>

Query an independent League of Entropy relay using `drandChain` and `drandRound` from your proof JSON:

```bash
curl -s "[https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/34536682](https://api.drand.sh/52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971/public/34536682)"
```

You can cross-check the same round against `https://drand.cloudflare.com/...` or `https://api2.drand.sh/...`.

**Confirm:** The returned `round`, `signature`, and `randomness` match `drandRound`, `drandSignature`, and `drandRandomness` in the proof JSON.

</details>

<details>
<summary><strong>Step 4:</strong> Verify <code>drandSignature</code> -> <code>drandRandomness</code> and round timestamp</summary>

On League of Entropy `quicknet` (`genesis = 1692803367`, `period = 3` seconds), randomness is `SHA256(raw_signature_bytes)` and the exact publication time is `genesis + (round - 1) * 3`.

```bash
python3 - <<'EOF'
import datetime, hashlib, json

p = json.load(open("giveaway-proof-4xil9224qhc5a1ztq5d89uj40.json"))

calc_rand = hashlib.sha256(bytes.fromhex(p["drandSignature"])).hexdigest()
round_unix = 1692803367 + (p["drandRound"] - 1) * 3
round_iso = datetime.datetime.fromtimestamp(round_unix, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

print("Randomness match :", calc_rand == p["drandRandomness"])
print("Round timestamp  :", round_iso, "claimed:", p["drandTimestampIso"])
EOF
```

**Confirm:** `Randomness match` is `True` and `Round timestamp` matches `drandTimestampIso` (`2026-12-04T19:43:30.000Z`).

</details>

<details>
<summary><strong>Step 5:</strong> Verify pre-lock timing against Twitch chat</summary>

Check the timestamps in strict chronological order:

1. `committedAtIso` (pool locked): `2026-12-04T19:43:25.744Z`
2. `drandTimestampIso` (beacon published): `2026-12-04T19:43:30.000Z`
3. `completionTime` (winner finalized): `2026-12-04T19:43:30.573Z`

Then check the Twitch chat log for the lock and winner messages:

```text
[2026-12-04 19:43:25] #mitchsgaming CS2Overlay: Giveaway locked, rolling... | ID: 4xil9224qhc5a1ztq5d89uj40
[2026-12-04 19:43:30] #mitchsgaming CS2Overlay: Congrats @dianrblx, you won the giveaway! | Verify ID: 4xil9224qhc5a1ztq5d89uj40
```

**Confirm:** Both `committedAtIso` and the Twitch chat lock message happened **strictly before** `drandTimestampIso`.

</details>

<details>
<summary><strong>Step 6:</strong> Recompute the unbiased HMAC-SHA256 roll</summary>

The roll reads the first 4 bytes (big-endian unsigned 32-bit integer `val32`) of `HMAC-SHA256(hmacKey, "{clientSeed}|{drandRandomness}|{attempt}")` and rejects any value `>= floor(2^32 / span) * span`, incrementing `attempt` until an accepted value is found.

```bash
python3 - <<'EOF'
import hashlib, hmac, json

p = json.load(open("giveaway-proof-4xil9224qhc5a1ztq5d89uj40.json"))
span = p["max"] - p["min"] + 1
limit = (2**32 // span) * span

attempt = 0
while True:
    msg = f'{p["clientSeed"]}|{p["drandRandomness"]}|{attempt}'.encode("utf-8")
    digest = hmac.new(p["hmacKey"].encode("utf-8"), msg, hashlib.sha256).hexdigest()
    val32 = int(digest[:8], 16)
    if val32 < limit:
        ticket = p["min"] + (val32 % span)
        break
    attempt += 1

print("attempt match :", attempt == p["attempt"], f"({attempt})")
print("hmac match    :", digest == p["hmac"])
print("ticket match  :", ticket == p["winningTicket"], f"(#{ticket} / {p['totalTickets']})")
EOF
```

**Confirm:** `attempt match`, `hmac match`, and `ticket match` all print `True` (for this example: `attempt = 0`, `val32 = 4226090865 < 4294967250`, `ticket = #46`).

</details>

<details>
<summary><strong>Step 7:</strong> Map the winning ticket to the winning username</summary>

Assign tickets `1..totalTickets` sequentially through `compactEntries` and look up who owns `winningTicket`:

```bash
python3 - <<'EOF'
import json

p = json.load(open("giveaway-proof-4xil9224qhc5a1ztq5d89uj40.json"))
target = p["winningTicket"]
cursor = 0

for line in p["compactEntries"].split("\n"):
    user, w_str = line.rsplit(":", 1)
    w = int(w_str)
    start, end = cursor + 1, cursor + w
    if start <= target <= end:
        print(f"Ticket #{target} -> @{user} (tickets {start}..{end}, weight {w}x)")
        print("Winner match:", user == p["winnerLogin"])
        break
    cursor = end
EOF
```

**Confirm:** The winning ticket resolves to the exact `winnerLogin` announced in Twitch chat (for this example: Ticket `#46` lands on `@dianrblx`, tickets `44..46`, weight `3x`).

</details>

---

## Protocol Specification

| Field / Constant | Formula / Value |
| :--- | :--- |
| **Proof Format** | `v3-prelocked` (`version = 3`) |
| **Pool Commitment (`poolSha256`)** | `SHA256(utf8(compactEntries))` |
| **HMAC Key (`hmacKey`)** | `poolSha256` (lowercase hex UTF-8 string) |
| **Client Seed (`clientSeed`)** | `"{channel}\|{mode}\|{totalTickets}\|{entrants}\|{poolSha256}"` |
| **HMAC Message** | `"{clientSeed}\|{drandRandomness}\|{attempt}"` |
| **Rejection Limit** | `floor(2^32 / (max - min + 1)) * (max - min + 1)` |
| **Winning Ticket** | `min + (uint32_be(hmac[0:4]) % (max - min + 1))` |
| **drand Chain** | Quicknet (`52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971`) |
| **drand Schedule** | `genesis = 1692803367`, `period = 3s`, `scheme = bls-unchained-g1-rfc9380` |

---

## Threat Model

| Attack Vector | Protected? | How to Audit |
| :--- | :---: | :--- |
| **Faking or grinding the RNG** | **Yes** | `drandRandomness` is produced by an unbiasable League of Entropy BLS threshold beacon published *after* lock time. |
| **Modulo bias in ticket draws** | **Yes** | 32-bit rejection sampling (`val32 < floor(2^32 / span) * span`) ensures uniform probability across every ticket. |
| **Altering entrants or weights post-roll** | **Yes** | Changing a single character in `compactEntries` breaks `poolSha256`, `clientSeed`, `hmacKey`, and `hmac`. |
| **Backdating `committedAtIso`** | **Verify chat** | Compare the Twitch chat timestamp of `Giveaway locked, rolling... \| ID: <pfId>` against `drandTimestampIso` (or pass `--chat-lock-time`). |
| **Omitting or injecting entrants pre-lock** | **Verify list** | Run `--show-tickets` (or read `compactEntries`) to confirm your username and role multiplier (regular, VIP, mod, or sub) are accurate. |

---

## License

Released under the [MIT License](LICENSE). Built for transparency with [cs2overlay.com](https://cs2overlay.com/giveaways).
