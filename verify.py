#!/usr/bin/env python3
"""Independent Provably Fair Verifier for cs2overlay.com (v3-prelocked) Giveaways."""

import argparse
import hashlib
import hmac
import http.client
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Tuple

# League of Entropy mainnet Quicknet parameters (https://docs.drand.love/developer/)
DRAND_CHAINS = {
    "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971": {
        "name": "quicknet",
        "scheme": "bls-unchained-g1-rfc9380",
        "genesis": 1692803367,
        "period": 3,
        "public_key": (
            "83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c"
            "8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb"
            "5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a"
        ),
    }
}

DRAND_RELAYS = [
    "https://drand.cloudflare.com",
    "https://api.drand.sh",
    "https://api2.drand.sh",
    "https://api3.drand.sh",
]

BASE36_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"
SUPPORTED_MODES = ("active", "keyword")


def is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def parse_iso(ts: object) -> datetime:
    if not isinstance(ts, str) or not ts.strip():
        raise ValueError(f"missing or invalid timestamp: {ts!r}")
    s = ts.strip()
    if "T" not in s and " " in s:
        s = s.replace(" ", "T", 1)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_base36(value: int, width: int = 25) -> str:
    if value == 0:
        return "0".zfill(width)
    chars = []
    while value:
        value, rem = divmod(value, 36)
        chars.append(BASE36_ALPHABET[rem])
    return "".join(reversed(chars)).zfill(width)


def compute_pf_id(drand_chain: str, client_seed: str, drand_round: int) -> str:
    """Derive 25-char base-36 pre-lock commitment ID from first 128 bits of SHA-256."""
    payload = f"v3|{drand_chain}|{client_seed}|{drand_round}".encode("utf-8")
    digest_hex = hashlib.sha256(payload).hexdigest()
    return to_base36(int(digest_hex[:32], 16), 25)


def parse_compact_entries(
    compact_entries: str,
) -> Tuple[List[Tuple[str, int, int, int]], int]:
    if not isinstance(compact_entries, str) or not compact_entries:
        raise ValueError("compactEntries is missing or empty")

    entries: List[Tuple[str, int, int, int]] = []
    seen_users = set()
    cursor = 0

    for line_no, line in enumerate(compact_entries.split("\n"), start=1):
        if ":" not in line:
            raise ValueError(f"Line {line_no} missing ':' separator: {line!r}")
        user, weight_str = line.rsplit(":", 1)
        if not user:
            raise ValueError(f"Line {line_no} has empty username")
        if user in seen_users:
            raise ValueError(f"Duplicate entrant detected: {user!r} (line {line_no})")
        seen_users.add(user)

        weight = int(weight_str)
        if weight < 1:
            raise ValueError(
                f"Invalid ticket weight {weight} for {user!r} (line {line_no})"
            )

        start = cursor + 1
        end = cursor + weight
        entries.append((user, weight, start, end))
        cursor = end

    return entries, cursor


def roll_unbiased_ticket(
    hmac_key: str,
    client_seed: str,
    drand_randomness: str,
    min_val: int,
    max_val: int,
) -> Tuple[int, str, int, int, int]:
    """Unbiased 32-bit rejection sampling via HMAC-SHA256 to eliminate modulo bias."""
    span = max_val - min_val + 1
    if span <= 0:
        raise ValueError(f"Invalid ticket range: {min_val}..{max_val}")

    # Largest multiple of `span` within uint32; values >= limit are rejected and re-hashed
    limit = (2**32 // span) * span
    attempt = 0
    key_bytes = hmac_key.encode("utf-8")

    while True:
        msg = f"{client_seed}|{drand_randomness}|{attempt}".encode("utf-8")
        digest = hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()
        val32 = int(digest[:8], 16)
        if val32 < limit:
            ticket = min_val + (val32 % span)
            return attempt, digest, ticket, val32, limit
        attempt += 1


def fetch_drand_round(
    relay_base: str, chain: str, round_num: int, timeout: float = 8.0
) -> dict:
    url = f"{relay_base.rstrip('/')}/{chain}/public/{round_num}"
    req = urllib.request.Request(
        url, headers={"User-Agent": "cs2overlay-pf-verifier/1.3"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def try_local_bls_verify(
    chain_cfg: dict, round_num: int, signature_hex: str, expected_rand: str
) -> Tuple[str, str]:
    try:
        import drand_verify  # type: ignore
    except ImportError:
        return (
            "SKIP",
            "optional package `drand-verify` not installed (`pip install drand-verify` enables offline BLS12-381 pairing verification)",
        )

    try:
        derived = drand_verify.verify_quicknet(
            round_num, signature_hex, chain_cfg["public_key"]
        )
        if derived.lower() != expected_rand.lower():
            return (
                "FAIL",
                f"BLS12-381 verified randomness {derived} != proof drandRandomness {expected_rand}",
            )
        return (
            "PASS",
            "BLS12-381 G1 threshold signature valid against hardcoded League of Entropy Quicknet public key",
        )
    except Exception as exc:
        return ("FAIL", f"BLS12-381 signature verification failed: {exc}")


def verify_proof(
    proof: dict,
    offline: bool = False,
    chat_lock_time: Optional[str] = None,
    show_tickets: bool = False,
    relays: Optional[List[str]] = None,
) -> bool:
    checks: List[Tuple[str, str, str]] = []

    def record(name: str, status: str, detail: str):
        checks.append((name, status, detail))
        print(f"[{status}] {name}: {detail}")

    claimed_winner = proof.get("winnerLogin") or proof.get("winner")
    print("=" * 76)
    print(f"Giveaway ID    : {proof.get('pfId')}")
    print(f"Channel / Mode : #{proof.get('channel')} ({proof.get('mode')})")
    print(
        f"Claimed Winner : @{claimed_winner} "
        f"(Ticket #{proof.get('winningTicket')} / {proof.get('totalTickets')})"
    )
    print("=" * 76)

    # 1. Proof Format (v3-prelocked covers Active Chatters & Keyword draws)
    proof_fmt = proof.get("proofFormat")
    proof_mode = proof.get("mode")
    fmt_ok = (
        is_strict_int(proof.get("version"))
        and proof.get("version") == 3
        and proof_fmt == "v3-prelocked"
        and proof_mode in SUPPORTED_MODES
    )
    fmt_detail = (
        f"version={proof.get('version')}, proofFormat={proof_fmt!r}, mode={proof_mode!r}"
    )
    if proof_fmt == "v3-prelocked-salted":
        fmt_detail += " (Random Number salted proofs use a separate schema not covered by this verifier)"
    record("Proof Format", "PASS" if fmt_ok else "FAIL", fmt_detail)

    # 2. Entrant Pool & Ticket Totals
    compact = proof.get("compactEntries", "")
    entries: List[Tuple[str, int, int, int]] = []
    computed_tickets = 0
    try:
        entries, computed_tickets = parse_compact_entries(compact)
        usernames = [e[0] for e in entries]
        is_sorted = usernames == sorted(usernames)
        counts_ok = (
            is_strict_int(proof.get("entrants"))
            and is_strict_int(proof.get("totalTickets"))
            and is_strict_int(proof.get("min"))
            and is_strict_int(proof.get("max"))
            and len(entries) == proof.get("entrants")
            and computed_tickets == proof.get("totalTickets")
            and proof.get("min") == 1
            and proof.get("max") == computed_tickets
            and is_sorted
        )
        record(
            "Entrant Pool & Ticket Totals",
            "PASS" if counts_ok else "FAIL",
            f"entrants={len(entries)} (claimed {proof.get('entrants')}), "
            f"tickets={computed_tickets} (claimed {proof.get('totalTickets')}), "
            f"unique=True, ascii_sorted={is_sorted}",
        )
    except Exception as exc:
        record("Entrant Pool & Ticket Totals", "FAIL", str(exc))

    # 3. Pool SHA-256 Commitment
    computed_pool_hash = hashlib.sha256(
        compact.encode("utf-8") if isinstance(compact, str) else b""
    ).hexdigest()
    claimed_pool_hash = proof.get("poolSha256")
    record(
        "Pool SHA-256 Commitment",
        "PASS" if computed_pool_hash == claimed_pool_hash else "FAIL",
        f"SHA256(compactEntries)={computed_pool_hash}",
    )

    # 4. Client Seed & HMAC Key Binding (derived from actual parsed pool)
    derived_client_seed = (
        f"{proof.get('channel')}|{proof_mode}|"
        f"{computed_tickets}|{len(entries)}|{computed_pool_hash}"
    )
    seed_ok = proof.get("clientSeed") == derived_client_seed
    record(
        "Client Seed Binding",
        "PASS" if seed_ok else "FAIL",
        "matches channel|mode|totalTickets|entrants|poolSha256"
        if seed_ok
        else f"MISMATCH (derived {derived_client_seed!r})",
    )

    hmac_key = proof.get("hmacKey", "")
    key_ok = hmac_key == computed_pool_hash
    record(
        "HMAC Key Binding",
        "PASS" if key_ok else "FAIL",
        "hmacKey == SHA256(compactEntries)"
        if key_ok
        else "hmacKey != SHA256(compactEntries)",
    )

    # 5. Pre-Lock Commitment ID (pfId) Binding
    chain = proof.get("drandChain", "")
    drand_round = proof.get("drandRound")
    valid_round = is_strict_int(drand_round) and drand_round >= 1
    claimed_pf_id = proof.get("pfId", "")
    if valid_round and isinstance(chain, str):
        computed_pf_id = compute_pf_id(chain, derived_client_seed, drand_round)
        pf_id_ok = computed_pf_id == claimed_pf_id
        record(
            "Pre-Lock Commitment ID (pfId)",
            "PASS" if pf_id_ok else "FAIL",
            f"Base36(SHA256(v3|chain|clientSeed|round)[:32])={computed_pf_id} "
            f"({'matches' if pf_id_ok else 'MISMATCHES'} {claimed_pf_id})",
        )
    else:
        record(
            "Pre-Lock Commitment ID (pfId)",
            "FAIL",
            f"invalid drandRound {drand_round!r} or drandChain {chain!r}",
        )

    # 6. drand Signature -> Randomness
    drand_sig = str(proof.get("drandSignature") or "")
    drand_rand = str(proof.get("drandRandomness") or "")
    try:
        if not drand_sig or not drand_rand:
            raise ValueError("missing drandSignature or drandRandomness")
        computed_rand = hashlib.sha256(bytes.fromhex(drand_sig)).hexdigest()
        sig_ok = computed_rand == drand_rand.lower()
        record(
            "drand Signature -> Randomness",
            "PASS" if sig_ok else "FAIL",
            f"SHA256(signature) {'matches' if sig_ok else 'MISMATCHES'} drandRandomness",
        )
    except ValueError as exc:
        record("drand Signature -> Randomness", "FAIL", f"invalid signature: {exc}")

    # 7. Pre-Lock Timing & drand Round Schedule
    committed_iso = proof.get("committedAtIso")
    drand_iso = proof.get("drandTimestampIso") or proof.get("drandTimestamp")
    completion_iso = proof.get("completionTime")

    if chain in DRAND_CHAINS and valid_round:
        cfg = DRAND_CHAINS[chain]
        expected_ts = cfg["genesis"] + (drand_round - 1) * cfg["period"]
        expected_drand_dt = datetime.fromtimestamp(expected_ts, tz=timezone.utc)
        try:
            claimed_drand_dt = parse_iso(drand_iso)
            committed_dt = parse_iso(committed_iso)
            completion_dt = parse_iso(completion_iso)

            round_time_ok = expected_drand_dt == claimed_drand_dt
            prelocked_ok = committed_dt < expected_drand_dt <= completion_dt
            delay_sec = (expected_drand_dt - committed_dt).total_seconds()
            record(
                "Pre-Lock & drand Round Schedule",
                "PASS" if (round_time_ok and prelocked_ok) else "FAIL",
                f"locked {committed_iso} -> round {drand_round} ({cfg['name']}) at "
                f"{expected_drand_dt.isoformat().replace('+00:00', 'Z')} (+{delay_sec:.3f}s) "
                f"-> completed {completion_iso}",
            )
        except Exception as exc:
            record("Pre-Lock & drand Round Schedule", "FAIL", str(exc))

        if chat_lock_time:
            try:
                chat_dt = parse_iso(chat_lock_time)
                chat_before_beacon = chat_dt < expected_drand_dt
                chat_delta = (expected_drand_dt - chat_dt).total_seconds()
                record(
                    "Twitch Chat Lock Timestamp",
                    "PASS" if chat_before_beacon else "FAIL",
                    f"chat lock {chat_dt.isoformat().replace('+00:00', 'Z')} was "
                    f"{chat_delta:+.3f}s before drand round {drand_round}",
                )
            except Exception as exc:
                record("Twitch Chat Lock Timestamp", "FAIL", str(exc))

        bls_status, bls_detail = try_local_bls_verify(
            cfg, drand_round, drand_sig, drand_rand
        )
        record("Offline BLS12-381 Signature", bls_status, bls_detail)
    else:
        record(
            "Pre-Lock & drand Round Schedule",
            "FAIL",
            f"unrecognized drandChain {chain!r} or invalid drandRound {drand_round!r}",
        )
        record(
            "Offline BLS12-381 Signature",
            "SKIP",
            "skipped due to unrecognized drandChain or invalid drandRound",
        )

    # 8. Live Multi-Relay drand Verification
    if offline:
        record("Live Multi-Relay drand Check", "SKIP", "skipped (--offline)")
    elif not valid_round or chain not in DRAND_CHAINS:
        record(
            "Live Multi-Relay drand Check",
            "FAIL",
            "cannot query relays with unrecognized drandChain or invalid drandRound",
        )
    else:
        relay_list = relays or DRAND_RELAYS
        matched_relays = []
        mismatched_relays = []
        failed_relays = []

        for relay in relay_list:
            try:
                live = fetch_drand_round(relay, chain, drand_round)
                live_sig = str(live.get("signature") or "").lower()
                live_rand = live.get("randomness")
                live_ok = (
                    live.get("round") == drand_round
                    and live_sig == drand_sig.lower()
                    and (
                        live_rand is None
                        or str(live_rand).lower() == drand_rand.lower()
                    )
                )
                if live_ok:
                    matched_relays.append(relay)
                else:
                    mismatched_relays.append(relay)
            except (
                urllib.error.URLError,
                http.client.HTTPException,
                OSError,
                TimeoutError,
                ValueError,
            ) as exc:
                failed_relays.append(f"{relay} ({exc})")

        if mismatched_relays:
            record(
                "Live Multi-Relay drand Check",
                "FAIL",
                f"BEACON MISMATCH on: {', '.join(mismatched_relays)}",
            )
        elif matched_relays:
            record(
                "Live Multi-Relay drand Check",
                "PASS",
                f"confirmed round {drand_round} across {len(matched_relays)}/{len(relay_list)} relays "
                f"({', '.join(r.replace('https://', '') for r in matched_relays)})",
            )
        else:
            record(
                "Live Multi-Relay drand Check",
                "FAIL",
                f"all relays unreachable: {'; '.join(failed_relays)}",
            )

    # 9. Unbiased HMAC-SHA256 Roll
    computed_ticket: Optional[int] = None
    try:
        min_val = proof.get("min")
        max_val = proof.get("max")
        if not (is_strict_int(min_val) and is_strict_int(max_val)):
            raise ValueError(f"invalid min/max range: {min_val!r}..{max_val!r}")
        if not isinstance(hmac_key, str) or not isinstance(proof.get("clientSeed"), str):
            raise ValueError("hmacKey and clientSeed must be strings")

        attempt, computed_hmac, computed_ticket, val32, limit = roll_unbiased_ticket(
            hmac_key=hmac_key,
            client_seed=proof["clientSeed"],
            drand_randomness=drand_rand,
            min_val=min_val,
            max_val=max_val,
        )
        roll_ok = (
            is_strict_int(proof.get("attempt"))
            and attempt == proof.get("attempt")
            and computed_hmac == str(proof.get("hmac") or "").lower()
            and is_strict_int(proof.get("winningTicket"))
            and computed_ticket == proof.get("winningTicket")
        )
        record(
            "HMAC-SHA256 Unbiased Roll",
            "PASS" if roll_ok else "FAIL",
            f"attempt={attempt}, uint32={val32} (< limit {limit}), "
            f"ticket=#{computed_ticket} (claimed #{proof.get('winningTicket')}), "
            f"hmac={computed_hmac}",
        )
    except Exception as exc:
        record("HMAC-SHA256 Unbiased Roll", "FAIL", str(exc))

    # 10. Winner Ticket Mapping (case-insensitive for mixed-case Twitch display names)
    winner_from_pool = None
    winner_range = None
    if entries and computed_ticket is not None:
        for user, weight, start, end in entries:
            if start <= computed_ticket <= end:
                winner_from_pool = user
                winner_range = (start, end, weight)
                break

    winner_login = str(proof.get("winnerLogin") or "").lower()
    winner_display = proof.get("winner")
    winner_ok = (
        winner_from_pool is not None
        and winner_login == winner_from_pool
        and (winner_display is None or str(winner_display).lower() == winner_from_pool)
    )
    if winner_from_pool and winner_range:
        detail = (
            f"ticket #{computed_ticket} -> @{winner_from_pool} "
            f"(tickets {winner_range[0]}..{winner_range[1]}, weight {winner_range[2]}x; "
            f"claimed @{claimed_winner})"
        )
    else:
        detail = f"ticket #{computed_ticket} out of range 1..{computed_tickets}"
    record("Winner Ticket Mapping", "PASS" if winner_ok else "FAIL", detail)

    if show_tickets and entries:
        print("\nTicket Allocation Table:")
        print(f"  {'#':>3}  {'Tickets':<11}  {'Weight':<6}  Username")
        print(f"  {'-' * 3}  {'-' * 11}  {'-' * 6}  {'-' * 24}")
        for idx, (user, weight, start, end) in enumerate(entries, start=1):
            marker = (
                "  <-- WINNER"
                if computed_ticket is not None and start <= computed_ticket <= end
                else ""
            )
            print(f"  {idx:3d}  {start:4d} - {end:<4d}  {weight}x      @{user}{marker}")

    failures = [name for name, status, _ in checks if status == "FAIL"]
    print("-" * 76)
    if not failures:
        print("RESULT: VALID - Every cryptographic, timing, and ticket check passed.")
        return True
    print(f"RESULT: FAILED - {len(failures)} check(s) failed: {', '.join(failures)}")
    return False


def main():
    parser = argparse.ArgumentParser(
        description="Independently verify cs2overlay.com v3-prelocked giveaway proof JSON file(s)."
    )
    parser.add_argument(
        "proof_files",
        nargs="+",
        help="Path(s) to giveaway-proof-*.json (use '-' to read JSON from stdin)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip live HTTP verification against drand relays",
    )
    parser.add_argument(
        "--chat-lock-time",
        help="Optional UTC timestamp of the Twitch chat 'Giveaway locked, rolling...' message (e.g. '2026-12-04T19:43:25Z')",
    )
    parser.add_argument(
        "--show-tickets",
        action="store_true",
        help="Print the complete ticket allocation table",
    )
    args = parser.parse_args()

    all_valid = True
    for target in args.proof_files:
        if target == "-":
            proof = json.load(sys.stdin)
        else:
            proof = json.loads(Path(target).read_text(encoding="utf-8"))

        ok = verify_proof(
            proof,
            offline=args.offline,
            chat_lock_time=args.chat_lock_time,
            show_tickets=args.show_tickets,
        )
        all_valid = all_valid and ok

    sys.exit(0 if all_valid else 1)


if __name__ == "__main__":
    main()
