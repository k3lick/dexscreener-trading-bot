"""Memecoin bot CLI — scan, paper-run, status, risk-scan.

    python -m memebot.main scan --config config/config.example.yaml --query "SOL"
    python -m memebot.main run --config config/config.example.yaml --once
    python -m memebot.main status --config config/config.example.yaml
    python -m memebot.main risk-scan .

`run` scans, applies risk gates, and PAPER-buys top candidates.
Nothing here ever places a real trade.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from dataclasses import asdict
from pathlib import Path

from .config import (BotConfig, ConfigError, TradingModeError,
                      load_config)
from .dexscreener import DexScreenerClient
from .hardening import (load_dotenv, redact, risk_scan, setup_logging,
                        utc_now, write_summary)
from .paper import PaperPortfolio
from .risk import EntryRequest, RiskManager
from .scanner import scan_pairs

log = logging.getLogger("memebot")

DEFAULT_CONFIG = "config/config.example.yaml"


def _state_path() -> Path:
    return Path(os.environ.get("MEMEBOT_STATE_PATH", "memebot_state.json"))


def save_state(portfolio: PaperPortfolio) -> None:
    positions = [
        {
            "pair_address": p.pair_address,
            "token_symbol": p.token_symbol,
            "entry_price": p.entry_price,
            "tokens": p.tokens,
            "cost_usd": p.cost_usd,
            "entry_fee_usd": p.entry_fee_usd,
            "stop_price": p.stop_price,
            "opened_at": p.opened_at,
        }
        for p in portfolio.positions.values()
    ]
    _state_path().write_text(json.dumps({
        "starting_balance": portfolio.starting_balance,
        "cash": portfolio.cash,
        "positions": positions,
    }, indent=2))


def load_state(portfolio: PaperPortfolio) -> None:
    state_path = _state_path()
    if not state_path.exists():
        return
    from .paper import Position
    state = json.loads(state_path.read_text())
    portfolio.cash = float(state.get("cash", portfolio.starting_balance))
    for p in state.get("positions", []):
        portfolio.positions[p["pair_address"]] = Position(**p)


def _emit(payload: dict, json_out: str | None) -> None:
    if json_out:
        path = write_summary(json_out, payload)
        log.info("wrote run summary to %s", path)


def cmd_scan(cfg: BotConfig, query: str, json_out: str | None = None) -> int:
    client = DexScreenerClient()
    pairs = client.search(query) if query else []
    survivors = scan_pairs(pairs, cfg.scanner)
    print(f"scanned {len(pairs)} pairs for '{query or '-'}'; "
          f"{len(survivors)} pass filters:")
    for r in survivors[:10]:
        print(f"  {r.base_token_symbol}/{r.quote_token_symbol} [{r.dex}] "
              f"price={r.price_usd:.8f} liq={r.liquidity_usd:.0f}USD "
              f"vol24h={r.volume24h_usd:.0f}USD txns={r.txns24h} "
              f"age={r.age_hours:.1f}h")
    print("candidates are facts, not trade recommendations")
    _emit({
        "command": "scan",
        "timestamp": utc_now(),
        "query": query,
        "scanned": len(pairs),
        "survivors": [asdict(r) for r in survivors],
    }, json_out)
    return 0


def cmd_run(cfg: BotConfig, query: str, json_out: str | None = None) -> int:
    client = DexScreenerClient()
    rm = RiskManager(cfg.risk)
    portfolio = PaperPortfolio(cfg.starting_balance_usd, cfg.paper_fee_pct)
    load_state(portfolio)
    prices = {}
    pairs = client.search(query) if query else []
    for p in pairs:
        prices[p.get("pairAddress", "")] = float(p.get("priceUsd") or 0)

    stops, vetoes, buys = [], [], []
    # 1) respect stops on existing positions (paper)
    for addr in portfolio.stops_hit(prices):
        pos = portfolio.positions[addr]
        ok, _, pnl = portfolio.sell(addr, prices.get(addr, pos.entry_price))
        if ok:
            stops.append({"symbol": pos.token_symbol, "pnl_usd": pnl})
            print(f"STOP HIT {pos.token_symbol}: realized pnl {pnl:+.2f} USD")

    # 2) scan + risk-gate NEW entries (paper only)
    day_pnl = portfolio.mark_to_market(prices) - portfolio.starting_balance
    survivors = scan_pairs(pairs, cfg.scanner)
    for r in survivors:
        if r.pair_address in portfolio.positions:
            continue
        balance = portfolio.mark_to_market(prices)
        cost = round(min(rm.position_cap_usd(balance), portfolio.cash), 2)
        req = EntryRequest(
            pair_address=r.pair_address,
            price_usd=r.price_usd,
            position_cost_usd=cost,
            account_balance_usd=portfolio.mark_to_market(prices),
            open_positions=len(portfolio.positions),
            day_pnl_usd=day_pnl,
        )
        ok, reasons = rm.check_entry(req)
        if not ok:
            vetoes.append({"symbol": r.base_token_symbol, "reasons": reasons})
            print(f"VETO {r.base_token_symbol}: {'; '.join(reasons)}")
            continue
        stop = rm.stop_price(r.price_usd)
        filled, why = portfolio.buy(r.pair_address, r.base_token_symbol,
                                    r.price_usd, cost, stop)
        buys.append({"symbol": r.base_token_symbol, "cost_usd": cost,
                     "price_usd": r.price_usd, "stop_price": stop,
                     "filled": filled, "reason": why})
        print(f"PAPER BUY {r.base_token_symbol} {cost:.2f}USD @ "
              f"{r.price_usd:.8f} stop={stop:.8f} ({why})")
        if len(portfolio.positions) >= cfg.risk.max_open_positions:
            break
    save_state(portfolio)
    equity = portfolio.mark_to_market(prices)
    _emit({
        "command": "run",
        "timestamp": utc_now(),
        "query": query,
        "scanned": len(pairs),
        "survivors": len(survivors),
        "buys": buys,
        "vetoes": vetoes,
        "stops": stops,
        "cash_usd": portfolio.cash,
        "equity_usd": equity,
        "pnl_usd": equity - portfolio.starting_balance,
    }, json_out)
    return 0


def cmd_status(cfg: BotConfig, json_out: str | None = None) -> int:
    portfolio = PaperPortfolio(cfg.starting_balance_usd, cfg.paper_fee_pct)
    load_state(portfolio)
    equity = portfolio.mark_to_market(
        {a: p.entry_price for a, p in portfolio.positions.items()})
    pnl = equity - portfolio.starting_balance
    mode = "PAPER (dry-run)" if cfg.mode.dry_run else "LIVE"
    print(f"mode: {mode}")
    print(f"cash: {portfolio.cash:.2f} USD | equity(mark): {equity:.2f} USD")
    print(f"open positions: {len(portfolio.positions)}")
    print(f"total pnl (marked at entry): {pnl:+.2f} USD "
          f"({pnl / portfolio.starting_balance * 100:+.2f}%)")
    print("numbers are simulated — memecoins can and do go to zero")
    _emit({
        "command": "status",
        "timestamp": utc_now(),
        "mode": mode,
        "cash_usd": portfolio.cash,
        "equity_usd": equity,
        "open_positions": len(portfolio.positions),
        "pnl_usd": pnl,
    }, json_out)
    return 0


def cmd_risk_scan(root: str, json_out: str | None = None) -> int:
    findings = risk_scan(root)
    for f in findings:
        print(f"{f['severity']:6} {f['file']}:{f['line']} {f['label']}: "
              f"{f['quote']}")
    print(f"{len(findings)} finding(s); report only — no files changed")
    _emit({
        "command": "risk-scan",
        "timestamp": utc_now(),
        "root": root,
        "findings": findings,
    }, json_out)
    return 1 if any(f["severity"] == "high" for f in findings) else 0


def main(argv: list[str] | None = None) -> int:
    load_dotenv()
    setup_logging(os.environ.get("MEMEBOT_LOG_LEVEL", "INFO"))
    parser = argparse.ArgumentParser(prog="memebot")
    sub = parser.add_subparsers(dest="cmd", required=True)
    parser.add_argument("--config", default=None,
                        help=argparse.SUPPRESS)
    for name in ("scan", "run"):
        p = sub.add_parser(name)
        p.add_argument("--query", default="SOL/USDC")
        p.add_argument("--config", default=None, help=argparse.SUPPRESS)
        p.add_argument("--once", action="store_true")
        p.add_argument("--json-out", default=None)
    p_status = sub.add_parser("status")
    p_status.add_argument("--config", default=None, help=argparse.SUPPRESS)
    p_status.add_argument("--json-out", default=None)
    p_risk = sub.add_parser("risk-scan")
    p_risk.add_argument("--root", default=".")
    p_risk.add_argument("--json-out", default=None)
    args = parser.parse_args(argv)

    if args.cmd == "risk-scan":
        return cmd_risk_scan(args.root, args.json_out)

    try:
        cfg = load_config(getattr(args, "config", None)
                          or os.environ.get("MEMEBOT_CONFIG")
                          or DEFAULT_CONFIG)
    except (TradingModeError, ConfigError) as err:
        print(f"ERROR: {redact(err)}", file=sys.stderr)
        return 2
    if not cfg.mode.dry_run:
        print("WARNING: config requests LIVE mode; this skeleton has no "
              "live execution adapter — refusing to trade outside paper "
              "mode by design.", file=sys.stderr)
        return 1
    try:
        if args.cmd == "scan":
            return cmd_scan(cfg, args.query, args.json_out)
        if args.cmd == "run":
            return cmd_run(cfg, args.query, args.json_out)
        return cmd_status(cfg, args.json_out)
    except Exception as err:  # noqa: BLE001 - redacted operator-facing error
        log.error("command failed: %s", redact(err))
        print(f"ERROR: {redact(err)}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
