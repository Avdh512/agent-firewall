"""Seed the local demo tenant and write its generated API keys to .env.demo."""

from __future__ import annotations

import argparse
from pathlib import Path

from gateway.config import Settings
from gateway.db import create_db_engine, create_session_factory, init_db
from gateway.seed import TOKEN_ENV_KEYS, format_env_demo, seed_demo


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed the local demo tenant and print API keys.")
    parser.add_argument(
        "--env-out",
        default=".env.demo",
        help="Where to write generated demo keys (default: .env.demo). Use an empty string to skip.",
    )
    args = parser.parse_args()

    settings = Settings()
    engine = create_db_engine(settings.database_url)
    init_db(engine)
    session_factory = create_session_factory(engine)
    try:
        tokens = seed_demo(session_factory)
    finally:
        engine.dispose()

    if args.env_out:
        env_path = Path(args.env_out)
        env_path.parent.mkdir(parents=True, exist_ok=True)
        env_path.write_text(format_env_demo(tokens), encoding="utf-8")
        env_note = f"\nKeys were also written to {env_path.resolve()} (gitignored; local development only)."
    else:
        env_note = ""

    print("Agent Firewall demo tenant seeded: ten_demo\n")
    print(f"{'principal':<20} {'token (shown once)':<64} env variable")
    print("-" * 118)
    for token_key, token in tokens.items():
        print(f"{token_key:<20} {token:<64} {TOKEN_ENV_KEYS[token_key]}")
    print(env_note)
    print("\nNext steps:")
    print("  1. uvicorn gateway.main:app --reload")
    print("  2. Open http://127.0.0.1:8000/docs")
    print("  3. Or run the full story offline: python scripts/demo.py")


if __name__ == "__main__":
    main()
