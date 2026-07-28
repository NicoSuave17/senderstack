"""Stable GHunt 2.3.4 email export used by SenderStack's local bridge.

GHunt 2.3.4's email --json path references removed Maps variables. This adapter
uses the same authenticated GHunt modules and serializes their supported public
results without copying Google credentials out of the local GHunt profile.
"""

import asyncio
import json
import sys
from pathlib import Path

from ghunt.apis.peoplepa import PeoplePaHttp
from ghunt.helpers import auth, calendar as gcalendar, gmaps, playgames
from ghunt.helpers.utils import get_httpx_client
from ghunt.objects.encoders import GHuntEncoder


async def lookup(email: str) -> dict:
    client = get_httpx_client()
    warnings: list[str] = []
    try:
        credentials = await auth.load_and_auth(client)
        people = PeoplePaHttp(credentials)
        found, target = await people.people_lookup(
            client,
            email,
            params_template="max_details",
        )
        if not found:
            return {
                "status": "not-found",
                "warnings": ["GHunt did not find a Google account for this email."],
            }
        if "PROFILE" not in target.sourceIds:
            return {
                "status": "not-found",
                "warnings": [
                    "GHunt found a contact record, but it was not a public Google account."
                ],
            }

        player = None
        try:
            candidates = await playgames.search_player(credentials, client, email)
            if candidates:
                _, player = await playgames.get_player(
                    credentials,
                    client,
                    candidates[0].id,
                )
        except Exception as error:
            warnings.append(f"Google Play Games lookup was unavailable: {error}")

        maps_status = "unknown"
        maps_stats: dict[str, int] = {}
        try:
            maps_status, maps_stats = await gmaps.get_reviews(
                client,
                target.personId,
            )
        except Exception as error:
            warnings.append(f"Google Maps lookup was unavailable: {error}")

        calendar_details = None
        calendar_events = None
        try:
            calendar_found, calendar_details, calendar_events = (
                await gcalendar.fetch_all(credentials, client, email)
            )
            if not calendar_found:
                calendar_details = None
                calendar_events = None
        except Exception as error:
            warnings.append(f"Google Calendar lookup was unavailable: {error}")

        return {
            "status": "found",
            "warnings": warnings,
            "data": {
                "PROFILE_CONTAINER": {
                    "profile": target,
                    "play_games": player,
                    "maps": {
                        "status": maps_status,
                        "stats": maps_stats,
                    },
                    "calendar": {
                        "details": calendar_details,
                        "events": calendar_events,
                    }
                    if calendar_details is not None or calendar_events is not None
                    else None,
                }
            },
        }
    finally:
        await client.aclose()


async def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: email_lookup.py <email> <output.json>", file=sys.stderr)
        return 2
    email = sys.argv[1].strip()
    output_path = Path(sys.argv[2])
    result = await lookup(email)
    output_path.write_text(
        json.dumps(result, cls=GHuntEncoder, indent=2),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
